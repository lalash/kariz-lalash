//! Linux ICMP echo carrier: the datagram socket KCP rides on when `transport = "icmp"`,
//! for a path where only ping gets through. Everything above this file (protection, KCP,
//! FEC, datagrams, keepalive, demultiplexing) is shared with the UDP and Paqet carriers
//! unchanged.
//!
//! The sealed KCP packets ride ICMP echo. The dialing side sends echo *requests* (type 8)
//! that carry the tunnel's identifier and a growing sequence; the listening side answers
//! with echo *replies* (type 0) that carry the identifier the requests arrived with (its
//! NAT may have rewritten the source) and the latest sequence it saw. On the wire the
//! exchange looks like one host pinging another.
//!
//! The identifier is derived from the tunnel token (`echo_id`), so two ICMP tunnels
//! between the same pair of servers stay apart, and a listener reports each peer to KCP
//! as `peer_ip:identifier` — the identifier taking the port's place, exactly as the UDP
//! and Paqet carriers report a real port, so the demultiplexer above is unchanged.
//!
//! The answering host's own kernel would also reply to each echo request. A firewall rule
//! ([`guard`]) drops the kernel's replies and spares this process's, which carry a
//! `SO_MARK`. ICMP is only as hidden as its traffic shape: a middlebox that follows the
//! whole exchange can still tell it from a ping.
//!
//! Ported from C-Tunnel's `icmp` carrier (CIAUB, AGPL-3.0):
//! cmd/ctunnel-engine/carrier.go and carrier_linux.go. See NOTICE.
//!
//! The echo-header, checksum and identifier helpers at the top are pure and build on
//! every platform (and are unit-tested there); the raw socket and its firewall guard are
//! Linux-only.

use std::net::Ipv4Addr;

#[cfg(target_os = "linux")]
use std::io;
#[cfg(target_os = "linux")]
use std::net::{IpAddr, SocketAddr, SocketAddrV4};
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicU32, Ordering};
#[cfg(target_os = "linux")]
use std::sync::Mutex;

#[cfg(target_os = "linux")]
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
#[cfg(target_os = "linux")]
use tokio::io::unix::AsyncFd;
#[cfg(target_os = "linux")]
use tokio::task::yield_now;
#[cfg(target_os = "linux")]
use tracing::debug;

#[cfg(target_os = "linux")]
mod guard;

/// Invalid packets handled before yielding to the async runtime, so a flood of junk
/// cannot keep one driver task running forever. Matches the Paqet carrier.
#[cfg(target_os = "linux")]
const INVALID_BEFORE_YIELD: u32 = 32;

/// The 8-byte ICMP echo header: type, code, checksum (2), identifier (2), sequence (2).
/// The payload (the sealed KCP packet) follows it.
const ECHO_HEADER: usize = 8;
const ECHO_REQUEST: u8 = 8;
const ECHO_REPLY: u8 = 0;
const IPPROTO_ICMP: u8 = 1;

/// The firewall mark this process's echo replies carry, so [`guard`]'s rule can drop the
/// kernel's own replies and spare ours. An arbitrary constant, shared by both ends.
#[cfg(target_os = "linux")]
const REPLY_MARK: u32 = 0x4b_7a_19; // "Kz" + a tag

/// The echo identifier of a tunnel, derived from its token so two ICMP tunnels between
/// the same servers keep apart. Never zero (some stacks drop identifier-0 echo).
pub(crate) fn echo_id(token: &[u8]) -> u16 {
    let digest = blake3::hash(&[b"kariz-icmp-id\0", token].concat());
    let id = u16::from_be_bytes([digest.as_bytes()[0], digest.as_bytes()[1]]);
    id | 1
}

/// Builds an echo message into `out`: the 8-byte header with `kind`, `id` and `seq`, the
/// checksum over the whole message, then `payload`. `out` is cleared first.
fn build_echo(out: &mut Vec<u8>, kind: u8, id: u16, seq: u16, payload: &[u8]) {
    out.clear();
    out.reserve(ECHO_HEADER + payload.len());
    out.extend_from_slice(&[kind, 0, 0, 0]);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(payload);
    let sum = checksum(out);
    out[2..4].copy_from_slice(&sum.to_be_bytes());
}

/// A received echo, parsed out of the raw IPv4 packet the kernel delivers (IP header
/// included). Returns the source address, identifier, sequence and the payload's range
/// in `packet`. `want` is the echo type this side expects (reply on the dialer, request
/// on the listener).
struct Echo {
    source: Ipv4Addr,
    id: u16,
    seq: u16,
    start: usize,
    len: usize,
}

fn parse_echo(packet: &[u8], want: u8) -> Option<Echo> {
    if packet.len() < 20 {
        return None;
    }
    let ihl = usize::from(packet[0] & 0x0f) * 4;
    if ihl < 20 || packet.len() < ihl + ECHO_HEADER || packet[9] != IPPROTO_ICMP {
        return None;
    }
    let icmp = &packet[ihl..];
    if icmp[0] != want || icmp[1] != 0 {
        return None;
    }
    let id = u16::from_be_bytes([icmp[4], icmp[5]]);
    let seq = u16::from_be_bytes([icmp[6], icmp[7]]);
    let source = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    Some(Echo {
        source,
        id,
        seq,
        start: ihl + ECHO_HEADER,
        len: packet.len() - ihl - ECHO_HEADER,
    })
}

/// The standard ICMP checksum: the ones'-complement of the ones'-complement 16-bit sum
/// of the message with the checksum field zeroed.
fn checksum(message: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut words = message.chunks_exact(2);
    for word in &mut words {
        sum += u32::from(u16::from_be_bytes([word[0], word[1]]));
    }
    if let [last] = words.remainder() {
        sum += u32::from(*last) << 8;
    }
    while sum > u32::from(u16::MAX) {
        sum = (sum & u32::from(u16::MAX)) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(target_os = "linux")]
/// A raw ICMP socket for one tunnel, driven by Tokio's `AsyncFd`. Cloning is cheap; the
/// underlying socket, the sequence counters and the reply guard are shared.
pub(crate) struct IcmpSocket {
    fd: AsyncFd<Socket>,
    local: SocketAddrV4,
    /// Set on the dialing side: its fixed identifier and the peer it sends to. The
    /// listening side learns both from the requests that arrive.
    dialer: Option<SocketAddrV4>,
    id: u16,
    /// The dialer's growing request sequence.
    send_seq: AtomicU32,
    /// Latest sequence seen per peer, echoed back in this side's replies.
    heard: Mutex<std::collections::HashMap<Ipv4Addr, u16>>,
    _guard: guard::ReplyGuard,
}

#[cfg(target_os = "linux")]
impl IcmpSocket {
    /// Listens for echo requests on `local` (one IPv4 address or every one, `0.0.0.0`).
    pub(crate) fn listen(local: SocketAddr, buffer: usize, id: u16) -> io::Result<Self> {
        let SocketAddr::V4(local) = local else {
            return Err(unsupported());
        };
        Self::open(local, None, buffer, id)
    }

    /// Dials `peer`, sending echo requests from the address the route to it selects.
    pub(crate) fn dial(peer: SocketAddr, buffer: usize, id: u16) -> io::Result<Self> {
        let SocketAddr::V4(peer) = peer else {
            return Err(unsupported());
        };
        if peer.ip().is_unspecified() || peer.ip().is_multicast() || peer.ip().is_broadcast() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("icmp cannot dial {peer}"),
            ));
        }
        let local_ip = route_local_ip(*peer.ip())?;
        Self::open(SocketAddrV4::new(local_ip, 0), Some(peer), buffer, id)
    }

    fn open(
        local: SocketAddrV4,
        dialer: Option<SocketAddrV4>,
        buffer: usize,
        id: u16,
    ) -> io::Result<Self> {
        let raw = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4)).map_err(|e| {
            if e.kind() == io::ErrorKind::PermissionDenied {
                io::Error::new(
                    e.kind(),
                    format!("icmp needs root or CAP_NET_RAW to open a raw ICMP socket: {e}"),
                )
            } else {
                e
            }
        })?;
        raw.set_nonblocking(true)?;
        set_buffers(&raw, buffer);
        // Our replies carry the mark so the kernel's own echo replies can be dropped
        // while ours pass. If the mark cannot be set, the guard is not installed and the
        // kernel's replies reach the peer too (the tunnel still works, less quietly).
        let marked = set_mark(&raw, REPLY_MARK).is_ok();
        if !local.ip().is_unspecified() {
            raw.bind(&SockAddr::from(SocketAddr::V4(SocketAddrV4::new(
                *local.ip(),
                0,
            ))))?;
        }
        if let Some(peer) = dialer {
            // The kernel then delivers only this peer's echoes to the socket.
            raw.connect(&SockAddr::from(SocketAddr::V4(SocketAddrV4::new(
                *peer.ip(),
                0,
            ))))?;
        }
        let guard = if marked {
            guard::ReplyGuard::install(id, dialer.map(|p| *p.ip()))
        } else {
            debug!("icmp: cannot mark replies; the kernel's own replies will reach the peer too");
            guard::ReplyGuard::none()
        };
        Ok(Self {
            // SAFETY: the `AsyncFd` owns the socket, so its descriptor stays open and the
            // same until the `AsyncFd` is dropped.
            fd: unsafe { AsyncFd::register(raw) }?,
            local,
            dialer,
            id,
            send_seq: AtomicU32::new(0),
            heard: Mutex::new(std::collections::HashMap::new()),
            _guard: guard,
        })
    }

    pub(crate) fn local_addr(&self) -> SocketAddr {
        // The identifier takes the port's place, as the other carriers report a real one.
        SocketAddr::V4(SocketAddrV4::new(*self.local.ip(), self.id))
    }

    /// Reads one echo belonging to this tunnel and returns its payload length and the
    /// peer, reported as `peer_ip:identifier`. Invalid packets are skipped; a sustained
    /// flood yields to the runtime.
    pub(crate) async fn recv(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let want = if self.dialer.is_some() {
            ECHO_REPLY
        } else {
            ECHO_REQUEST
        };
        let mut invalid = 0u32;
        loop {
            let mut ready = self.fd.readable().await?;
            let read = ready.try_io(|fd| recv_once(fd.get_ref(), buf));
            let length = match read {
                Ok(result) => result?,
                Err(_would_block) => continue,
            };
            let echo = parse_echo(&buf[..length], want).filter(|e| {
                // The dialer accepts only its own identifier; the listener takes the
                // identifier from the request and spares what a configured peer sends.
                (self.dialer.is_none() || e.id == self.id)
                    && self.dialer.map_or(true, |p| *p.ip() == e.source)
            });
            let Some(echo) = echo else {
                invalid += 1;
                if invalid % INVALID_BEFORE_YIELD == 0 {
                    yield_now().await;
                }
                continue;
            };
            if self.dialer.is_none() {
                self.heard().insert(echo.source, echo.seq);
            }
            buf.copy_within(echo.start..echo.start + echo.len, 0);
            let reported = SocketAddrV4::new(echo.source, echo.id);
            return Ok((echo.len, SocketAddr::V4(reported)));
        }
    }

    /// Sends to the configured peer (the dialing side only).
    pub(crate) fn try_send(&self, payload: &[u8], scratch: &mut Vec<u8>) -> io::Result<usize> {
        let peer = self.dialer.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotConnected,
                "an icmp listener has no default peer",
            )
        })?;
        self.send_to(payload, peer, scratch)
    }

    /// Sends to `peer`. On the listening side `peer`'s port is the identifier KCP learned
    /// from [`recv`](Self::recv) and is echoed back as the reply's identifier.
    pub(crate) fn try_send_to(
        &self,
        payload: &[u8],
        peer: SocketAddr,
        scratch: &mut Vec<u8>,
    ) -> io::Result<usize> {
        let SocketAddr::V4(peer) = peer else {
            return Err(unsupported());
        };
        self.send_to(payload, peer, scratch)
    }

    fn send_to(
        &self,
        payload: &[u8],
        peer: SocketAddrV4,
        scratch: &mut Vec<u8>,
    ) -> io::Result<usize> {
        let (kind, id, seq) = if self.dialer.is_some() {
            // Each request carries the next sequence, as ping does.
            let seq = self.send_seq.fetch_add(1, Ordering::Relaxed) as u16;
            (ECHO_REQUEST, self.id, seq)
        } else {
            // A reply carries the identifier the request arrived with (peer's port here)
            // and the latest sequence seen from that peer.
            let seq = self.heard().get(peer.ip()).copied().unwrap_or(0);
            (ECHO_REPLY, peer.port(), seq)
        };
        build_echo(scratch, kind, id, seq, payload);
        let address = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: 0,
            sin_addr: libc::in_addr {
                s_addr: u32::from_ne_bytes(peer.ip().octets()),
            },
            sin_zero: [0; 8],
        };
        let fd = self.fd.get_ref().as_raw_fd();
        let sent = loop {
            let sent = unsafe {
                libc::sendto(
                    fd,
                    scratch.as_ptr().cast(),
                    scratch.len(),
                    0,
                    (&address as *const libc::sockaddr_in).cast(),
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            };
            if sent >= 0 {
                break sent as usize;
            }
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        };
        if sent != scratch.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "icmp raw socket accepted only part of an echo",
            ));
        }
        Ok(payload.len())
    }

    fn heard(&self) -> std::sync::MutexGuard<'_, std::collections::HashMap<Ipv4Addr, u16>> {
        self.heard
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[cfg(target_os = "linux")]
fn unsupported() -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, "icmp supports IPv4 only")
}

#[cfg(target_os = "linux")]
fn recv_once(socket: &Socket, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        let received =
            unsafe { libc::recv(socket.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        if received >= 0 {
            return Ok(received as usize);
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(error);
    }
}

#[cfg(target_os = "linux")]
fn set_mark(socket: &Socket, mark: u32) -> io::Result<()> {
    let value = mark as libc::c_int;
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_MARK,
            (&value as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn set_buffers(socket: &Socket, buffer: usize) {
    if let Err(e) = socket
        .set_recv_buffer_size(buffer)
        .and_then(|_| socket.set_send_buffer_size(buffer))
    {
        debug!(error = %e, "could not set the icmp socket buffers");
    }
}

#[cfg(target_os = "linux")]
/// The address the kernel routes to `peer` from, learned without sending a packet.
fn route_local_ip(peer: Ipv4Addr) -> io::Result<Ipv4Addr> {
    let probe = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    probe.connect(SocketAddr::from((peer, 7)))?;
    match probe.local_addr()?.ip() {
        IpAddr::V4(ip) if !ip.is_unspecified() => Ok(ip),
        IpAddr::V4(_) => Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("no route to {peer}"),
        )),
        IpAddr::V6(_) => Err(io::Error::other("a route probe chose a non-IPv4 address")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn echo_id_is_stable_nonzero_and_token_specific() {
        assert_eq!(echo_id(b"token-one"), echo_id(b"token-one"));
        assert_ne!(echo_id(b"token-one"), echo_id(b"token-two"));
        assert_ne!(echo_id(b"token-one"), 0);
        // The low bit is forced on, so an all-even hash still yields a non-zero id.
        assert_eq!(echo_id(b"token-one") & 1, 1);
    }

    #[test]
    fn built_echo_has_a_valid_checksum_and_parses_back() {
        let mut msg = Vec::new();
        build_echo(&mut msg, ECHO_REQUEST, 0x1234, 7, b"hello kariz");
        assert_eq!(msg[0], ECHO_REQUEST);
        // A correct checksum makes the whole message sum to zero (checksum of it is 0).
        assert_eq!(checksum(&msg), 0);

        // Wrap it in a minimal 20-byte IPv4 header and parse as a request.
        let mut packet = vec![0u8; 20];
        packet[0] = 0x45; // version 4, ihl 5
        packet[9] = IPPROTO_ICMP;
        packet[12..16].copy_from_slice(&[203, 0, 113, 9]);
        packet.extend_from_slice(&msg);
        let echo = parse_echo(&packet, ECHO_REQUEST).expect("parses");
        assert_eq!(echo.id, 0x1234);
        assert_eq!(echo.seq, 7);
        assert_eq!(echo.source, Ipv4Addr::new(203, 0, 113, 9));
        assert_eq!(&packet[echo.start..echo.start + echo.len], b"hello kariz");
    }

    #[test]
    fn parse_rejects_wrong_type_protocol_and_short_packets() {
        let mut msg = Vec::new();
        build_echo(&mut msg, ECHO_REPLY, 1, 1, b"x");
        let mut packet = vec![0u8; 20];
        packet[0] = 0x45;
        packet[9] = IPPROTO_ICMP;
        packet.extend_from_slice(&msg);
        // Wrong type: wanting a request but this is a reply.
        assert!(parse_echo(&packet, ECHO_REQUEST).is_none());
        // Right type parses.
        assert!(parse_echo(&packet, ECHO_REPLY).is_some());
        // Wrong IP protocol.
        packet[9] = 6;
        assert!(parse_echo(&packet, ECHO_REPLY).is_none());
        // Too short for an IP header.
        assert!(parse_echo(&[0x45, 0, 0], ECHO_REPLY).is_none());
    }
}
