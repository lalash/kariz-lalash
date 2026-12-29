//! The connections the kernel forwards for a `gre` tunnel, from its connection tracking
//! table: nothing passes through Kariz there, so the kernel is what knows how many users
//! are connected.
//!
//! The table is asked for over netlink (what `conntrack -L` does): the kernels of current
//! distributions no longer have `/proc/net/nf_conntrack`, and the tool is seldom installed.
//! Only headers are read: addresses, ports, the state and the time an entry has left.

use std::net::Ipv4Addr;

/// One tracked connection, the parts read here. A forwarded one was asked for as
/// `orig_dst:orig_port` (this server) and is answered by `reply_src:reply_port` (the
/// target, across the link).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Flow {
    /// IP protocol: 6 TCP, 17 UDP.
    pub proto: u8,
    pub orig_dst: Ipv4Addr,
    pub orig_port: u16,
    pub reply_src: Ipv4Addr,
    pub reply_port: u16,
    /// The kernel's TCP state ([`ESTABLISHED`]); 0 for others.
    pub tcp_state: u8,
    /// Seconds until the entry is dropped, unless a packet comes.
    pub expires: u32,
}

pub const TCP: u8 = 6;
pub const UDP: u8 = 17;
const ESTABLISHED: u8 = 3;

/// A TCP connection that moved nothing for this long is not counted: the kernel keeps one
/// whose user vanished (a phone that lost its network) for five days.
const IDLE: u32 = 3600;
/// With data on the way that is not acknowledged yet the kernel gives an entry this long at
/// most, whatever its usual time: such a connection is not idle.
const UNACKED: u32 = 300;

impl Flow {
    /// Whether this is an open user connection (or UDP flow); `kept` is how long the kernel
    /// keeps an established TCP connection without packets.
    pub fn is_open(&self, kept: u32) -> bool {
        match self.proto {
            TCP => {
                self.tcp_state == ESTABLISHED
                    && (self.expires <= UNACKED || kept.saturating_sub(self.expires) <= IDLE)
            }
            UDP => true,
            _ => false,
        }
    }
}

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
/// `NFNL_SUBSYS_CTNETLINK << 8 | IPCTNL_MSG_CT_GET`.
const CT_GET: u16 = (1 << 8) | 1;
/// `NLM_F_REQUEST | NLM_F_DUMP`.
const DUMP: u16 = 0x1 | 0x300;
const AF_INET: u8 = 2;

/// The request for the whole IPv4 table: a netlink header and `nfgenmsg`.
fn request() -> Vec<u8> {
    let mut m = Vec::with_capacity(20);
    m.extend(20u32.to_ne_bytes());
    m.extend(CT_GET.to_ne_bytes());
    m.extend(DUMP.to_ne_bytes());
    m.extend(1u32.to_ne_bytes()); // sequence
    m.extend(0u32.to_ne_bytes()); // port: the kernel fills it in
    m.extend([AF_INET, 0, 0, 0]);
    m
}

/// The netlink attributes in `data`: their type (without its flag bits) and value.
fn attributes(mut data: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        let head = data.get(..4)?;
        let len = usize::from(u16::from_ne_bytes([head[0], head[1]]));
        let kind = u16::from_ne_bytes([head[2], head[3]]) & 0x3fff;
        let value = data.get(4..len)?;
        data = data.get(len.next_multiple_of(4)..).unwrap_or_default();
        Some((kind, value))
    })
}

fn attribute(data: &[u8], wanted: u16) -> Option<&[u8]> {
    attributes(data).find(|(k, _)| *k == wanted).map(|(_, v)| v)
}

fn be16(v: &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes(v.get(..2)?.try_into().ok()?))
}

fn be32(v: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(v.get(..4)?.try_into().ok()?))
}

/// One direction of a connection: protocol, source, destination, and their ports.
fn tuple(data: &[u8]) -> Option<(u8, Ipv4Addr, Ipv4Addr, u16, u16)> {
    let ip = attribute(data, 1)?; // CTA_TUPLE_IP
    let proto = attribute(data, 2)?; // CTA_TUPLE_PROTO
    Some((
        *attribute(proto, 1)?.first()?,
        be32(attribute(ip, 1)?)?.into(),
        be32(attribute(ip, 2)?)?.into(),
        be16(attribute(proto, 2)?)?,
        be16(attribute(proto, 3)?)?,
    ))
}

/// One table entry, from the attributes after `nfgenmsg`. `None`: not TCP or UDP over IPv4.
fn flow(data: &[u8]) -> Option<Flow> {
    // CTA_TUPLE_ORIG, CTA_TUPLE_REPLY, CTA_TIMEOUT, CTA_PROTOINFO (TCP, state)
    let (proto, _, orig_dst, _, orig_port) = tuple(attribute(data, 1)?)?;
    let (_, reply_src, _, reply_port, _) = tuple(attribute(data, 2)?)?;
    Some(Flow {
        proto,
        orig_dst,
        orig_port,
        reply_src,
        reply_port,
        tcp_state: attribute(data, 4)
            .and_then(|p| attribute(p, 1))
            .and_then(|t| attribute(t, 1))
            .and_then(|s| s.first().copied())
            .unwrap_or(0),
        expires: attribute(data, 7).and_then(be32).unwrap_or(0),
    })
}

/// Reads the messages of one datagram; true when the table is complete.
fn read_messages(mut data: &[u8], each: &mut impl FnMut(Flow)) -> std::io::Result<bool> {
    while let Some(head) = data.get(..16) {
        let len = u32::from_ne_bytes([head[0], head[1], head[2], head[3]]) as usize;
        let Some(message) = data.get(16..len) else {
            break;
        };
        match u16::from_ne_bytes([head[4], head[5]]) {
            NLMSG_DONE => return Ok(true),
            NLMSG_ERROR => {
                let code = message
                    .get(..4)
                    .and_then(|c| c.try_into().ok())
                    .map_or(0, i32::from_ne_bytes);
                return Err(std::io::Error::from_raw_os_error(-code));
            }
            _ => {
                if let Some(f) = message.get(4..).and_then(flow) {
                    each(f);
                }
            }
        }
        data = data.get(len.next_multiple_of(4)..).unwrap_or_default();
    }
    Ok(false)
}

/// Calls `each` with every TCP and UDP connection over IPv4 the kernel tracks. Blocking
/// (some tens of milliseconds for ten thousand of them).
#[cfg(target_os = "linux")]
pub fn each_flow(mut each: impl FnMut(Flow)) -> std::io::Result<()> {
    use std::io::Read;
    use std::time::Duration;

    let socket = socket2::Socket::new(
        libc::AF_NETLINK.into(),
        socket2::Type::DGRAM,
        Some(libc::NETLINK_NETFILTER.into()),
    )?;
    socket.set_read_timeout(Some(Duration::from_secs(2)))?;
    socket.send(&request())?;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = (&socket).read(&mut buf)?;
        if n == 0 || read_messages(&buf[..n], &mut each)? {
            return Ok(());
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub fn each_flow(_: impl FnMut(Flow)) -> std::io::Result<()> {
    Err(std::io::ErrorKind::Unsupported.into())
}

/// How long the kernel keeps an established TCP connection without packets.
pub fn established_timeout() -> u32 {
    std::fs::read_to_string("/proc/sys/net/netfilter/nf_conntrack_tcp_timeout_established")
        .ok()
        .and_then(|t| t.trim().parse().ok())
        .unwrap_or(432_000)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attr(kind: u16, value: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend(((value.len() + 4) as u16).to_ne_bytes());
        out.extend(kind.to_ne_bytes());
        out.extend(value);
        out.resize(out.len().next_multiple_of(4), 0);
        out
    }

    fn nested(kind: u16, parts: &[Vec<u8>]) -> Vec<u8> {
        attr(kind | 0x8000, &parts.concat())
    }

    fn direction(kind: u16, proto: u8, from: [u8; 4], to: [u8; 4], ports: (u16, u16)) -> Vec<u8> {
        nested(
            kind,
            &[
                nested(1, &[attr(1, &from), attr(2, &to)]),
                nested(
                    2,
                    &[
                        attr(1, &[proto]),
                        attr(2, &ports.0.to_be_bytes()),
                        attr(3, &ports.1.to_be_bytes()),
                    ],
                ),
            ],
        )
    }

    fn message(kind: u16, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend(((body.len() + 16) as u32).to_ne_bytes());
        out.extend(kind.to_ne_bytes());
        out.extend([0; 10]);
        out.extend(body);
        out
    }

    #[test]
    fn a_forwarded_connection_is_read_from_the_kernels_message() {
        let mut body = vec![AF_INET, 0, 0, 0];
        let (user, me) = ([198, 51, 100, 7], [203, 0, 113, 5]);
        let (exit, end) = ([10, 77, 0, 2], [10, 77, 0, 1]);
        body.extend(direction(1, TCP, user, me, (40000, 443)));
        body.extend(direction(2, TCP, exit, end, (8443, 40000)));
        body.extend(attr(3, &[0, 0, 1, 0x8e]));
        body.extend(nested(4, &[nested(1, &[attr(1, &[ESTABLISHED])])]));
        body.extend(attr(7, &431_990u32.to_be_bytes()));
        let mut data = message(1 << 8, &body);
        // Something that is not a connection with ports is passed over.
        data.extend(message(1 << 8, &[AF_INET, 0, 0, 0]));
        let mut got = Vec::new();
        assert!(!read_messages(&data, &mut |f| got.push(f)).unwrap());
        assert_eq!(
            got,
            [Flow {
                proto: TCP,
                orig_dst: me.into(),
                orig_port: 443,
                reply_src: exit.into(),
                reply_port: 8443,
                tcp_state: ESTABLISHED,
                expires: 431_990,
            }]
        );
        assert!(read_messages(&message(NLMSG_DONE, &[0; 4]), &mut |_| ()).unwrap());
        let refused = message(NLMSG_ERROR, &(-1i32).to_ne_bytes());
        assert!(read_messages(&refused, &mut |_| ()).is_err());
        // Cut short anywhere, it is never read past its end.
        for n in 0..data.len() {
            let _ = read_messages(&data[..n], &mut |_| ());
        }
    }

    #[test]
    fn a_connection_whose_user_vanished_is_not_open() {
        let kept = 432_000;
        let f = |tcp_state, expires| Flow {
            proto: TCP,
            orig_dst: Ipv4Addr::LOCALHOST,
            orig_port: 1,
            reply_src: Ipv4Addr::LOCALHOST,
            reply_port: 1,
            tcp_state,
            expires,
        };
        assert!(f(ESTABLISHED, kept).is_open(kept));
        assert!(f(ESTABLISHED, kept - IDLE).is_open(kept));
        assert!(!f(ESTABLISHED, kept - IDLE - 1).is_open(kept));
        assert!(f(ESTABLISHED, 290).is_open(kept), "data on the way");
        assert!(!f(7, 60).is_open(kept), "closing");
        let udp = Flow {
            proto: UDP,
            ..f(0, 20)
        };
        assert!(udp.is_open(kept));
    }
}
