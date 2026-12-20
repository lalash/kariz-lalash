//! `kariz link-run`: a private network link carried in user space, for paths where the
//! kernel's tunnels (GRE, IPIP, FOU, VXLAN) are filtered or recognised. The panel makes
//! one with a link of kind `obfs` or `faketcp`; its agent writes this program's config
//! and runs it as `kariz-link@NAME`.
//!
//! Like a kernel link, it is a layer-3 interface (TUN) with a /30 of the private network:
//! every IP packet routed into it is sealed ([`codec`]) and sent to the other server,
//! and what comes back is opened and handed to the kernel. Nothing is resent or ordered
//! here, so the TCP of a tunnel across the link runs at the speed of the path, not slowed
//! by a TCP underneath it.
//!
//! * `obfs` (NeoObfs): the datagrams go in UDP between the two servers' link ports, and
//!   carry no fixed bytes. The design is NeoTunnel's NeoObfs
//!   (https://github.com/neoauroraproject/neotunnel, MIT License, Copyright (c) 2026
//!   NeoAurora); see [`codec`] for what was ported and what differs.
//! * `faketcp`: each datagram is a TLS application-data record in a TCP segment built by
//!   hand (Paqet's raw socket, `transport::paqet::raw`): to a middlebox, one TCP
//!   connection with consistent sequence numbers carrying TLS. One end dials the other's
//!   link port. After C-Tunnel's `faketcp` method by CIAUB
//!   (https://github.com/CIAUB/C-Tunnel, AGPL-3.0: `cmd/ctunnel-engine/carrier_linux.go`
//!   and the `tlsFramer` of `udpcrypt.go`), whose carrier came from BackPack's PCK by
//!   Amin Mohammadi (https://github.com/AminMGMT/BackPack, AGPL-3.0).
//! * `awg` (AmneziaWG): WireGuard (BoringTun) with AmneziaWG's junk packets, padding and
//!   header ranges, as BackPack configures them; see [`awg`].

pub mod awg;
pub mod codec;
#[cfg(target_os = "linux")]
mod tun;

use std::net::Ipv4Addr;

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};

/// How a user-space link's datagrams travel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// UDP between the two link ports.
    Obfs,
    /// TLS records in hand-built TCP segments.
    Faketcp,
    /// WireGuard disguised as AmneziaWG does, over UDP between the two link ports.
    Awg,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Obfs => "obfs",
            Kind::Faketcp => "faketcp",
            Kind::Awg => "awg",
        }
    }
}

/// The largest padding a datagram gets, at random from 0 to this.
pub const PADDING: u8 = 8;
/// The bytes a datagram adds to a packet at most: the outer IPv4 header, UDP or TCP (and
/// the TLS record header), the seal, the padding.
pub const fn overhead(kind: Kind) -> u32 {
    if let Kind::Awg = kind {
        return awg::OVERHEAD;
    }
    let carrier = match kind {
        Kind::Obfs => 20 + 8,
        // TCP with the timestamp option (12 bytes), as Linux sends it.
        Kind::Faketcp => 20 + 20 + 12 + TLS_HEADER as u32,
        Kind::Awg => 0,
    };
    carrier + codec::OVERHEAD as u32 + PADDING as u32
}

/// A TLS 1.2/1.3 application-data record header: type 23, version 3.3, length.
const TLS_HEADER: usize = 5;

/// One end of a link, as the agent writes it (`/etc/kariz-panel/links/NAME.toml`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinkConfig {
    /// The interface: `kz-` and up to eight small letters or digits.
    pub name: String,
    pub kind: Kind,
    /// The other server's public IPv4 address.
    pub remote: Ipv4Addr,
    /// The link's port: both ends' UDP port for `obfs`, the listening end's TCP port for
    /// `faketcp`.
    pub port: u16,
    /// This end dials (`faketcp`), and is side 0 of the keys.
    pub dial: bool,
    /// The link's secret, 64 hex digits; the keys of both directions come from it.
    pub secret: String,
    /// This end's address in the link's /30 (or /31), and the prefix.
    pub address: Ipv4Addr,
    pub prefix: u8,
    pub mtu: u32,
}

impl LinkConfig {
    pub fn check(&self) -> Result<Vec<u8>> {
        let ok_name = self.name.strip_prefix("kz-").is_some_and(|r| {
            (1..=8).contains(&r.len())
                && r.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        });
        if !ok_name {
            bail!("name: kz- and up to eight small letters or digits");
        }
        if self.port == 0 {
            bail!("port: 1 to 65535");
        }
        if !(30..=31).contains(&self.prefix) {
            bail!("prefix: 30 or 31");
        }
        if !(576..=9000).contains(&self.mtu) {
            bail!("mtu: 576 to 9000");
        }
        if self.remote.is_unspecified() || self.remote.is_loopback() {
            bail!("remote: a public IPv4 address");
        }
        let secret = (0..self.secret.len())
            .step_by(2)
            .map(|i| {
                self.secret
                    .get(i..i + 2)
                    .and_then(|h| u8::from_str_radix(h, 16).ok())
            })
            .collect::<Option<Vec<u8>>>();
        match secret {
            Some(s) if s.len() == 32 => Ok(s),
            _ => bail!("secret: 64 hex digits"),
        }
    }
}

#[cfg(target_os = "linux")]
pub use engine::run;

#[cfg(target_os = "linux")]
mod engine {
    use std::io;
    use std::net::{SocketAddr, SocketAddrV4};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use anyhow::{Context, Result};
    use tokio::net::UdpSocket;

    use super::codec::{self, Opener, Sealer, DATA, KEEPALIVE};
    use super::tun::Tun;
    use super::{Kind, LinkConfig, PADDING, TLS_HEADER};

    /// A keepalive goes when nothing else did for this long.
    const KEEPALIVE_EVERY: Duration = Duration::from_secs(10);
    const SOCKET_BUFFER: usize = 8 << 20;

    enum Carrier {
        Udp(UdpSocket),
        #[cfg(feature = "kcp")]
        Raw(crate::transport::paqet::raw::RawSocket),
    }

    impl Carrier {
        async fn open(cfg: &LinkConfig) -> Result<Self> {
            match cfg.kind {
                Kind::Obfs | Kind::Awg => {
                    let s = socket2::Socket::new(
                        socket2::Domain::IPV4,
                        socket2::Type::DGRAM,
                        Some(socket2::Protocol::UDP),
                    )?;
                    let _ = s.set_recv_buffer_size(SOCKET_BUFFER);
                    let _ = s.set_send_buffer_size(SOCKET_BUFFER);
                    s.set_nonblocking(true)?;
                    let local = SocketAddr::from(([0, 0, 0, 0], cfg.port));
                    s.bind(&local.into())
                        .with_context(|| format!("UDP port {} is taken", cfg.port))?;
                    Ok(Self::Udp(UdpSocket::from_std(s.into())?))
                }
                #[cfg(feature = "kcp")]
                Kind::Faketcp => {
                    use crate::transport::paqet::raw::RawSocket;
                    let remote = SocketAddr::V4(SocketAddrV4::new(cfg.remote, cfg.port));
                    let raw = if cfg.dial {
                        RawSocket::dial(remote, SOCKET_BUFFER, None)?
                    } else {
                        RawSocket::listen(
                            SocketAddr::from(([0, 0, 0, 0], cfg.port)),
                            SOCKET_BUFFER,
                            None,
                        )?
                    };
                    Ok(Self::Raw(raw.with_timestamps()))
                }
                #[cfg(not(feature = "kcp"))]
                Kind::Faketcp => anyhow::bail!("this build has no raw sockets (the kcp feature)"),
            }
        }

        async fn recv(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            match self {
                Self::Udp(s) => s.recv_from(buf).await,
                #[cfg(feature = "kcp")]
                Self::Raw(r) => r.recv(buf).await,
            }
        }

        // `scratch` is the raw socket's, which a build without `kcp` does not have.
        #[cfg_attr(not(feature = "kcp"), allow(unused_variables, clippy::ptr_arg))]
        async fn send(&self, data: &[u8], to: SocketAddr, scratch: &mut Vec<u8>) -> io::Result<()> {
            match self {
                Self::Udp(s) => s.send_to(data, to).await.map(|_| ()),
                #[cfg(feature = "kcp")]
                Self::Raw(r) => r.send_to(data, to, scratch).await.map(|_| ()),
            }
        }
    }

    struct Shared {
        cfg: LinkConfig,
        carrier: Carrier,
        sealer: Sealer,
        tun: Tun,
        /// Where the other end is: known from the start, except on a `faketcp` listener,
        /// which learns it from the first datagram that opens.
        peer: Mutex<Option<SocketAddr>>,
        /// When this end last sent, in milliseconds since `start`.
        sent: AtomicU64,
        start: Instant,
    }

    impl Shared {
        fn framed(&self) -> bool {
            self.cfg.kind == Kind::Faketcp
        }

        /// Seals `packet` into `out`, framed for the carrier.
        fn seal(&self, typ: u8, packet: &[u8], out: &mut Vec<u8>) {
            out.clear();
            if self.framed() {
                out.extend_from_slice(&[23, 3, 3, 0, 0]);
            }
            self.sealer.seal(typ, packet, out);
            if self.framed() {
                let len = (out.len() - TLS_HEADER) as u16;
                out[3..5].copy_from_slice(&len.to_be_bytes());
            }
        }

        async fn send(&self, typ: u8, packet: &[u8], out: &mut Vec<u8>, scratch: &mut Vec<u8>) {
            let Some(to) = *self.peer.lock().unwrap() else {
                return;
            };
            self.seal(typ, packet, out);
            if let Err(e) = self.carrier.send(out, to, scratch).await {
                tracing::debug!(error = %e, "a datagram was not sent");
            }
            self.sent
                .store(self.start.elapsed().as_millis() as u64, Ordering::Relaxed);
        }
    }

    /// Runs the link until an error ends it (systemd starts it again).
    pub async fn run(cfg: LinkConfig) -> Result<()> {
        let secret = cfg.check()?;
        let tun = Tun::open(&cfg.name)?;
        configure(&cfg)?;
        let (sealer, opener) = codec::pair(&secret, cfg.kind.label(), u8::from(!cfg.dial), PADDING);
        let carrier = Carrier::open(&cfg).await?;
        if cfg.kind == Kind::Awg {
            // One arm is all there is in a build without `kcp` (no raw socket).
            #[cfg_attr(not(feature = "kcp"), allow(clippy::infallible_destructuring_match))]
            let socket = match carrier {
                Carrier::Udp(socket) => socket,
                #[cfg(feature = "kcp")]
                Carrier::Raw(_) => anyhow::bail!("an AmneziaWG link runs over UDP"),
            };
            tracing::info!(link = %cfg.name, kind = "awg", remote = %cfg.remote, port = cfg.port, "the link is up");
            return super::awg::run(cfg, secret, tun, socket).await;
        }
        let known = cfg.kind == Kind::Obfs || cfg.dial;
        let peer = known.then(|| SocketAddr::V4(SocketAddrV4::new(cfg.remote, cfg.port)));
        tracing::info!(
            link = %cfg.name, kind = cfg.kind.label(), remote = %cfg.remote, port = cfg.port,
            "the link is up"
        );
        let shared = Arc::new(Shared {
            cfg,
            carrier,
            sealer,
            tun,
            peer: Mutex::new(peer),
            sent: AtomicU64::new(0),
            start: Instant::now(),
        });
        // Tasks of their own, so sending and receiving run on two cores at once (one
        // `select!` polls them all on one thread, which then bounds the link).
        let mut out = tokio::spawn(outbound(shared.clone()));
        let mut back = tokio::spawn(inbound(shared.clone(), opener));
        let mut alive = tokio::spawn(keepalive(shared));
        let ended = tokio::select! {
            r = &mut out => r,
            r = &mut back => r,
            r = &mut alive => r,
        };
        for task in [&out, &back, &alive] {
            task.abort();
        }
        ended.context("a link task stopped")?
    }

    /// The interface's address, MTU and state (made again with the interface, so a
    /// restart of the program brings the link back whole).
    fn configure(cfg: &LinkConfig) -> Result<()> {
        let ip = |args: &[&str]| -> Result<()> {
            let out = std::process::Command::new("ip").args(args).output()?;
            if !out.status.success() {
                anyhow::bail!(
                    "ip {} failed: {}",
                    args.join(" "),
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
            Ok(())
        };
        let address = format!("{}/{}", cfg.address, cfg.prefix);
        ip(&["addr", "replace", &address, "dev", &cfg.name])?;
        ip(&[
            "link",
            "set",
            "dev",
            &cfg.name,
            "mtu",
            &cfg.mtu.to_string(),
            "up",
        ])
    }

    async fn outbound(s: Arc<Shared>) -> Result<()> {
        let mut buf = vec![0u8; 65536];
        let mut out = Vec::with_capacity(65536 + 128);
        let mut scratch = Vec::with_capacity(65536 + 64);
        loop {
            let n = s
                .tun
                .read(&mut buf)
                .await
                .context("reading the interface")?;
            if n == 0 {
                continue;
            }
            s.send(DATA, &buf[..n], &mut out, &mut scratch).await;
        }
    }

    async fn inbound(s: Arc<Shared>, mut opener: Opener) -> Result<()> {
        let mut buf = vec![0u8; 65536];
        loop {
            let (n, from) = s
                .carrier
                .recv(&mut buf)
                .await
                .context("reading the carrier")?;
            let datagram = if s.framed() {
                if n < TLS_HEADER
                    || buf[..3] != [23, 3, 3]
                    || usize::from(u16::from_be_bytes([buf[3], buf[4]])) != n - TLS_HEADER
                {
                    continue;
                }
                &mut buf[TLS_HEADER..n]
            } else {
                &mut buf[..n]
            };
            let Some((typ, packet)) = opener.open(datagram) else {
                continue;
            };
            {
                let mut peer = s.peer.lock().unwrap();
                if *peer != Some(from) {
                    if peer.is_some() {
                        tracing::info!(%from, "the other end moved");
                    }
                    *peer = Some(from);
                }
            }
            if typ == DATA {
                if let Err(e) = s.tun.write(packet) {
                    tracing::debug!(error = %e, "a packet was not delivered");
                }
            }
        }
    }

    /// Sends a keepalive at once, and again whenever nothing went for a while: it keeps
    /// NAT state open and tells a listener where this end is.
    async fn keepalive(s: Arc<Shared>) -> Result<()> {
        let mut out = Vec::with_capacity(128);
        let mut scratch = Vec::with_capacity(128);
        s.send(KEEPALIVE, &[], &mut out, &mut scratch).await;
        let mut tick = tokio::time::interval(Duration::from_secs(2));
        loop {
            tick.tick().await;
            let idle = s.start.elapsed().as_millis() as u64 - s.sent.load(Ordering::Relaxed);
            if idle >= KEEPALIVE_EVERY.as_millis() as u64 {
                s.send(KEEPALIVE, &[], &mut out, &mut scratch).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> LinkConfig {
        LinkConfig {
            name: "kz-ab12c".into(),
            kind: Kind::Obfs,
            remote: "198.51.100.7".parse().unwrap(),
            port: 24301,
            dial: true,
            secret: "ab".repeat(32),
            address: "10.79.0.1".parse().unwrap(),
            prefix: 30,
            mtu: 1420,
        }
    }

    #[test]
    fn a_config_is_checked_field_by_field() {
        assert_eq!(cfg().check().unwrap(), vec![0xab; 32]);
        let bad = |f: fn(&mut LinkConfig)| {
            let mut c = cfg();
            f(&mut c);
            c.check().is_err()
        };
        assert!(bad(|c| c.name = "eth0".into()));
        assert!(bad(|c| c.port = 0));
        assert!(bad(|c| c.prefix = 24));
        assert!(bad(|c| c.mtu = 100));
        assert!(bad(|c| c.secret = "xyz".into()));
        assert!(bad(|c| c.secret = "ab".repeat(16)));
        assert!(bad(|c| c.remote = "127.0.0.1".parse().unwrap()));
    }

    #[test]
    fn a_config_reads_back_from_toml() {
        let text = toml::to_string(&cfg()).unwrap();
        assert!(text.contains("kind = \"obfs\""));
        let back: LinkConfig = toml::from_str(&text).unwrap();
        assert_eq!(back, cfg());
    }

    #[test]
    fn the_mtus_leave_room_for_the_carrier() {
        assert_eq!(overhead(Kind::Obfs), 20 + 8 + 42 + 8);
        assert_eq!(overhead(Kind::Faketcp), 20 + 20 + 12 + 5 + 42 + 8);
        assert_eq!(overhead(Kind::Awg), 20 + 8 + 32 + 15 + 7);
    }
}
