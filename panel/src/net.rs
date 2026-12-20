//! What an agent does for a private network (GRE, IPIP, FOU or VXLAN): make the
//! `kz-` interface of a link, address it, take it down, test the path across it, and keep
//! the list so the interfaces come back after a reboot.
//!
//! A link runs between the servers' public IPv4 addresses, or between their IPv6 ones
//! (`ip6gre`, or VXLAN over IPv6). Either way the link's own addresses are a private IPv4
//! /30, so what runs across it (tunnels, an agent's link to the panel) is the same.
//!
//! A request carries **data**, never a command: every field is parsed and range-checked
//! first, the programs that run (`ip`, `ping`) get fixed arguments with the checked values,
//! and only interfaces whose names start with `kz-` are ever touched.
//!
//! [`Net::watch_round`] is ported from BackPack by Amin Mohammadi (AminMGMT),
//! https://github.com/AminMGMT/BackPack (AGPL-3.0): the keepalive pings and the firewall
//! reading of a kernel GRE link (`internal/tunnel/l3/kernelgre_linux.go`, `runKernelGRE`;
//! `internal/manage/health/grecheck.go`). See `crate::linkwatch`.
//!
//! The IPIP and FOU links ([`commands`], [`Net::fou_listen`]) are ported from C-Tunnel by
//! CIAUB, https://github.com/CIAUB/C-Tunnel (AGPL-3.0): `scripts/ctunnel-kernel.sh`
//! (`fou_args`: load `fou`, open the port for the inner protocol, `encap fou encap-sport
//! auto`; the `ipip` tunnel and its FOU option; closing the port with the tunnel).
//!
//! The user-space links (NeoObfs, FakeTCP) are no kernel interface: the agent writes the
//! link's config to `links/NAME.toml` beside its own and runs the core's `kariz link-run`
//! on it as the systemd unit `kariz-link@NAME` ([`Net::ulink_up`]), which makes the TUN
//! interface, addresses it and carries its packets (see `kariz::ulink`).

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::manage::Fut;
use crate::wire::{LinkKind, NetIface, NetSpec, NetStatus, PingReply};

/// The path most servers have between them, and what the largest MTUs are taken from.
pub const PATH_MTU: u32 = 1500;

/// GRE adds 28 bytes to every packet over IPv4: the outer IPv4 header (20) and the GRE
/// header with its key (8; every link has a key).
pub const DEFAULT_MTU: u32 = 1472;

/// What agents before 2.7.0 gave a GRE link: 4 bytes too many for a keyed GRE header (issue
/// #92). The panel keeps telling those agents this value, so that they do not make their
/// links again for nothing; a newer agent changes the MTU of a link in place.
pub const OLD_GRE_MTU: u32 = 1476;

/// VXLAN adds 50 (outer IPv4, UDP, VXLAN and the inner Ethernet header).
pub const VXLAN_MTU: u32 = 1450;

/// IPIP adds only the outer IPv4 header (20).
pub const IPIP_MTU: u32 = 1480;

/// FOU adds the outer IPv4 header (20) and UDP (8): it is IPIP with a UDP header between.
pub const FOU_MTU: u32 = 1472;

/// The UDP port FOU uses unless a network says otherwise.
pub const FOU_PORT: u16 = 5555;

/// The largest MTUs of the user-space links: what a 1500-byte path leaves after their
/// carrier and seal (`kariz::ulink::overhead`).
pub const OBFS_MTU: u32 = PATH_MTU - kariz::ulink::overhead(kariz::ulink::Kind::Obfs);
pub const FAKETCP_MTU: u32 = PATH_MTU - kariz::ulink::overhead(kariz::ulink::Kind::Faketcp);
pub const AWG_MTU: u32 = PATH_MTU - kariz::ulink::overhead(kariz::ulink::Kind::Awg);
/// The first port of a NeoObfs (UDP) or FakeTCP (TCP) network: each of its links takes a
/// port of its own from there (see `networks::link_port`).
pub const OBFS_PORT: u16 = 24400;
pub const FAKETCP_PORT: u16 = 24600;
pub const AWG_PORT: u16 = 25200;
/// The program a user-space link runs, and its systemd unit (`kariz-link@NAME`).
pub const KARIZ_CORE: &str = "/usr/local/bin/kariz";
const ULINK_UNIT: &str = "kariz-link@.service";

/// An IPv6 header is 20 bytes larger than an IPv4 one. (`ip6gre` is made without the
/// 8-byte encapsulation limit option, which many networks drop.)
pub const IPV6_EXTRA: u32 = 20;

/// The smallest MTU a link may have.
pub const MIN_MTU: u32 = 576;

/// The bytes a link of this kind adds to every packet, over IPv4 or (`v6`) IPv6.
pub fn overhead(kind: LinkKind, v6: bool) -> u32 {
    let v4 = match kind {
        LinkKind::Gre => PATH_MTU - DEFAULT_MTU,
        LinkKind::Vxlan => PATH_MTU - VXLAN_MTU,
        LinkKind::Ipip => PATH_MTU - IPIP_MTU,
        LinkKind::Fou => PATH_MTU - FOU_MTU,
        LinkKind::Obfs => PATH_MTU - OBFS_MTU,
        LinkKind::Faketcp => PATH_MTU - FAKETCP_MTU,
        LinkKind::Awg => PATH_MTU - AWG_MTU,
    };
    if v6 {
        v4 + IPV6_EXTRA
    } else {
        v4
    }
}

/// The largest MTU a link of this kind may have: what a 1500-byte path allows.
pub fn max_mtu(kind: LinkKind, v6: bool) -> u32 {
    PATH_MTU - overhead(kind, v6)
}

/// The MTU for a link of this kind over a path of `path` bytes (what [`Net::path_mtu`]
/// measured), within the limits a link may have.
pub fn mtu_for_path(kind: LinkKind, v6: bool, path: u32) -> u32 {
    path.saturating_sub(overhead(kind, v6))
        .clamp(MIN_MTU, max_mtu(kind, v6))
}

/// The UDP port VXLAN uses unless a network says otherwise (IANA's).
pub const VXLAN_PORT: u16 = 4789;

/// The largest VNI a link may take: the very last one (2^24 - 1) is the probe's.
pub const VNI_MAX: u32 = (1 << 24) - 2;

/// `kz-` and one to eight small letters or digits.
pub fn valid_ifname(name: &str) -> bool {
    name.strip_prefix("kz-").is_some_and(|rest| {
        (1..=8).contains(&rest.len())
            && rest
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    })
}

/// Whether `a` can be a server's public address: unicast, and for IPv6 not a link-local
/// one (it means nothing without the interface it is on) or an IPv4 one in IPv6 clothes.
pub fn server_addr(a: IpAddr) -> bool {
    match a {
        IpAddr::V4(v4) => {
            !(v4.is_unspecified() || v4.is_loopback() || v4.is_multicast() || v4.is_broadcast())
        }
        IpAddr::V6(v6) => {
            !(v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xffc0) == 0xfe80
                || v6.to_ipv4_mapped().is_some())
        }
    }
}

/// Whether a link runs between the servers' IPv6 addresses.
pub fn is_v6(spec: &NetSpec) -> bool {
    spec.local.parse::<IpAddr>().is_ok_and(|a| a.is_ipv6())
}

/// Checks every field of a link request; the parsed addresses come back: the two public
/// ones (both IPv4, or both IPv6) and the link's own two.
pub fn validate(spec: &NetSpec) -> Result<(IpAddr, IpAddr, Ipv4Addr, Ipv4Addr)> {
    if !valid_ifname(&spec.name) {
        bail!("the interface name must be kz- and up to eight small letters or digits");
    }
    let public = |s: &str, what: &str| -> Result<IpAddr> {
        s.parse::<IpAddr>()
            .ok()
            .with_context(|| format!("{what} is not an IP address"))
    };
    let private = |s: &str, what: &str| -> Result<Ipv4Addr> {
        s.parse::<Ipv4Addr>()
            .ok()
            .with_context(|| format!("{what} is not an IPv4 address"))
    };
    let local = public(&spec.local, "local")?;
    let remote = public(&spec.remote, "remote")?;
    let address = private(&spec.address, "address")?;
    let peer = private(&spec.peer, "peer")?;
    for (a, what) in [(local, "local"), (remote, "remote")] {
        if !server_addr(a) {
            bail!("{what} must be a unicast address of a server");
        }
    }
    if local.is_ipv6() != remote.is_ipv6() {
        bail!("local and remote must both be IPv4 or both be IPv6");
    }
    if local == remote {
        bail!("local and remote are the same address");
    }
    if !(30..=31).contains(&spec.prefix) {
        bail!("prefix must be 30 or 31");
    }
    match spec.kind {
        LinkKind::Gre => {
            if spec.key == 0 {
                bail!("the GRE key must be 1 or more");
            }
            if spec.port != 0 {
                bail!("a GRE link has no port");
            }
        }
        LinkKind::Vxlan => {
            if !(1..=VNI_MAX).contains(&spec.key) {
                bail!("the VXLAN VNI must be between 1 and {VNI_MAX}");
            }
            if spec.port == 0 {
                bail!("a VXLAN link needs a UDP port");
            }
        }
        LinkKind::Ipip => {
            if spec.port != 0 {
                bail!("an IPIP link has no port");
            }
        }
        LinkKind::Fou => {
            if spec.port == 0 {
                bail!("a FOU link needs a UDP port");
            }
        }
        LinkKind::Obfs | LinkKind::Faketcp | LinkKind::Awg => {
            if spec.port == 0 {
                bail!("a user-space link needs a port");
            }
            if spec.secret.len() != 64 || !spec.secret.bytes().all(|b| b.is_ascii_hexdigit()) {
                bail!("a user-space link needs a secret of 64 hex digits");
            }
        }
    }
    if !spec.kind.userspace() && (!spec.secret.is_empty() || spec.dial) {
        bail!("only a user-space link has a secret");
    }
    if !spec.kind.ipv6_ok() && local.is_ipv6() {
        bail!(
            "an {} link runs between IPv4 addresses only",
            spec.kind.as_str()
        );
    }
    let v6 = local.is_ipv6();
    let most = max_mtu(spec.kind, v6);
    // An older panel still sends a GRE link 1476 (see OLD_GRE_MTU): taken as it was.
    let most = if spec.kind == LinkKind::Gre && !v6 {
        most.max(OLD_GRE_MTU)
    } else {
        most
    };
    if !(MIN_MTU..=most).contains(&spec.mtu) {
        bail!("mtu must be between {MIN_MTU} and {most}");
    }
    let mask = u32::MAX << (32 - u32::from(spec.prefix));
    if u32::from(address) & mask != u32::from(peer) & mask || address == peer {
        bail!(
            "address and peer must be two different hosts of one /{}",
            spec.prefix
        );
    }
    for a in [address, peer] {
        if a.is_unspecified() || a.is_loopback() || a.is_multicast() {
            bail!("the link addresses must be private unicast addresses");
        }
    }
    Ok((local, remote, address, peer))
}

/// The `ip` invocations that make the link, in order. Any interface of that name is
/// removed first, so the same request twice (or with new addresses) is fine.
pub fn commands(spec: &NetSpec) -> Result<Vec<Vec<String>>> {
    let (local, remote, address, _) = validate(spec)?;
    let s = |x: &str| x.to_owned();
    let make = match (spec.kind, local.is_ipv6()) {
        (LinkKind::Gre, false) => vec![
            s("tunnel"),
            s("add"),
            spec.name.clone(),
            s("mode"),
            s("gre"),
            s("local"),
            local.to_string(),
            s("remote"),
            remote.to_string(),
            s("key"),
            spec.key.to_string(),
            s("ttl"),
            s("64"),
        ],
        // GRE over IPv6, with an IPv4 packet inside like the IPv4 link. Without `encaplimit
        // none` the kernel puts an 8-byte destination option in every packet, which many
        // providers drop: the link would be made and nothing would cross it.
        (LinkKind::Gre, true) => vec![
            s("link"),
            s("add"),
            spec.name.clone(),
            s("type"),
            s("ip6gre"),
            s("local"),
            local.to_string(),
            s("remote"),
            remote.to_string(),
            s("key"),
            spec.key.to_string(),
            s("hoplimit"),
            s("64"),
            s("encaplimit"),
            s("none"),
        ],
        // One peer: the kernel sends every frame to `remote`, so nothing is flooded. The
        // same over IPv6.
        // IPv4 in IPv4. It has no key: the kernel tells such tunnels apart by their two
        // addresses alone, so the panel makes one between two servers at most. Made with
        // `ip link` (netlink), which loads the `ipip` module itself; `ip tunnel` does not
        // always.
        (LinkKind::Ipip, _) => vec![
            s("link"),
            s("add"),
            spec.name.clone(),
            s("type"),
            s("ipip"),
            s("local"),
            local.to_string(),
            s("remote"),
            remote.to_string(),
            s("ttl"),
            s("64"),
        ],
        // IPIP whose packets go inside UDP to the other server's FOU port; what comes in on
        // this server's FOU port (see [`Net::fou_listen`]) is unwrapped and handed to it as
        // IPIP. The source port follows the flow, so the path can spread the flows. Not GRE
        // inside: when the receiving server's GRO merges GRE-in-FOU packets, the merged
        // packet loses its UDP-tunnel mark (GRE's GRO sets the GSO type outright) and the
        // FOU socket drops it, most of a TCP flow on Ubuntu 24.04's kernel. IPIP's GRO keeps
        // the mark. Like IPIP it has no key: one such tunnel between two addresses.
        (LinkKind::Fou, _) => vec![
            s("link"),
            s("add"),
            spec.name.clone(),
            s("type"),
            s("ipip"),
            s("local"),
            local.to_string(),
            s("remote"),
            remote.to_string(),
            s("ttl"),
            s("64"),
            s("encap"),
            s("fou"),
            s("encap-sport"),
            s("auto"),
            s("encap-dport"),
            spec.port.to_string(),
        ],
        (LinkKind::Obfs | LinkKind::Faketcp | LinkKind::Awg, _) => {
            bail!(
                "a user-space link is run by kariz-link@{}, not made with ip",
                spec.name
            )
        }
        (LinkKind::Vxlan, _) => vec![
            s("link"),
            s("add"),
            spec.name.clone(),
            s("type"),
            s("vxlan"),
            s("id"),
            spec.key.to_string(),
            s("local"),
            local.to_string(),
            s("remote"),
            remote.to_string(),
            s("dstport"),
            spec.port.to_string(),
            s("ttl"),
            s("64"),
        ],
    };
    Ok(vec![
        make,
        vec![
            s("addr"),
            s("add"),
            format!("{address}/{}", spec.prefix),
            s("dev"),
            spec.name.clone(),
        ],
        vec![
            s("link"),
            s("set"),
            spec.name.clone(),
            s("mtu"),
            spec.mtu.to_string(),
            s("up"),
        ],
    ])
}

/// The `ip` arguments that open FOU port `port` for IPIP (`ip fou add port P ipproto 4`),
/// and that close it again.
pub fn fou_add(port: u16) -> Vec<String> {
    ["fou", "add", "port", &port.to_string(), "ipproto", "4"]
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
}

pub fn fou_del(port: u16) -> Vec<String> {
    ["fou", "del", "port", &port.to_string()]
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
}

/// Whether `ip fou show` output has port `port` open for IPIP (`port 5555 ipproto 4`).
pub fn fou_open(show: &str, port: u16) -> bool {
    let want = format!("port {port} ipproto 4");
    show.lines().any(|l| l.trim() == want)
}

/// The FOU ports the links in `links` need open.
fn fou_ports<'a>(links: impl IntoIterator<Item = &'a NetSpec>) -> Vec<u16> {
    let mut ports: Vec<u16> = links
        .into_iter()
        .filter(|l| l.kind == LinkKind::Fou)
        .map(|l| l.port)
        .collect();
    ports.sort_unstable();
    ports.dedup();
    ports
}

// The average round trip in `ping`'s summary line (`rtt min/avg/max/mdev = 0.4/0.6/...`).
pub fn parse_ping(output: &str) -> Option<f64> {
    let line = output.lines().find(|l| l.contains("min/avg/max"))?;
    line.split('=')
        .nth(1)?
        .trim()
        .split('/')
        .nth(1)?
        .parse()
        .ok()
}

/// How the agent runs programs; the tests record instead.
pub trait Exec: Send + Sync {
    fn run(&self, program: &str, args: Vec<String>) -> Fut<Result<(bool, String)>>;
}

pub struct Real;

impl Exec for Real {
    fn run(&self, program: &str, args: Vec<String>) -> Fut<Result<(bool, String)>> {
        let program = program.to_owned();
        Box::pin(async move { crate::manage::run(&program, &args, Duration::from_secs(15)).await })
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct State {
    #[serde(default)]
    link: Vec<NetSpec>,
}

/// The private-network side of an agent.
pub struct Net {
    exec: Arc<dyn Exec>,
    /// Where the links are kept between runs; `None` keeps them in memory only.
    state: Option<PathBuf>,
    lock: tokio::sync::Mutex<()>,
    /// Where the kernel lists the interfaces (`/sys/class/net`).
    sys: PathBuf,
    /// Whether the far end of each link answers across it ([`Net::watch_round`]).
    watch: std::sync::Mutex<crate::linkwatch::Watch>,
    /// Where systemd's units are (`/etc/systemd/system`): `kariz-link@.service` goes there.
    units: PathBuf,
}

impl Net {
    pub fn new(state: Option<PathBuf>) -> Self {
        Self::with_exec(state, Arc::new(Real))
    }

    pub fn with_exec(state: Option<PathBuf>, exec: Arc<dyn Exec>) -> Self {
        Self {
            exec,
            state,
            lock: tokio::sync::Mutex::new(()),
            sys: PathBuf::from("/sys/class/net"),
            watch: std::sync::Mutex::default(),
            units: PathBuf::from("/etc/systemd/system"),
        }
    }

    /// Like [`Net::with_exec`], with systemd's units in `units` (for the tests).
    pub fn with_units(mut self, units: PathBuf) -> Self {
        self.units = units;
        self
    }

    /// Where the user-space links' configs are: `links/` beside the saved list.
    fn links_dir(&self) -> PathBuf {
        self.state.as_ref().and_then(|p| p.parent()).map_or_else(
            || PathBuf::from("/etc/kariz-panel/links"),
            |d| d.join("links"),
        )
    }

    async fn systemctl(&self, args: &[&str]) -> Result<()> {
        let (ok, text) = self
            .exec
            .run("systemctl", args.iter().map(|s| (*s).to_owned()).collect())
            .await?;
        if ok {
            Ok(())
        } else {
            bail!("systemctl {} failed: {}", args.join(" "), text.trim())
        }
    }

    /// The unit the user-space links run as, written (and systemd told) when it is missing
    /// or different.
    async fn ulink_unit(&self) -> Result<()> {
        let text = format!(
            "[Unit]\nDescription=Kariz private network link %i (user space)\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nExecStart={KARIZ_CORE} link-run {}/%i.toml\nRestart=always\nRestartSec=2\nLimitNOFILE=65536\n\n[Install]\nWantedBy=multi-user.target\n",
            self.links_dir().display()
        );
        let path = self.units.join(ULINK_UNIT);
        if std::fs::read_to_string(&path).ok().as_deref() != Some(text.as_str()) {
            std::fs::create_dir_all(&self.units)?;
            std::fs::write(&path, text)
                .with_context(|| format!("cannot write {}", path.display()))?;
            self.systemctl(&["daemon-reload"]).await?;
        }
        Ok(())
    }

    /// Makes a user-space link: its config (private: it holds the secret), its unit enabled
    /// (so it comes back at boot) and started again, then its interface, which the program
    /// makes and addresses once it runs.
    async fn ulink_up(&self, spec: &NetSpec) -> Result<()> {
        let (_, remote, address, _) = validate(spec)?;
        let IpAddr::V4(remote) = remote else {
            bail!("a user-space link runs between IPv4 addresses only");
        };
        let kind = match spec.kind {
            LinkKind::Obfs => kariz::ulink::Kind::Obfs,
            LinkKind::Faketcp => kariz::ulink::Kind::Faketcp,
            LinkKind::Awg => kariz::ulink::Kind::Awg,
            other => bail!("{} is not a user-space link", other.as_str()),
        };
        let cfg = kariz::ulink::LinkConfig {
            name: spec.name.clone(),
            kind,
            remote,
            port: spec.port,
            dial: spec.dial,
            secret: spec.secret.clone(),
            address,
            prefix: spec.prefix,
            mtu: spec.mtu,
        };
        cfg.check()?;
        let dir = self.links_dir();
        std::fs::create_dir_all(&dir)?;
        crate::agent::write_private(
            &dir.join(format!("{}.toml", spec.name)),
            format!(
                "# A private network link of kariz-panel, run by kariz-link@{}. Holds its secret.\n{}",
                spec.name,
                toml::to_string(&cfg)?
            )
            .as_bytes(),
        )?;
        self.ulink_unit().await?;
        let unit = format!("kariz-link@{}", spec.name);
        self.systemctl(&["enable", &unit]).await?;
        self.systemctl(&["restart", &unit]).await?;
        for _ in 0..50 {
            if self.exists(&spec.name) {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let log = self
            .exec
            .run(
                "journalctl",
                ["-u", unit.as_str(), "-n", "5", "--no-pager", "-o", "cat"]
                    .iter()
                    .map(|s| (*s).to_owned())
                    .collect(),
            )
            .await
            .map(|(_, t)| t)
            .unwrap_or_default();
        bail!("{unit} did not make its interface: {}", log.trim())
    }

    /// Takes a link's interface away: a user-space link's unit is stopped and its config
    /// removed, a kernel link's interface deleted. Already gone is fine.
    async fn remove(&self, name: &str, kind: Option<LinkKind>) {
        if kind.is_some_and(LinkKind::userspace) {
            let unit = format!("kariz-link@{name}");
            let _ = self.systemctl(&["disable", "--now", &unit]).await;
            let _ = std::fs::remove_file(self.links_dir().join(format!("{name}.toml")));
        } else {
            let _ = self
                .exec
                .run("ip", vec!["link".into(), "del".into(), name.to_owned()])
                .await;
        }
    }

    /// Like [`Net::with_exec`], with the interfaces looked for in `sys` (for the tests).
    pub fn with_sys(mut self, sys: PathBuf) -> Self {
        self.sys = sys;
        self
    }

    /// Whether the kernel has an interface of that name.
    fn exists(&self, name: &str) -> bool {
        self.sys.join(name).exists()
    }

    fn load(&self) -> State {
        self.state
            .as_ref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|t| toml::from_str(&t).ok())
            .unwrap_or_default()
    }

    fn save(&self, state: &State) -> Result<()> {
        if let Some(path) = &self.state {
            let text = format!(
                "# The private network links of this server (kariz-panel). The agent makes them\n# again when it starts.\n{}",
                toml::to_string_pretty(state)?
            );
            crate::agent::write_private(path, text.as_bytes())?;
        }
        Ok(())
    }

    async fn ip(&self, args: Vec<String>) -> Result<String> {
        let (ok, text) = self.exec.run("ip", args.clone()).await?;
        if ok {
            Ok(text)
        } else {
            bail!("ip {} failed: {}", args.join(" "), text.trim())
        }
    }

    /// Makes the interface (again, if it exists) without touching the saved list.
    async fn apply(&self, spec: &NetSpec) -> Result<()> {
        if spec.kind.userspace() {
            return self.ulink_up(spec).await;
        }
        let cmds = commands(spec)?;
        match spec.kind {
            LinkKind::Fou => self.fou_listen(spec.port).await?,
            // `ip link` loads it too; this is for a kernel that only loads it by name.
            LinkKind::Ipip => {
                let _ = self.exec.run("modprobe", vec!["ipip".into()]).await;
            }
            _ => {}
        }
        // A link of that name that is already there is replaced.
        let _ = self
            .exec
            .run("ip", vec!["link".into(), "del".into(), spec.name.clone()])
            .await;
        for cmd in cmds {
            if let Err(e) = self.ip(cmd).await {
                let _ = self
                    .exec
                    .run("ip", vec!["link".into(), "del".into(), spec.name.clone()])
                    .await;
                return Err(e);
            }
        }
        Ok(())
    }

    /// Opens FOU port `port` for IPIP, unless it is open for IPIP already (another link uses
    /// it). The `fou` module is loaded first: `ip` does not load it, and without it no FOU
    /// link can be made. A port that something else holds (a program, or FOU for another
    /// protocol) is an error: the kernel says `Address already in use` either way.
    async fn fou_listen(&self, port: u16) -> Result<()> {
        let _ = self.exec.run("modprobe", vec!["fou".into()]).await;
        if let Ok((true, open)) = self.exec.run("ip", vec!["fou".into(), "show".into()]).await {
            if fou_open(&open, port) {
                return Ok(());
            }
        }
        let (ok, text) = self.exec.run("ip", fou_add(port)).await?;
        if ok {
            Ok(())
        } else {
            bail!("ip fou add port {port} failed: {}", text.trim())
        }
    }

    /// Closes the FOU ports of `gone` that no link in `kept` uses any more.
    async fn fou_release(&self, gone: &[NetSpec], kept: &[NetSpec]) {
        let still = fou_ports(kept);
        for port in fou_ports(gone) {
            if !still.contains(&port) {
                let _ = self.exec.run("ip", fou_del(port)).await;
            }
        }
    }

    /// Makes `spec`, which the server had as `old`. When only the MTU changed and the
    /// interface is there, the MTU is set in place: making the link again would cut the
    /// traffic of every tunnel over it for a moment.
    async fn make(&self, old: Option<&NetSpec>, spec: &NetSpec) -> Result<()> {
        let only_mtu = old.is_some_and(|o| {
            o.mtu != spec.mtu
                && NetSpec {
                    mtu: spec.mtu,
                    ..o.clone()
                } == *spec
        });
        // A user-space link reads its MTU from its config when it starts: made again.
        if only_mtu && self.exists(&spec.name) && !spec.kind.userspace() {
            validate(spec)?;
            let s = |x: &str| x.to_owned();
            return self
                .ip(vec![
                    s("link"),
                    s("set"),
                    spec.name.clone(),
                    s("mtu"),
                    spec.mtu.to_string(),
                    s("up"),
                ])
                .await
                .map(|_| ());
        }
        self.apply(spec).await
    }

    pub async fn up(&self, spec: NetSpec) -> Result<()> {
        let _guard = self.lock.lock().await;
        let had = self.load().link.into_iter().find(|l| l.name == spec.name);
        self.make(had.as_ref(), &spec).await?;
        let mut state = self.load();
        state.link.retain(|l| l.name != spec.name);
        state.link.push(spec);
        self.save(&state)
    }

    /// Adds a link to the saved list without making it (a join code's link: the agent makes
    /// it when it starts, before it dials). True when the list changed: the link is new, or
    /// it was saved with other settings.
    pub fn keep(&self, spec: NetSpec) -> Result<bool> {
        validate(&spec)?;
        let mut state = self.load();
        if state.link.contains(&spec) {
            return Ok(false);
        }
        state.link.retain(|l| l.name != spec.name);
        state.link.push(spec);
        self.save(&state)?;
        Ok(true)
    }

    pub async fn down(&self, name: &str) -> Result<()> {
        if !valid_ifname(name) {
            bail!("the interface name must be kz- and up to eight small letters or digits");
        }
        let _guard = self.lock.lock().await;
        let mut state = self.load();
        let gone: Vec<NetSpec> = state
            .link
            .iter()
            .filter(|l| l.name == name)
            .cloned()
            .collect();
        state.link.retain(|l| l.name != name);
        self.save(&state)?;
        // Already gone is fine.
        self.remove(name, gone.first().map(|l| l.kind)).await;
        self.fou_release(&gone, &state.link).await;
        Ok(())
    }

    /// Makes this list the server's links: the ones not in it are removed, the missing or
    /// changed ones are made, and the ones that are already right are left alone (so
    /// reconnecting an agent does not drop a working link).
    pub async fn sync(&self, wanted: Vec<NetSpec>) -> Result<()> {
        let _guard = self.lock.lock().await;
        let state = self.load();
        for old in &state.link {
            if !wanted.iter().any(|w| w.name == old.name) {
                self.remove(&old.name, Some(old.kind)).await;
            }
        }
        let mut failed = Vec::new();
        for port in fou_ports(&wanted) {
            if let Err(e) = self.fou_listen(port).await {
                failed.push(format!("FOU port {port}: {e:#}"));
            }
        }
        for spec in &wanted {
            let had = state.link.iter().find(|l| l.name == spec.name);
            if had == Some(spec) && self.exists(&spec.name) {
                continue;
            }
            if let Err(e) = self.make(had, spec).await {
                failed.push(format!("{}: {e:#}", spec.name));
            }
        }
        self.fou_release(&state.link, &wanted).await;
        self.save(&State { link: wanted })?;
        if failed.is_empty() {
            Ok(())
        } else {
            bail!("{}", failed.join("; "))
        }
    }

    /// Makes every saved link again (the agent's start, after a reboot). Returns how many
    /// came up; the ones that did not are logged by the caller through the errors.
    ///
    /// An interface the kernel already has (the agent was only restarted, for an update) is
    /// left as it is and only set up: making it again would cut the traffic of every tunnel
    /// that runs over it for no reason.
    pub async fn restore(&self) -> Vec<(String, Result<()>)> {
        let _guard = self.lock.lock().await;
        let mut out = Vec::new();
        let saved = self.load().link;
        for port in fou_ports(&saved) {
            // A link whose interface is there still needs its port (the module may have
            // been unloaded); one that is made again opens it itself.
            let _ = self.fou_listen(port).await;
        }
        for spec in saved {
            let name = spec.name.clone();
            let made = if self.exists(&name) && validate(&spec).is_ok() {
                self.ip(vec!["link".into(), "set".into(), name.clone(), "up".into()])
                    .await
                    .map(|_| ())
            } else {
                self.apply(&spec).await
            };
            out.push((name, made));
        }
        out
    }

    /// Pings the far end of a link across it.
    pub async fn ping(&self, name: &str) -> PingReply {
        let fail = |e: String| PingReply {
            ok: false,
            rtt_ms: None,
            error: Some(e),
        };
        let Some(spec) = self.load().link.into_iter().find(|l| l.name == name) else {
            return fail("no such link".into());
        };
        if validate(&spec).is_err() {
            return fail("the saved link is not valid".into());
        }
        let args = ["-c", "3", "-W", "2", "-I", name, spec.peer.as_str()]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        match self.exec.run("ping", args).await {
            Ok((true, text)) => PingReply {
                ok: true,
                rtt_ms: parse_ping(&text),
                error: None,
            },
            Ok((false, _)) => fail("no answer across the link".into()),
            Err(e) => fail(format!("{e:#}")),
        }
    }

    fn watch(&self) -> std::sync::MutexGuard<'_, crate::linkwatch::Watch> {
        self.watch.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// One round of the links' watch ([`crate::linkwatch`]): the far end of every saved link
    /// is pinged across it, all at once, and the answers are kept for [`Net::alive`]. A GRE
    /// link that stays silent has its server's firewall read (at most once a minute) for a
    /// rule that drops GRE.
    pub async fn watch_round(&self) {
        let links: Vec<NetSpec> = self
            .load()
            .link
            .into_iter()
            .filter(|l| validate(l).is_ok())
            .collect();
        let names: Vec<String> = links.iter().map(|l| l.name.clone()).collect();
        self.watch().keep(&names, Instant::now());
        let mut pings = tokio::task::JoinSet::new();
        for l in &links {
            if !self.exists(&l.name) {
                continue;
            }
            let args: Vec<String> = [
                "-n",
                "-c",
                "1",
                "-W",
                "2",
                "-I",
                l.name.as_str(),
                l.peer.as_str(),
            ]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
            let (exec, name) = (self.exec.clone(), l.name.clone());
            pings.spawn(async move { (name, exec.run("ping", args).await) });
        }
        while let Some(done) = pings.join_next().await {
            if let Ok((name, Ok((true, text)))) = done {
                self.watch()
                    .answered(&name, parse_ping(&text), Instant::now());
            }
        }
        for l in &links {
            if !self.watch().wants_hint(&l.name, Instant::now()) {
                continue;
            }
            let tool = if is_v6(l) { "ip6tables" } else { "iptables" };
            let carried = crate::linkwatch::Carried::of(l.kind, l.port);
            let hint = match self.exec.run(tool, vec!["-S".into(), "INPUT".into()]).await {
                Ok((true, rules)) => crate::linkwatch::hint(&rules, tool, &l.remote, carried),
                _ => None,
            };
            self.watch().set_hint(&l.name, hint, Instant::now());
        }
    }

    /// What the watch found: whether the far end of each link answers.
    pub fn alive(&self) -> Vec<crate::wire::LinkAlive> {
        self.watch().report(Instant::now())
    }

    /// Whether a `size`-byte packet reaches `ip` whole: two pings of that size that may not
    /// be fragmented, and one answer is enough (one may be lost for another reason).
    async fn fits(&self, ip: IpAddr, size: u32) -> bool {
        // The ICMP payload: the packet less its IP header and the 8-byte ICMP header.
        let header = if ip.is_ipv6() { 48 } else { 28 };
        let args = [
            "-c".to_owned(),
            "2".to_owned(),
            "-i".to_owned(),
            "0.2".to_owned(),
            "-W".to_owned(),
            "1".to_owned(),
            "-M".to_owned(),
            "do".to_owned(),
            "-s".to_owned(),
            (size - header).to_string(),
            ip.to_string(),
        ];
        matches!(self.exec.run("ping", args.to_vec()).await, Ok((true, _)))
    }

    /// The path MTU to `remote`, another server's public address: the largest packet that
    /// gets there whole, found from 1500 bytes down by halving. None when not even 1280
    /// bytes get through (ICMP is filtered on the way, most likely): then nothing is known,
    /// and the link keeps the MTU of a 1500-byte path.
    pub async fn path_mtu(&self, remote: &str) -> Option<u32> {
        let ip: IpAddr = remote.parse().ok()?;
        if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
            return None;
        }
        if self.fits(ip, PATH_MTU).await {
            return Some(PATH_MTU);
        }
        let (mut fits, mut too_big) = (1280, PATH_MTU);
        if !self.fits(ip, fits).await {
            return None;
        }
        while too_big - fits > 1 {
            let mid = (fits + too_big) / 2;
            if self.fits(ip, mid).await {
                fits = mid;
            } else {
                too_big = mid;
            }
        }
        Some(fits)
    }

    /// Makes a throwaway interface with `args` (`ip` arguments that add `name`) and removes
    /// it again: whether it could be made, and why not.
    async fn probe(&self, name: &str, args: &[&str]) -> (bool, Option<String>) {
        let del = || vec!["link".to_owned(), "del".to_owned(), name.to_owned()];
        let _ = self.exec.run("ip", del()).await;
        let made = self
            .exec
            .run("ip", args.iter().map(|s| (*s).to_owned()).collect())
            .await;
        let out = match made {
            Ok((true, _)) => (true, None),
            Ok((false, text)) => (false, Some(text.trim().to_owned())),
            Err(e) => (false, Some(format!("{e:#}"))),
        };
        if out.0 {
            let _ = self.exec.run("ip", del()).await;
        }
        out
    }

    /// Whether this server can make GRE, VXLAN, IPIP and FOU interfaces, and the state of the links it
    /// keeps.
    pub async fn status(&self) -> NetStatus {
        let (gre, reason) = self
            .probe(
                "kz-probe",
                &[
                    "tunnel",
                    "add",
                    "kz-probe",
                    "mode",
                    "gre",
                    "local",
                    "192.0.2.1",
                    "remote",
                    "192.0.2.2",
                ],
            )
            .await;
        // The VNI no link takes (VNI_MAX + 1), so the probe never clashes with a link.
        let (vxlan, vxlan_reason) = self
            .probe(
                "kz-probev",
                &[
                    "link",
                    "add",
                    "kz-probev",
                    "type",
                    "vxlan",
                    "id",
                    "16777215",
                    "local",
                    "192.0.2.1",
                    "remote",
                    "192.0.2.2",
                    "dstport",
                    "4789",
                ],
            )
            .await;
        // The same over IPv6 (documentation addresses: nothing is ever sent to them). A
        // kernel without IPv6, or without `ip6_gre`, says no here.
        let (gre6, gre6_reason) = self
            .probe(
                "kz-probe6",
                &[
                    "link",
                    "add",
                    "kz-probe6",
                    "type",
                    "ip6gre",
                    "local",
                    "2001:db8::1",
                    "remote",
                    "2001:db8::2",
                    "encaplimit",
                    "none",
                ],
            )
            .await;
        let (vxlan6, vxlan6_reason) = self
            .probe(
                "kz-probev6",
                &[
                    "link",
                    "add",
                    "kz-probev6",
                    "type",
                    "vxlan",
                    "id",
                    "16777215",
                    "local",
                    "2001:db8::1",
                    "remote",
                    "2001:db8::2",
                    "dstport",
                    "4790",
                ],
            )
            .await;
        // IPIP has no key: the probe's documentation addresses are never a link's. The
        // module is loaded first, as for a link.
        let _ = self.exec.run("modprobe", vec!["ipip".into()]).await;
        let (ipip, ipip_reason) = self
            .probe(
                "kz-probei",
                &[
                    "link",
                    "add",
                    "kz-probei",
                    "type",
                    "ipip",
                    "local",
                    "192.0.2.1",
                    "remote",
                    "192.0.2.2",
                ],
            )
            .await;
        // FOU needs the `fou` module, which `ip` does not load. Another remote than the
        // IPIP probe's: the two would be the same tunnel to the kernel.
        let _ = self.exec.run("modprobe", vec!["fou".into()]).await;
        let (fou, fou_reason) = self
            .probe(
                "kz-probef",
                &[
                    "link",
                    "add",
                    "kz-probef",
                    "type",
                    "ipip",
                    "local",
                    "192.0.2.1",
                    "remote",
                    "192.0.2.3",
                    "encap",
                    "fou",
                    "encap-sport",
                    "auto",
                    "encap-dport",
                    "5555",
                ],
            )
            .await;
        // A user-space link needs a TUN device and a core that runs one.
        let (ulink, ulink_reason) = if !std::path::Path::new("/dev/net/tun").exists() {
            (
                false,
                Some("no /dev/net/tun (the tun module, or a container without it)".to_owned()),
            )
        } else {
            match self
                .exec
                .run(KARIZ_CORE, vec!["link-run".into(), "--help".into()])
                .await
            {
                Ok((true, _)) => (true, None),
                _ => (
                    false,
                    Some(format!(
                        "{KARIZ_CORE} has no link-run: update Kariz on this server"
                    )),
                ),
            }
        };
        let links = self
            .load()
            .link
            .into_iter()
            .map(|l| {
                let base = format!("/sys/class/net/{}", l.name);
                let exists = std::path::Path::new(&base).exists();
                let up = std::fs::read_to_string(format!("{base}/operstate"))
                    .map(|s| s.trim() != "down")
                    .unwrap_or(false);
                NetIface {
                    name: l.name,
                    address: l.address,
                    exists,
                    up: exists && up,
                }
            })
            .collect();
        NetStatus {
            gre,
            reason,
            vxlan,
            vxlan_reason,
            gre6,
            gre6_reason,
            vxlan6,
            vxlan6_reason,
            ipip: Some(ipip),
            ipip_reason,
            fou: Some(fou),
            fou_reason,
            ulink: Some(ulink),
            ulink_reason,
            links,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    fn spec() -> NetSpec {
        NetSpec {
            name: "kz-a1b2c".into(),
            local: "203.0.113.5".into(),
            remote: "198.51.100.7".into(),
            key: 4242,
            address: "10.77.0.1".into(),
            peer: "10.77.0.2".into(),
            prefix: 30,
            mtu: DEFAULT_MTU,
            kind: LinkKind::Gre,
            port: 0,
            secret: String::new(),
            dial: false,
        }
    }

    fn vxlan() -> NetSpec {
        NetSpec {
            key: 7,
            mtu: VXLAN_MTU,
            kind: LinkKind::Vxlan,
            port: VXLAN_PORT,
            ..spec()
        }
    }

    /// Records what would run, and answers as told.
    #[derive(Default)]
    struct Fake {
        calls: Mutex<Vec<String>>,
        fail_on: Option<&'static str>,
        ping: &'static str,
    }

    impl Exec for Fake {
        fn run(&self, program: &str, args: Vec<String>) -> Fut<Result<(bool, String)>> {
            let line = format!("{program} {}", args.join(" "));
            self.calls.lock().unwrap().push(line.clone());
            let fail = self.fail_on.is_some_and(|f| line.contains(f));
            let out = if program == "ping" {
                self.ping.to_owned()
            } else {
                String::new()
            };
            Box::pin(async move { Ok((!fail, out)) })
        }
    }

    fn calls(fake: &Fake) -> Vec<String> {
        fake.calls.lock().unwrap().clone()
    }

    #[test]
    fn a_link_makes_three_fixed_ip_commands_from_checked_values() {
        let cmds = commands(&spec()).unwrap();
        let lines: Vec<String> = cmds.iter().map(|c| c.join(" ")).collect();
        assert_eq!(
            lines,
            vec![
                "tunnel add kz-a1b2c mode gre local 203.0.113.5 remote 198.51.100.7 key 4242 ttl 64",
                "addr add 10.77.0.1/30 dev kz-a1b2c",
                "link set kz-a1b2c mtu 1472 up",
            ]
        );
    }

    #[test]
    fn a_vxlan_link_makes_one_peer_vxlan_interface_on_its_port() {
        let lines: Vec<String> = commands(&vxlan())
            .unwrap()
            .iter()
            .map(|c| c.join(" "))
            .collect();
        assert_eq!(
            lines,
            vec![
                "link add kz-a1b2c type vxlan id 7 local 203.0.113.5 remote 198.51.100.7 dstport 4789 ttl 64",
                "addr add 10.77.0.1/30 dev kz-a1b2c",
                "link set kz-a1b2c mtu 1450 up",
            ]
        );
        let other = NetSpec {
            port: 8472,
            ..vxlan()
        };
        assert!(commands(&other).unwrap()[0]
            .join(" ")
            .contains("dstport 8472"));
    }

    fn ipip() -> NetSpec {
        NetSpec {
            mtu: IPIP_MTU,
            kind: LinkKind::Ipip,
            ..spec()
        }
    }

    fn fou() -> NetSpec {
        NetSpec {
            mtu: FOU_MTU,
            kind: LinkKind::Fou,
            port: FOU_PORT,
            ..spec()
        }
    }

    #[test]
    fn an_ipip_link_is_a_keyless_ipip_tunnel_of_mtu_1480() {
        let lines: Vec<String> = commands(&ipip())
            .unwrap()
            .iter()
            .map(|c| c.join(" "))
            .collect();
        assert_eq!(
            lines,
            vec![
                "link add kz-a1b2c type ipip local 203.0.113.5 remote 198.51.100.7 ttl 64",
                "addr add 10.77.0.1/30 dev kz-a1b2c",
                "link set kz-a1b2c mtu 1480 up",
            ]
        );
        assert_eq!(max_mtu(LinkKind::Ipip, false), 1480);
        // no port, and IPv4 only
        assert!(validate(&NetSpec { port: 5, ..ipip() }).is_err());
        let v6 = NetSpec {
            local: "2001:db8:1::5".into(),
            remote: "2001:db8:2::7".into(),
            mtu: 1400,
            ..ipip()
        };
        assert!(format!("{:#}", validate(&v6).unwrap_err()).contains("IPv4 addresses only"));
    }

    #[test]
    fn a_fou_link_is_ipip_inside_udp_to_its_port_of_mtu_1472() {
        let lines: Vec<String> = commands(&fou())
            .unwrap()
            .iter()
            .map(|c| c.join(" "))
            .collect();
        assert_eq!(
            lines,
            vec![
                "link add kz-a1b2c type ipip local 203.0.113.5 remote 198.51.100.7 ttl 64 encap fou encap-sport auto encap-dport 5555",
                "addr add 10.77.0.1/30 dev kz-a1b2c",
                "link set kz-a1b2c mtu 1472 up",
            ]
        );
        assert_eq!(max_mtu(LinkKind::Fou, false), 1472);
        assert!(
            validate(&NetSpec { port: 0, ..fou() }).is_err(),
            "a port is needed"
        );
        assert!(validate(&NetSpec { mtu: 1473, ..fou() }).is_err());
    }

    #[tokio::test]
    async fn a_fou_link_opens_its_port_once_and_closes_it_with_the_last_link() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("net.toml");
        let fake = Arc::new(Fake::default());
        let net = Net::with_exec(Some(file.clone()), fake.clone());
        net.up(fou()).await.unwrap();
        let c = calls(&fake);
        let at = |line: &str| c.iter().position(|x| x == line).unwrap();
        assert!(at("modprobe fou") < at("ip fou add port 5555 ipproto 4"));
        assert!(c
            .iter()
            .any(|x| x.starts_with("ip link add kz-a1b2c type ipip")));
        assert!(
            at("ip fou add port 5555 ipproto 4")
                < c.iter().position(|x| x.starts_with("ip link add")).unwrap()
        );
        let second = NetSpec {
            name: "kz-b2".into(),
            key: 4243,
            address: "10.77.0.5".into(),
            peer: "10.77.0.6".into(),
            ..fou()
        };
        net.up(second).await.unwrap();
        net.down("kz-a1b2c").await.unwrap();
        assert!(
            !calls(&fake).iter().any(|x| x.starts_with("ip fou del")),
            "another link still uses the port"
        );
        net.down("kz-b2").await.unwrap();
        assert_eq!(calls(&fake).last().unwrap(), "ip fou del port 5555");
        // a port that cannot be opened (for another reason than being open already)
        let open = Arc::new(Fake {
            fail_on: Some("fou add"),
            ..Fake::default()
        });
        let net = Net::with_exec(None, open.clone());
        assert!(
            net.up(fou()).await.is_err(),
            "a port that cannot be opened fails the link"
        );
    }

    #[test]
    fn a_fou_port_is_open_for_ipip_only_when_listed_so() {
        let show = "port 5555 ipproto 4\nport 6000 gue\nport 7000 ipproto 47\n";
        assert!(fou_open(show, 5555));
        assert!(!fou_open(show, 6000), "open for another protocol");
        assert!(!fou_open(show, 7000), "open for GRE");
        assert!(!fou_open(show, 555));
        assert!(!fou_open("", 5555));
    }

    #[tokio::test]
    async fn sync_closes_the_fou_port_no_wanted_link_uses() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("net.toml");
        let fake = Arc::new(Fake::default());
        let net = Net::with_exec(Some(file.clone()), fake.clone());
        net.up(fou()).await.unwrap();
        net.sync(vec![spec()]).await.unwrap();
        assert!(calls(&fake).contains(&"ip fou del port 5555".to_owned()));
        let before = calls(&fake).len();
        net.sync(vec![NetSpec {
            name: "kz-x".into(),
            ..fou()
        }])
        .await
        .unwrap();
        assert!(calls(&fake)[before..].contains(&"ip fou add port 5555 ipproto 4".to_owned()));
    }

    fn gre6() -> NetSpec {
        NetSpec {
            local: "2001:db8:1::5".into(),
            remote: "2001:db8:2::7".into(),
            mtu: max_mtu(LinkKind::Gre, true),
            ..spec()
        }
    }

    #[test]
    fn a_link_over_ipv6_is_ip6gre_without_the_encapsulation_limit() {
        let lines: Vec<String> = commands(&gre6())
            .unwrap()
            .iter()
            .map(|c| c.join(" "))
            .collect();
        assert_eq!(
            lines,
            vec![
                "link add kz-a1b2c type ip6gre local 2001:db8:1::5 remote 2001:db8:2::7 key 4242 hoplimit 64 encaplimit none",
                "addr add 10.77.0.1/30 dev kz-a1b2c",
                "link set kz-a1b2c mtu 1452 up",
            ],
            "the link's own addresses stay IPv4"
        );
        assert!(is_v6(&gre6()) && !is_v6(&spec()));
        // VXLAN over IPv6 is the same interface with IPv6 ends
        let vx6 = NetSpec {
            local: "2001:db8:1::5".into(),
            remote: "2001:db8:2::7".into(),
            mtu: max_mtu(LinkKind::Vxlan, true),
            ..vxlan()
        };
        assert_eq!(
            commands(&vx6).unwrap()[0].join(" "),
            "link add kz-a1b2c type vxlan id 7 local 2001:db8:1::5 remote 2001:db8:2::7 dstport 4789 ttl 64"
        );
        assert_eq!(vx6.mtu, 1430);
    }

    #[test]
    fn a_link_over_ipv6_is_checked_for_its_own_limits() {
        let bad = |f: &dyn Fn(&mut NetSpec)| {
            let mut s = gre6();
            f(&mut s);
            validate(&s).is_err()
        };
        assert!(!bad(&|_| ()));
        // 20 bytes more header than over IPv4, and no old allowance
        assert!(bad(&|s| s.mtu = 1453));
        assert!(bad(&|s| s.mtu = OLD_GRE_MTU));
        // both ends the same family
        assert!(bad(&|s| s.remote = "198.51.100.7".into()));
        // a server's address, not a link-local, loopback, multicast or IPv4-mapped one
        for addr in ["fe80::1", "::1", "::", "ff02::1", "::ffff:198.51.100.7"] {
            assert!(bad(&|s| s.remote = addr.into()), "{addr}");
        }
        assert!(bad(&|s| s.remote = s.local.clone()));
        // the link's own addresses are IPv4 /30s over IPv6 too
        assert!(bad(&|s| s.address = "fd00::1".into()));
        assert_eq!(overhead(LinkKind::Gre, true), 48);
        assert_eq!(overhead(LinkKind::Vxlan, true), 70);
        assert_eq!(mtu_for_path(LinkKind::Gre, true, 1400), 1352);
    }

    #[test]
    fn a_vxlan_link_is_checked_for_its_own_limits() {
        let bad = |f: &dyn Fn(&mut NetSpec)| {
            let mut s = vxlan();
            f(&mut s);
            validate(&s).is_err()
        };
        assert!(validate(&vxlan()).is_ok());
        assert!(bad(&|s| s.port = 0), "VXLAN needs a port");
        assert!(bad(&|s| s.key = 0));
        assert!(bad(&|s| s.key = 1 << 24), "a VNI has 24 bits");
        assert!(bad(&|s| s.key = VNI_MAX + 1), "the probe's VNI");
        assert!(!bad(&|s| s.key = VNI_MAX));
        assert!(bad(&|s| s.mtu = 1476), "VXLAN needs 50 bytes, not 24");
        // and a GRE link has no port
        let mut gre = spec();
        gre.port = 4789;
        assert!(validate(&gre).is_err());
    }

    #[test]
    fn a_gre_spec_is_written_as_before_and_an_old_one_reads_as_gre() {
        // An agent older than VXLAN refuses fields it does not know: a GRE link must not
        // carry the new ones, and a list saved before them must still read.
        let text = toml::to_string(&spec()).unwrap();
        assert!(!text.contains("kind") && !text.contains("port"), "{text}");
        let back: NetSpec = toml::from_str(&text).unwrap();
        assert_eq!(back, spec());
        let json = serde_json::to_string(&vxlan()).unwrap();
        assert!(json.contains(r#""kind":"vxlan""#) && json.contains(r#""port":4789"#));
        assert_eq!(serde_json::from_str::<NetSpec>(&json).unwrap(), vxlan());
    }

    #[test]
    fn every_field_is_checked() {
        let bad = |f: &dyn Fn(&mut NetSpec)| {
            let mut s = spec();
            f(&mut s);
            validate(&s).is_err()
        };
        assert!(bad(&|s| s.name = "eth0".into()), "only kz- names");
        assert!(bad(&|s| s.name = "kz-".into()));
        assert!(bad(&|s| s.name = "kz-toolongname".into()));
        assert!(bad(&|s| s.name = "kz-a b".into()));
        assert!(bad(&|s| s.name = "kz-A1".into()));
        assert!(bad(&|s| s.name = "kz-a;reboot".into()));
        assert!(bad(&|s| s.local = "127.0.0.1".into()));
        assert!(bad(&|s| s.remote = "0.0.0.0".into()));
        assert!(bad(&|s| s.remote = "224.0.0.1".into()));
        assert!(bad(&|s| s.remote = "$(reboot)".into()));
        assert!(bad(&|s| s.remote = s.local.clone()));
        assert!(bad(&|s| s.local = "::1".into()));
        assert!(bad(&|s| s.key = 0));
        assert!(bad(&|s| s.mtu = 1500), "GRE needs room for its header");
        // what an older panel still sends (4 bytes too many) is taken; one more is not
        assert!(!bad(&|s| s.mtu = OLD_GRE_MTU));
        assert!(bad(&|s| s.mtu = OLD_GRE_MTU + 1));
        assert!(bad(&|s| s.mtu = 100));
        assert!(bad(&|s| s.prefix = 24));
        assert!(
            bad(&|s| s.peer = "10.77.0.9".into()),
            "peer outside the /30"
        );
        assert!(bad(&|s| s.peer = s.address.clone()));
        assert!(bad(&|s| s.address = "127.0.0.1".into()));
        assert!(validate(&spec()).is_ok());
        let mut p2p = spec();
        (p2p.prefix, p2p.address, p2p.peer) = (31, "10.77.0.0".into(), "10.77.0.1".into());
        assert!(validate(&p2p).is_ok());
    }

    #[test]
    fn a_join_codes_link_is_kept_once_and_replaced_when_it_changes() {
        let dir = tempfile::tempdir().unwrap();
        let fake = Arc::new(Fake::default());
        let net = Net::with_exec(Some(dir.path().join("net.toml")), fake.clone());
        assert!(net.keep(spec()).unwrap(), "a new link");
        assert!(!net.keep(spec()).unwrap(), "the same one again");
        let moved = NetSpec {
            remote: "198.51.100.8".into(),
            ..spec()
        };
        assert!(net.keep(moved.clone()).unwrap(), "new settings");
        assert_eq!(net.load().link, vec![moved]);
        // Nothing ran: the agent makes it when it starts.
        assert!(calls(&fake).is_empty());
        assert!(net
            .keep(NetSpec {
                name: "eth0".into(),
                ..spec()
            })
            .is_err());
    }

    #[test]
    fn interface_names() {
        for good in ["kz-a", "kz-a1b2c", "kz-12345678"] {
            assert!(valid_ifname(good), "{good}");
        }
        for bad in [
            "kz",
            "kz-",
            "eth0",
            "kz-123456789",
            "kz-a-b",
            "wg0",
            "kz_a",
            "",
        ] {
            assert!(!valid_ifname(bad), "{bad}");
        }
    }

    #[test]
    fn ping_output_is_read() {
        let out = "3 packets transmitted, 3 received, 0% packet loss, time 2003ms\nrtt min/avg/max/mdev = 0.412/0.598/0.821/0.170 ms\n";
        assert_eq!(parse_ping(out), Some(0.598));
        assert_eq!(parse_ping("100% packet loss"), None);
    }

    #[tokio::test]
    async fn up_replaces_an_old_link_runs_the_commands_and_keeps_the_list() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("net.toml");
        let fake = Arc::new(Fake::default());
        let net = Net::with_exec(Some(file.clone()), fake.clone());
        net.up(spec()).await.unwrap();
        let c = calls(&fake);
        assert_eq!(c[0], "ip link del kz-a1b2c", "an old one is removed first");
        assert!(c[1].starts_with("ip tunnel add kz-a1b2c mode gre"));
        assert_eq!(c.len(), 4);
        // the same link twice is one entry in the list
        net.up(spec()).await.unwrap();
        let saved = std::fs::read_to_string(&file).unwrap();
        assert_eq!(saved.matches("[[link]]").count(), 1);
        assert!(saved.contains("kz-a1b2c") && saved.contains("4242"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[tokio::test]
    async fn a_step_that_fails_removes_the_half_made_interface_and_saves_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("net.toml");
        let fake = Arc::new(Fake {
            fail_on: Some("addr add"),
            ..Fake::default()
        });
        let net = Net::with_exec(Some(file.clone()), fake.clone());
        let err = net.up(spec()).await.unwrap_err();
        assert!(format!("{err:#}").contains("addr add"));
        assert_eq!(calls(&fake).last().unwrap(), "ip link del kz-a1b2c");
        assert!(!file.exists());
        // a bad request runs nothing at all
        let mut bad = spec();
        bad.name = "eth0".into();
        let before = calls(&fake).len();
        assert!(net.up(bad).await.is_err());
        assert_eq!(calls(&fake).len(), before);
    }

    #[tokio::test]
    async fn down_forgets_the_link_and_only_touches_kz_interfaces() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("net.toml");
        let fake = Arc::new(Fake::default());
        let net = Net::with_exec(Some(file.clone()), fake.clone());
        net.up(spec()).await.unwrap();
        net.down("kz-a1b2c").await.unwrap();
        assert_eq!(calls(&fake).last().unwrap(), "ip link del kz-a1b2c");
        assert_eq!(
            std::fs::read_to_string(&file)
                .unwrap()
                .matches("[[link]]")
                .count(),
            0
        );
        let before = calls(&fake).len();
        assert!(net.down("eth0").await.is_err());
        assert!(net.down("lo").await.is_err());
        assert_eq!(
            calls(&fake).len(),
            before,
            "nothing ran for a name that is not ours"
        );
    }

    #[tokio::test]
    async fn saved_links_come_back_at_start() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("net.toml");
        Net::with_exec(Some(file.clone()), Arc::new(Fake::default()))
            .up(spec())
            .await
            .unwrap();
        // a fresh agent process, after a reboot
        let fake = Arc::new(Fake::default());
        let after = Net::with_exec(Some(file), fake.clone());
        let done = after.restore().await;
        assert_eq!(done.len(), 1);
        assert!(done[0].1.is_ok());
        assert!(calls(&fake)
            .iter()
            .any(|c| c.starts_with("ip tunnel add kz-a1b2c")));
    }

    #[tokio::test]
    async fn a_restart_leaves_an_interface_that_is_already_there_alone() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("net.toml");
        Net::with_exec(Some(file.clone()), Arc::new(Fake::default()))
            .up(spec())
            .await
            .unwrap();
        // The agent restarts and the kernel still has the interface: it is only set up, so
        // the tunnels over it do not lose their connections for an update.
        let sys = dir.path().join("sys");
        std::fs::create_dir_all(sys.join("kz-a1b2c")).unwrap();
        let fake = Arc::new(Fake::default());
        let after = Net::with_exec(Some(file.clone()), fake.clone()).with_sys(sys.clone());
        let done = after.restore().await;
        assert!(done.len() == 1 && done[0].1.is_ok());
        assert_eq!(calls(&fake), vec!["ip link set kz-a1b2c up".to_owned()]);
        // After a reboot it is not there, and it is made again.
        let fake = Arc::new(Fake::default());
        let reboot = Net::with_exec(Some(file), fake.clone()).with_sys(dir.path().join("empty"));
        assert!(reboot.restore().await[0].1.is_ok());
        assert!(calls(&fake)
            .iter()
            .any(|c| c.starts_with("ip tunnel add kz-a1b2c mode gre")));
    }

    fn obfs() -> NetSpec {
        NetSpec {
            mtu: OBFS_MTU,
            kind: LinkKind::Obfs,
            port: 24401,
            secret: "5a".repeat(32),
            dial: true,
            ..spec()
        }
    }

    #[test]
    fn a_user_space_link_is_checked_and_never_made_with_ip() {
        assert!(validate(&obfs()).is_ok());
        assert!(validate(&NetSpec {
            secret: "xy".repeat(32),
            ..obfs()
        })
        .is_err());
        assert!(validate(&NetSpec {
            secret: String::new(),
            ..obfs()
        })
        .is_err());
        assert!(validate(&NetSpec { port: 0, ..obfs() }).is_err());
        assert!(validate(&NetSpec {
            mtu: OBFS_MTU + 1,
            ..obfs()
        })
        .is_err());
        assert!(
            validate(&NetSpec {
                secret: "5a".repeat(32),
                ..spec()
            })
            .is_err(),
            "a GRE link has no secret"
        );
        assert!(commands(&obfs()).is_err());
        // checked when it is compiled: the MTUs follow the carriers' overheads
        const { assert!(FAKETCP_MTU < OBFS_MTU && OBFS_MTU < FOU_MTU && AWG_MTU < OBFS_MTU) };
        assert!(validate(&NetSpec {
            kind: LinkKind::Awg,
            mtu: AWG_MTU,
            ..obfs()
        })
        .is_ok());
        assert!(validate(&NetSpec {
            kind: LinkKind::Awg,
            mtu: AWG_MTU + 1,
            ..obfs()
        })
        .is_err());
    }

    #[tokio::test]
    async fn a_user_space_link_runs_as_its_unit_and_is_stopped_with_it() {
        let dir = tempfile::tempdir().unwrap();
        let (file, units, sys) = (
            dir.path().join("net.toml"),
            dir.path().join("units"),
            dir.path().join("sys"),
        );
        // the unit's program makes the interface: here it is there at once
        std::fs::create_dir_all(sys.join("kz-a1b2c")).unwrap();
        let fake = Arc::new(Fake::default());
        let net = Net::with_exec(Some(file.clone()), fake.clone())
            .with_sys(sys)
            .with_units(units.clone());
        net.up(obfs()).await.unwrap();
        let config = dir.path().join("links/kz-a1b2c.toml");
        let cfg: kariz::ulink::LinkConfig =
            toml::from_str(&std::fs::read_to_string(&config).unwrap()).unwrap();
        assert_eq!(cfg.kind, kariz::ulink::Kind::Obfs);
        assert_eq!((cfg.port, cfg.dial, cfg.mtu), (24401, true, OBFS_MTU));
        assert_eq!(cfg.remote.to_string(), "198.51.100.7");
        assert_eq!(cfg.address.to_string(), "10.77.0.1");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&config).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0, "the config holds the secret");
        }
        let unit = std::fs::read_to_string(units.join("kariz-link@.service")).unwrap();
        assert!(unit.contains(&format!(
            "{KARIZ_CORE} link-run {}/%i.toml",
            dir.path().join("links").display()
        )));
        let ran = calls(&fake);
        assert_eq!(
            ran,
            vec![
                "systemctl daemon-reload",
                "systemctl enable kariz-link@kz-a1b2c",
                "systemctl restart kariz-link@kz-a1b2c",
            ]
        );
        assert!(
            !ran.iter().any(|c| c.starts_with("ip ")),
            "no kernel interface"
        );
        // taken down: the unit stops and the config (with its secret) goes
        let fake2 = Arc::new(Fake::default());
        Net::with_exec(Some(file), fake2.clone())
            .with_units(units)
            .down("kz-a1b2c")
            .await
            .unwrap();
        assert_eq!(
            calls(&fake2),
            vec!["systemctl disable --now kariz-link@kz-a1b2c"]
        );
        assert!(!config.exists());
    }

    #[tokio::test]
    async fn a_new_mtu_is_set_in_place_and_anything_else_makes_the_link_again() {
        let dir = tempfile::tempdir().unwrap();
        let sys = dir.path().join("sys");
        std::fs::create_dir_all(sys.join("kz-a1b2c")).unwrap();
        let fake = Arc::new(Fake::default());
        let net = Net::with_exec(Some(dir.path().join("net.toml")), fake.clone()).with_sys(sys);
        net.up(spec()).await.unwrap();
        let smaller = NetSpec {
            mtu: 1372,
            ..spec()
        };
        // up: only the MTU changes, so the interface stays (and so do the tunnels over it)
        let before = calls(&fake).len();
        net.up(smaller.clone()).await.unwrap();
        assert_eq!(
            calls(&fake)[before..],
            ["ip link set kz-a1b2c mtu 1372 up".to_owned()]
        );
        assert_eq!(net.load().link, vec![smaller.clone()]);
        // sync (an agent that reconnects, or an update from 1476): the same
        let before = calls(&fake).len();
        net.sync(vec![spec()]).await.unwrap();
        assert_eq!(
            calls(&fake)[before..],
            ["ip link set kz-a1b2c mtu 1472 up".to_owned()]
        );
        // another remote is another link: it is made again
        let before = calls(&fake).len();
        net.up(NetSpec {
            remote: "198.51.100.8".into(),
            ..spec()
        })
        .await
        .unwrap();
        assert!(calls(&fake)[before..]
            .iter()
            .any(|c| c.starts_with("ip tunnel add")));
    }

    /// A path that lets packets of up to `mtu` bytes through (none: ICMP is dropped).
    struct Path {
        mtu: Option<u32>,
        pings: Mutex<u32>,
    }

    impl Exec for Path {
        fn run(&self, program: &str, args: Vec<String>) -> Fut<Result<(bool, String)>> {
            assert_eq!(program, "ping");
            *self.pings.lock().unwrap() += 1;
            let at = args.iter().position(|a| a == "-s").unwrap();
            assert!(args.contains(&"do".to_owned()), "never fragmented");
            let header = if args.last().unwrap().contains(':') {
                48
            } else {
                28
            };
            let size = args[at + 1].parse::<u32>().unwrap() + header;
            let ok = self.mtu.is_some_and(|m| size <= m);
            Box::pin(async move { Ok((ok, String::new())) })
        }
    }

    #[tokio::test]
    async fn the_path_mtu_is_found_by_halving_and_unknown_when_icmp_is_dropped() {
        for (path, remote, found) in [
            (Some(1500), "198.51.100.7", Some(1500)),
            (Some(1400), "198.51.100.7", Some(1400)),
            (Some(1372), "2001:db8::7", Some(1372)),
            (Some(1280), "198.51.100.7", Some(1280)),
            (Some(1000), "198.51.100.7", None),
            (None, "198.51.100.7", None),
        ] {
            let fake = Arc::new(Path {
                mtu: path,
                pings: Mutex::new(0),
            });
            let net = Net::with_exec(None, fake.clone());
            assert_eq!(net.path_mtu(remote).await, found, "{path:?}");
            assert!(*fake.pings.lock().unwrap() <= 10, "a short search");
        }
        // only another server's unicast address is pinged
        let fake = Arc::new(Path {
            mtu: Some(1500),
            pings: Mutex::new(0),
        });
        let net = Net::with_exec(None, fake.clone());
        for bad in [
            "127.0.0.1",
            "0.0.0.0",
            "::1",
            "ff02::1",
            "-c",
            "host.example",
        ] {
            assert_eq!(net.path_mtu(bad).await, None, "{bad}");
        }
        assert_eq!(*fake.pings.lock().unwrap(), 0);
    }

    #[tokio::test]
    async fn the_watch_pings_each_link_across_it_and_reads_the_firewall_of_a_silent_one() {
        let dir = tempfile::tempdir().unwrap();
        let sys = dir.path().join("sys");
        let state = dir.path().join("net.toml");
        let fake = Arc::new(Fake {
            ping: "rtt min/avg/max/mdev = 1.0/2.5/4.0/0.5 ms\n",
            ..Fake::default()
        });
        let net = Net::with_exec(Some(state.clone()), fake.clone()).with_sys(sys.clone());
        net.up(spec()).await.unwrap();
        // No interface in the kernel: nothing to ping across, and nothing has answered.
        net.watch_round().await;
        assert!(!calls(&fake).iter().any(|c| c.starts_with("ping -n")));
        assert!(!net.alive()[0].alive);

        std::fs::create_dir_all(sys.join("kz-a1b2c")).unwrap();
        net.watch_round().await;
        let alive = net.alive();
        assert_eq!(alive.len(), 1);
        assert!(alive[0].alive);
        assert_eq!(alive[0].rtt_ms, Some(2.5));
        assert!(calls(&fake).contains(&"ping -n -c 1 -W 2 -I kz-a1b2c 10.77.0.2".to_owned()));

        // The far end is silent: this server's firewall is read for a cause (it has no
        // rules here, so none is named).
        let fake = Arc::new(Fake {
            fail_on: Some("ping -n"),
            ..Fake::default()
        });
        let net = Net::with_exec(Some(state), fake.clone()).with_sys(sys);
        net.watch_round().await;
        let alive = net.alive();
        assert!(!alive[0].alive);
        assert_eq!(alive[0].hint, None);
        assert!(calls(&fake).contains(&"iptables -S INPUT".to_owned()));
        // Read once a minute, not every round.
        net.watch_round().await;
        let reads = calls(&fake)
            .iter()
            .filter(|c| c.starts_with("iptables"))
            .count();
        assert_eq!(reads, 1);
    }

    #[tokio::test]
    async fn the_path_test_pings_the_peer_through_the_interface() {
        let fake = Arc::new(Fake {
            ping: "rtt min/avg/max/mdev = 1.0/2.5/4.0/0.5 ms\n",
            ..Fake::default()
        });
        let net = Net::with_exec(None, fake.clone());
        assert!(!net.ping("kz-a1b2c").await.ok, "unknown until it is up");
        net.up(spec()).await.unwrap();
        // without a state file the list is not kept, so the ping cannot find it
        assert!(!net.ping("kz-a1b2c").await.ok);
        let dir = tempfile::tempdir().unwrap();
        let net = Net::with_exec(Some(dir.path().join("net.toml")), fake.clone());
        net.up(spec()).await.unwrap();
        let r = net.ping("kz-a1b2c").await;
        assert!(r.ok);
        assert_eq!(r.rtt_ms, Some(2.5));
        assert_eq!(
            calls(&fake).last().unwrap(),
            "ping -c 3 -W 2 -I kz-a1b2c 10.77.0.2"
        );
        let blocked = Net::with_exec(
            Some(dir.path().join("net.toml")),
            Arc::new(Fake {
                fail_on: Some("ping"),
                ..Fake::default()
            }),
        );
        assert!(!blocked.ping("kz-a1b2c").await.ok);
    }

    #[tokio::test]
    async fn status_says_whether_gre_can_be_made() {
        let ok = Net::with_exec(None, Arc::new(Fake::default()));
        assert!(ok.status().await.gre);
        let fake = Arc::new(Fake {
            fail_on: Some("tunnel add"),
            ..Fake::default()
        });
        let no = Net::with_exec(None, fake).status().await;
        assert!(!no.gre && no.reason.is_some());
        assert!(no.vxlan, "VXLAN is probed on its own");
    }

    #[tokio::test]
    async fn status_says_whether_vxlan_can_be_made_and_cleans_up_its_probe() {
        let fake = Arc::new(Fake::default());
        let ok = Net::with_exec(None, fake.clone()).status().await;
        assert!(ok.gre && ok.vxlan);
        let c = calls(&fake);
        assert!(c
            .iter()
            .any(|l| l.starts_with("ip link add kz-probev type vxlan id 16777215")));
        assert!(c.contains(&"ip link del kz-probev".to_owned()));
        let no = Net::with_exec(
            None,
            Arc::new(Fake {
                fail_on: Some("type vxlan"),
                ..Fake::default()
            }),
        )
        .status()
        .await;
        assert!(no.gre && !no.vxlan && no.vxlan_reason.is_some());
        assert!(!no.vxlan6 && no.gre6, "VXLAN over IPv6 needs VXLAN");
    }

    #[tokio::test]
    async fn status_says_whether_links_over_ipv6_can_be_made() {
        let fake = Arc::new(Fake::default());
        let ok = Net::with_exec(None, fake.clone()).status().await;
        assert!(ok.gre6 && ok.vxlan6);
        let c = calls(&fake);
        assert!(c.iter().any(|l| l
            == "ip link add kz-probe6 type ip6gre local 2001:db8::1 remote 2001:db8::2 encaplimit none"));
        assert!(c
            .iter()
            .any(|l| l.starts_with("ip link add kz-probev6 type vxlan")
                && l.contains("local 2001:db8::1")));
        for probe in ["kz-probe6", "kz-probev6"] {
            assert!(
                c.contains(&format!("ip link del {probe}")),
                "{probe} is removed"
            );
        }
        // a kernel without ip6_gre (or without IPv6): no, with why, and IPv4 GRE still yes
        let no = Net::with_exec(
            None,
            Arc::new(Fake {
                fail_on: Some("type ip6gre"),
                ..Fake::default()
            }),
        )
        .status()
        .await;
        assert!(no.gre && !no.gre6 && no.gre6_reason.is_some() && no.vxlan6);
    }
}
