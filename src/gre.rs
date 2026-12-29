//! Ported in part from C-Tunnel by CIAUB, https://github.com/CIAUB/C-Tunnel (AGPL-3.0):
//! `scripts/ctunnel-kernel.sh` (`fw_apply` and `fw_clear`: port forwards over a kernel
//! tunnel with DNAT and SNAT, TCP MSS clamping, and every rule tagged with the tunnel's
//! name so it can be found and removed). And from BackPack by Amin Mohammadi (AminMGMT),
//! https://github.com/AminMGMT/BackPack (AGPL-3.0): `internal/tunnel/l3/kernelgre_linux.go`
//! (a GRE link has no handshake, so the other end is pinged across it). Rewritten for Kariz.
//!
//! `transport = "gre"`: a tunnel that the kernel carries. The two servers already share a
//! GRE link of a private network (the panel made it: a `kz-` interface with a /30 on each
//! side), so nothing has to be dialed, sealed or copied here. The entry side has the kernel
//! forward each port to the exit side's address on the link:
//!
//! - `nat PREROUTING`: a user's packet to the port is sent to `EXIT:TARGET_PORT` (DNAT);
//! - `nat POSTROUTING`: it leaves over the link from the entry side's own address on it
//!   (SNAT), so the answers come back the same way;
//! - `filter FORWARD`: those packets are let through (and counted, for the traffic);
//! - `mangle FORWARD`: TCP's MSS is clamped to the link's MTU;
//! - `filter INPUT`: what arrives over the link is let in (on both sides).
//!
//! Every rule carries the comment `kariz-gre:NAME`. They are put in when the tunnel starts,
//! and taken out when it stops (and at the next start, after a run that was killed). The
//! service on the exit server must listen on all its addresses (`0.0.0.0`) or on its address
//! on the link: the packets reach it at that address, not at 127.0.0.1.
//!
//! The process stays running to keep the rules, to say whether the other side answers
//! (pings across the link, like every other tunnel's "connected"), to count the traffic
//! and the connections of each port from the rules' counters and the kernel's connection
//! tracking, and to check now and then that the service on the exit server takes connections.
//!
//! The tunnel's speed test (`kariz speedtest`, the panel's) has no Kariz connection to run
//! over, so it gets one of its own across the link: the exit side listens on its address on
//! the link (`tunnel.listen`, such as `10.77.0.2:3080`) for plain `tcp` Kariz connections
//! with the tunnel's token, which answer speed test streams like any exit side; the entry
//! side's control socket dials it there. Its data crosses the same GRE link as the users'.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use bytes::Bytes;
use tokio::task::JoinSet;
use tracing::{info, warn};

use crate::channel::{self, Channel};
use crate::config::{Config, ForwardProtocol, Role, TransportKind};
use crate::conntrack::{self, Flow};
use crate::crypto::Crypto;
use crate::entry::{HEALTH_EVERY, HEALTH_FIRST, HEALTH_WAIT};
use crate::stats::{ProbeOutcome, Stats};
use crate::transport::{Dialer, Settings};

/// How often the other side is pinged across the link.
pub const PING_EVERY: Duration = Duration::from_secs(3);

/// Pings in a row that get no answer before the other side counts as gone: 15 s of
/// silence. One lost ping says nothing on a path that loses a packet in twenty (between
/// Iran and abroad, often): counting each as the link going down made it flap every few
/// minutes while the users' traffic went on.
pub const DOWN_AFTER: u32 = 5;

/// Whether the other side answers, from the pings across the link: it goes only after
/// [`DOWN_AFTER`] misses in a row, and is back at the first answer.
#[derive(Debug, Default)]
struct Answers {
    /// It answered at least once, and has not stopped since.
    up: bool,
    misses: u32,
}

/// What a ping changed.
#[derive(Debug, PartialEq, Eq)]
enum Change {
    None,
    Up,
    Down,
}

impl Answers {
    fn note(&mut self, answered: bool) -> Change {
        if answered {
            self.misses = 0;
            if !self.up {
                self.up = true;
                return Change::Up;
            }
            return Change::None;
        }
        self.misses = self.misses.saturating_add(1);
        // Never answered yet: said at once (a link that never worked is no flap).
        if self.misses == DOWN_AFTER || (!self.up && self.misses == 1) {
            let was = self.up;
            self.up = false;
            if was || self.misses == 1 {
                return Change::Down;
            }
        }
        Change::None
    }

    /// Whether a miss now is to be told (the other side counts as gone).
    fn gone(&self) -> bool {
        !self.up && self.misses > 0
    }
}

/// How often the rules are checked to still be there (a firewall reload, `ufw reload` or
/// Docker, can take them away).
const CHECK_EVERY: Duration = Duration::from_secs(10);

/// How often the open connections are counted, at most: the kernel's whole table is read
/// for it. On a server with so many that it takes long, it is done less often, so it never
/// takes more than about a twentieth of one CPU.
const CONNECTIONS_EVERY: Duration = Duration::from_secs(4);

/// The tables the rules go in, and are looked for in.
const TABLES: [&str; 3] = ["filter", "nat", "mangle"];

/// This side's place on the GRE link: the interface, its own address and the other side's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    pub dev: String,
    pub local: Ipv4Addr,
    pub peer: Ipv4Addr,
}

/// One port the entry side forwards: where users come in, the exit side's port, and the
/// protocols.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Port {
    /// `None`: every address of this server.
    pub address: Option<Ipv4Addr>,
    pub port: u16,
    pub target_port: u16,
    pub protocol: ForwardProtocol,
}

/// One iptables rule: its table and what follows `-t TABLE` (`-A` or `-I`, the chain, ...).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub table: &'static str,
    pub args: Vec<String>,
}

/// The comment every rule of the tunnel `name` carries.
pub fn tag(name: &str) -> String {
    format!("kariz-gre:{name}")
}

/// Whether a rule line of `iptables -S` (or `-S -v`) is one of the tunnel's: its comment is
/// the tag, or the tag and a `:` suffix (the counting rules).
pub fn is_ours(line: &str, tag: &str) -> bool {
    let mut words = line.split_whitespace();
    while let Some(w) = words.next() {
        if w == "--comment" {
            if let Some(c) = words.next() {
                let c = c.trim_matches('"');
                return c == tag || c.strip_prefix(tag).is_some_and(|r| r.starts_with(':'));
            }
        }
    }
    false
}

/// The comment of the rule that counts forward `i` in one direction.
fn count_tag(tag: &str, i: usize, up: bool) -> String {
    format!("{tag}:f{i}:{}", if up { "up" } else { "down" })
}

/// The comment of the rule that sends forward `i`'s users to the exit side. The `nat` table
/// sees the first packet of a connection only, so its counter is the number of connections.
fn new_tag(tag: &str, i: usize) -> String {
    format!("{tag}:f{i}:new")
}

fn protocols(p: ForwardProtocol) -> &'static [&'static str] {
    match p {
        ForwardProtocol::Tcp => &["tcp"],
        ForwardProtocol::Udp => &["udp"],
        ForwardProtocol::TcpUdp => &["tcp", "udp"],
    }
}

fn rule(table: &'static str, args: &[&str]) -> Rule {
    Rule {
        table,
        args: args.iter().map(|s| (*s).to_owned()).collect(),
    }
}

/// The rules of one side, in the order they are put in.
pub fn rules(role: Role, name: &str, link: &Link, ports: &[Port]) -> Vec<Rule> {
    let tag = tag(name);
    let dev = link.dev.as_str();
    let (local, peer) = (link.local.to_string(), link.peer.to_string());
    let peer32 = format!("{peer}/32");
    let mut out = vec![rule(
        "filter",
        &[
            "-I",
            "INPUT",
            "-i",
            dev,
            "-m",
            "comment",
            "--comment",
            &tag,
            "-j",
            "ACCEPT",
        ],
    )];
    if role == Role::Exit {
        return out;
    }
    for (i, p) in ports.iter().enumerate() {
        let (port, target) = (p.port.to_string(), p.target_port.to_string());
        let to = format!("{peer}:{target}");
        let (up, down) = (count_tag(&tag, i, true), count_tag(&tag, i, false));
        let new = new_tag(&tag, i);
        for proto in protocols(p.protocol) {
            out.push(rule(
                "filter",
                &[
                    "-I",
                    "FORWARD",
                    "-o",
                    dev,
                    "-d",
                    &peer32,
                    "-p",
                    proto,
                    "--dport",
                    &target,
                    "-m",
                    "comment",
                    "--comment",
                    &up,
                    "-j",
                    "ACCEPT",
                ],
            ));
            out.push(rule(
                "filter",
                &[
                    "-I",
                    "FORWARD",
                    "-i",
                    dev,
                    "-s",
                    &peer32,
                    "-p",
                    proto,
                    "--sport",
                    &target,
                    "-m",
                    "comment",
                    "--comment",
                    &down,
                    "-j",
                    "ACCEPT",
                ],
            ));
            let mut dnat = vec!["-A", "PREROUTING", "-p", proto];
            let address = p.address.map(|a| a.to_string());
            match &address {
                Some(a) => dnat.extend(["-d", a.as_str()]),
                None => dnat.extend(["-m", "addrtype", "--dst-type", "LOCAL"]),
            }
            dnat.extend([
                "--dport",
                &port,
                "-m",
                "comment",
                "--comment",
                &new,
                "-j",
                "DNAT",
                "--to-destination",
                &to,
            ]);
            out.push(rule("nat", &dnat));
        }
    }
    out.push(rule(
        "nat",
        &[
            "-A",
            "POSTROUTING",
            "-o",
            dev,
            "-d",
            &peer32,
            "-m",
            "comment",
            "--comment",
            &tag,
            "-j",
            "SNAT",
            "--to-source",
            &local,
        ],
    ));
    for way in ["-o", "-i"] {
        out.push(rule(
            "mangle",
            &[
                "-A",
                "FORWARD",
                way,
                dev,
                "-p",
                "tcp",
                "--tcp-flags",
                "SYN,RST",
                "SYN",
                "-m",
                "comment",
                "--comment",
                &tag,
                "-j",
                "TCPMSS",
                "--clamp-mss-to-pmtu",
            ],
        ));
    }
    out
}

/// The entry side's ports, from its `[[forward]]` rules (checked by the config already).
pub fn ports(config: &Config) -> Result<Vec<Port>> {
    config
        .forward
        .iter()
        .map(|f| {
            let listen: SocketAddr = f
                .listen
                .parse()
                .with_context(|| format!("forward {}", f.listen))?;
            let target: SocketAddr = f
                .target
                .parse()
                .with_context(|| format!("forward {}", f.target))?;
            let address = match listen.ip() {
                IpAddr::V4(a) if !a.is_unspecified() => Some(a),
                _ => None,
            };
            Ok(Port {
                address,
                port: listen.port(),
                target_port: target.port(),
                protocol: f.protocol,
            })
        })
        .collect()
}

/// The host of `host:port`, `host`, or `[host]:port`.
fn host_of(addr: &str) -> &str {
    let host = if addr.starts_with('[') {
        addr.split(']').next().unwrap_or(addr)
    } else {
        addr.rsplit_once(':').map_or(addr, |(h, _)| h)
    };
    host.trim_start_matches('[')
}

/// The entry side's place on the link, from `ip -4 -o route get PEER`: the route to the exit
/// side's address must go straight out of an interface (no gateway).
pub fn parse_route(peer: Ipv4Addr, text: &str) -> Result<Link> {
    let words: Vec<&str> = text.split_whitespace().collect();
    let after = |key: &str| {
        words
            .windows(2)
            .find(|w| w[0] == key)
            .map(|w| w[1].to_owned())
    };
    if after("via").is_some() {
        bail!(
            "{peer} is reached through a gateway, not over a private network link of this server: make the \
             link first (the panel's private network)"
        );
    }
    let dev = after("dev").ok_or_else(|| anyhow!("no route to {peer}"))?;
    if dev == "lo" {
        bail!("{peer} is an address of this server: tunnel.remote is the exit side's");
    }
    let local = after("src")
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| anyhow!("the route to {peer} has no source address"))?;
    Ok(Link { dev, local, peer })
}

/// The exit side's place on the link, from `ip -4 -o addr show`: the interface with the
/// address `local`, and the other host of its /30 (or /31).
pub fn parse_addrs(local: Ipv4Addr, text: &str) -> Result<Link> {
    for line in text.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        let Some(i) = words.iter().position(|w| *w == "inet") else {
            continue;
        };
        let Some((addr, prefix)) = words.get(i + 1).and_then(|a| a.split_once('/')) else {
            continue;
        };
        if addr.parse::<Ipv4Addr>().ok() != Some(local) {
            continue;
        }
        let dev = words
            .get(1)
            .map(|d| {
                d.trim_end_matches(':')
                    .split('@')
                    .next()
                    .unwrap_or(d)
                    .to_owned()
            })
            .ok_or_else(|| anyhow!("cannot read the interface of {local}"))?;
        let bits = u32::from(local);
        let peer = match prefix {
            "31" => bits ^ 1,
            "30" => {
                let net = bits & !3;
                if bits == net + 1 {
                    net + 2
                } else {
                    net + 1
                }
            }
            _ => {
                bail!("{local}/{prefix} on {dev} is not a link between two servers (a /30 or /31)")
            }
        };
        return Ok(Link {
            dev,
            local,
            peer: Ipv4Addr::from(peer),
        });
    }
    bail!("no interface of this server has {local}: make the link first (a GRE, IPIP or FOU link of the panel's private network)")
}

/// The rule lines of `iptables -S` that are the tunnel's, as `-D` arguments that remove them.
pub fn removals(text: &str, tag: &str) -> Vec<Vec<String>> {
    text.lines()
        .filter(|l| l.starts_with("-A ") && is_ours(l, tag))
        .map(|l| {
            let mut args: Vec<String> = l
                .split_whitespace()
                .map(|w| w.trim_matches('"').to_owned())
                .collect();
            // `-S -v` puts the counters in the line: `-c PACKETS BYTES` (before `-j`).
            if let Some(c) = args.iter().position(|w| w == "-c") {
                args.drain(c..(c + 3).min(args.len()));
            }
            args[0] = "-D".into();
            args
        })
        .collect()
}

/// What a rule counted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Counted {
    pub comment: String,
    pub udp: bool,
    pub packets: u64,
    pub bytes: u64,
}

/// What each counting rule of `iptables -S CHAIN -v` counted.
pub fn counters(text: &str) -> Vec<Counted> {
    text.lines()
        .filter_map(|l| {
            let words: Vec<&str> = l.split_whitespace().collect();
            let comment = words
                .windows(2)
                .find(|w| w[0] == "--comment")
                .map(|w| w[1].trim_matches('"').to_owned())?;
            let (packets, bytes) = words
                .windows(3)
                .find(|w| w[0] == "-c")
                .and_then(|w| Some((w[1].parse().ok()?, w[2].parse().ok()?)))?;
            Some(Counted {
                comment,
                udp: words.windows(2).any(|w| w == ["-p", "udp"]),
                packets,
                bytes,
            })
        })
        .collect()
}

/// Up and down bytes of forward `i` from the counters (both protocols of a `tcp+udp` rule).
fn forward_bytes(counts: &[Counted], tag: &str, i: usize) -> (u64, u64) {
    let of = |comment: String| {
        counts
            .iter()
            .filter(|c| c.comment == comment)
            .map(|c| c.bytes)
            .sum()
    };
    (of(count_tag(tag, i, true)), of(count_tag(tag, i, false)))
}

/// TCP connections and UDP flows of forward `i` since its rules were put in.
fn forward_new(counts: &[Counted], tag: &str, i: usize) -> (u64, u64) {
    let new = new_tag(tag, i);
    let of = |udp: bool| {
        counts
            .iter()
            .filter(|c| c.comment == new && c.udp == udp)
            .map(|c| c.packets)
            .sum()
    };
    (of(false), of(true))
}

/// A counter that starts again at 0 when its rule is put back (after a firewall reload),
/// kept growing.
#[derive(Debug, Default, Clone, Copy)]
struct Grown {
    before: u64,
    last: u64,
}

impl Grown {
    fn note(&mut self, now: u64) -> u64 {
        if now < self.last {
            self.before += self.last;
        }
        self.last = now;
        self.before + now
    }
}

async fn run_out(program: &str, args: &[String]) -> Result<String> {
    let out = tokio::process::Command::new(program)
        .args(args)
        .kill_on_drop(true)
        .output()
        .await
        .with_context(|| format!("cannot run {program}"))?;
    if !out.status.success() {
        bail!(
            "{program} {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn strings(args: &[&str]) -> Vec<String> {
    args.iter().map(|s| (*s).to_owned()).collect()
}

/// Puts one rule in (`iptables -w`: waits for the lock another tool holds).
async fn apply(r: &Rule) -> Result<()> {
    let mut args = strings(&["-w", "10", "-t", r.table]);
    args.extend(r.args.iter().cloned());
    run_out("iptables", &args).await.map(|_| ())
}

/// Takes every rule of the tunnel out, in every table. Blocking: it also runs when the
/// tunnel stops (the guard's `Drop`), where nothing can be awaited.
fn clear_blocking(tag: &str) {
    for table in TABLES {
        let Ok(out) = std::process::Command::new("iptables")
            .args(["-w", "10", "-t", table, "-S"])
            .output()
        else {
            return;
        };
        for args in removals(&String::from_utf8_lossy(&out.stdout), tag) {
            let _ = std::process::Command::new("iptables")
                .args(["-w", "10", "-t", table])
                .args(&args)
                .output();
        }
    }
}

/// While it lives, the tunnel's rules are in; dropping it (the tunnel stopping, or failing
/// to start) takes them out.
struct Installed {
    tag: String,
}

impl Drop for Installed {
    fn drop(&mut self) {
        clear_blocking(&self.tag);
        info!("gre: the forwarding rules are removed");
    }
}

/// The tunnel's name: its config file's (`/etc/kariz/NAME.toml`), which the rules are
/// tagged with.
fn name_of(config: &Config) -> String {
    config
        .path
        .as_ref()
        .and_then(|p| p.file_stem())
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| {
            !s.is_empty()
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
        .unwrap_or_else(|| "tunnel".into())
}

/// This side's place on the link.
async fn discover(config: &Config) -> Result<Link> {
    match config.role {
        Role::Entry => {
            let remote = config.tunnel.remote.as_deref().unwrap_or_default();
            let peer: Ipv4Addr = host_of(remote).parse().context("tunnel.remote")?;
            let text = run_out(
                "ip",
                &strings(&["-4", "-o", "route", "get", &peer.to_string()]),
            )
            .await?;
            parse_route(peer, &text)
        }
        Role::Exit => {
            let listen = config.tunnel.listen.as_deref().unwrap_or_default();
            let local: Ipv4Addr = host_of(listen).parse().context("tunnel.listen")?;
            let text = run_out("ip", &strings(&["-4", "-o", "addr", "show"])).await?;
            parse_addrs(local, &text)
        }
    }
}

/// The round trip `ping -q` measured, from its last line: `rtt min/avg/max/mdev =
/// 71.3/71.3/71.3/0.0 ms` (BusyBox: `round-trip min/avg/max = ...`).
fn round_trip(text: &str) -> Option<Duration> {
    let (_, numbers) = text
        .lines()
        .find(|l| l.contains("min/avg"))?
        .split_once('=')?;
    let ms: f64 = numbers.trim().split('/').nth(1)?.trim().parse().ok()?;
    (ms.is_finite() && ms >= 0.0).then(|| Duration::from_secs_f64(ms / 1000.0))
}

/// Pings the other side across the link: whether it answers, and how long it took.
async fn ping(link: &Link) -> Option<Option<Duration>> {
    let args = strings(&[
        "-n",
        "-q",
        "-c",
        "1",
        "-W",
        "2",
        "-I",
        &link.dev,
        &link.peer.to_string(),
    ]);
    let text = run_out("ping", &args).await.ok()?;
    Some(round_trip(&text))
}

/// Turns on IPv4 forwarding: the entry side's kernel forwards the users' packets to the
/// link. It is left on when the tunnel stops (another tunnel or service may need it).
fn enable_forwarding() -> Result<()> {
    let path = "/proc/sys/net/ipv4/ip_forward";
    if std::fs::read_to_string(path).is_ok_and(|v| v.trim() == "1") {
        return Ok(());
    }
    std::fs::write(path, "1").context("cannot turn on net.ipv4.ip_forward")?;
    info!("gre: turned on IPv4 forwarding (net.ipv4.ip_forward = 1)");
    Ok(())
}

/// Puts all the rules in; on an error the ones already in are left for the caller's guard.
async fn install(rules: &[Rule]) -> Result<()> {
    for r in rules {
        apply(r).await.with_context(|| {
            "cannot add a firewall rule (iptables, with the nat table and the comment, addrtype \
             and TCPMSS matches, is needed)"
        })?;
    }
    Ok(())
}

/// How many of the tunnel's rules are in now.
async fn count_ours(tag: &str) -> usize {
    let mut n = 0;
    for table in TABLES {
        if let Ok(text) = run_out("iptables", &strings(&["-w", "10", "-t", table, "-S"])).await {
            n += text
                .lines()
                .filter(|l| l.starts_with("-A ") && is_ours(l, tag))
                .count();
        }
    }
    n
}

/// The config of the speed test's own Kariz connection across the link: plain `tcp` without
/// mux, the tunnel's token and addresses, no forwards and no control socket of its own.
fn speedtest_config(config: &Config) -> Config {
    let mut c = config.clone();
    c.tunnel.transport = TransportKind::Tcp;
    c.tunnel.mux.enabled = Some(false);
    c.forward.clear();
    c.path = None;
    c.control.socket = None;
    c
}

/// The entry side's way to the exit side's speed test listener: each speed test stream is a
/// Kariz connection across the link, opened with its request.
#[allow(clippy::type_complexity)]
fn speedtest_opener(
    config: &Config,
) -> Result<
    impl Fn(
            Bytes,
        )
            -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<Channel>> + Send>>
        + Send
        + Sync
        + 'static,
> {
    let speed = speedtest_config(config);
    let remote = speed.tunnel.remote.clone().unwrap_or_default();
    let tuning = speed.tuning();
    let dialer = Arc::new(Dialer::new(
        &Settings::new(&speed.tunnel, speed.kcp()),
        &remote,
        &tuning,
    )?);
    let crypto = Crypto::new(&speed.tunnel.token, speed.tunnel.encryption).with_mux(false);
    let wait = tuning.dial_timeout + tuning.handshake_timeout;
    Ok(move |open: Bytes| {
        let (dialer, crypto) = (dialer.clone(), crypto.clone());
        Box::pin(async move {
            tokio::time::timeout(wait, async {
                let mut link = channel::connect(&dialer, &crypto, &open).await?;
                crate::proto::read_status(&mut link).await?;
                Ok(Channel::Link(link))
            })
            .await
            .map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "the exit side's speed test listener did not answer across the GRE link",
                )
            })?
        })
            as std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<Channel>> + Send>>
    })
}

/// Runs one side of a `gre` tunnel until it is stopped.
pub async fn run(config: Config) -> Result<()> {
    let name = name_of(&config);
    let tag = tag(&name);
    let stats = Stats::new(&config);
    let link = discover(&config).await?;
    let ports = if config.role == Role::Entry {
        ports(&config)?
    } else {
        Vec::new()
    };
    let rules = rules(config.role, &name, &link, &ports);

    // A run that was killed left its rules behind.
    clear_blocking(&tag);
    if config.role == Role::Entry {
        enable_forwarding()?;
    }
    let _installed = Installed { tag: tag.clone() };
    install(&rules).await?;
    info!(
        dev = %link.dev,
        local = %link.local,
        peer = %link.peer,
        ports = ports.len(),
        "gre: the kernel forwards this tunnel over the link (unencrypted)"
    );

    let mut tasks: JoinSet<Result<()>> = JoinSet::new();
    match config.role {
        // The control socket: status, and speed tests across the link.
        Role::Entry =>
        {
            #[cfg(unix)]
            if let Some(socket) = config.control_socket() {
                tasks.spawn(crate::control::serve(
                    socket,
                    Some(speedtest_opener(&config)?),
                    stats.clone(),
                ));
            }
        }
        Role::Exit => {
            #[cfg(unix)]
            if let Some(socket) = config.control_socket() {
                tasks.spawn(crate::control::serve(
                    socket,
                    None::<crate::control::NoOpen>,
                    stats.clone(),
                ));
            }
            // The speed test's listener on the link address.
            if config.tunnel.speedtest {
                tasks.spawn(crate::exit::run(speedtest_config(&config)));
            }
        }
    }

    if config.role == Role::Entry {
        let meter = Arc::new(Meter::new(&tag, &link, &ports, &stats));
        tasks.spawn(count_connections(meter.clone()));
        stats.refresh_with(move || {
            let meter = meter.clone();
            async move { meter.read_traffic().await }
        });
        tasks.spawn(health(stats.clone(), link.peer, tcp_targets(&ports)));
    }

    let mut answers = Answers::default();
    let mut checked = Instant::now();
    loop {
        let answered = ping(&link).await;
        let change = answers.note(answered.is_some());
        if let Some(rtt) = answered {
            stats.peer.answered(rtt);
        } else if answers.gone() {
            stats.peer.silent(&format_args!(
                "no answer from {} across {}: check the other side's tunnel and that nothing \
                 between the two servers drops GRE (IP protocol 47)",
                link.peer, link.dev
            ));
        }
        match change {
            Change::Up => {
                info!(peer = %link.peer, dev = %link.dev, "gre: the other side answers across the link")
            }
            Change::Down if answers.misses >= DOWN_AFTER => warn!(
                peer = %link.peer,
                dev = %link.dev,
                secs = u64::from(DOWN_AFTER) * PING_EVERY.as_secs(),
                "gre: the other side stopped answering"
            ),
            _ => {}
        }
        if checked.elapsed() >= CHECK_EVERY {
            checked = Instant::now();
            if count_ours(&tag).await < rules.len() {
                warn!("gre: some forwarding rules were removed (a firewall reload?): putting them back");
                clear_blocking(&tag);
                if let Err(e) = install(&rules).await {
                    warn!(error = %format!("{e:#}"), "gre: could not put the rules back");
                }
            }
        }
        if let Some(Ok(Err(e))) = tasks.try_join_next() {
            warn!(error = %format!("{e:#}"), "gre: the control socket or the speed test listener stopped");
        }
        tokio::time::sleep(PING_EVERY).await;
    }
}

/// Reads what the kernel counted for the tunnel's ports.
struct Meter {
    tag: String,
    link: Link,
    ports: Vec<Port>,
    stats: Arc<Stats>,
    /// Per forward: bytes up and down, TCP connections and UDP flows.
    grown: tokio::sync::Mutex<Vec<[Grown; 4]>>,
}

/// Open TCP connections and UDP flows of each port, from the kernel's table: the ones asked
/// for at the port and answered across the link. The health check's own (made here, to the
/// link's address itself) are not users.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Open {
    tcp: u64,
    udp: u64,
}

fn note_open(open: &mut [Open], ports: &[Port], peer: Ipv4Addr, kept: u32, f: &Flow) {
    if f.reply_src != peer || f.orig_dst == peer || !f.is_open(kept) {
        return;
    }
    let udp = f.proto == conntrack::UDP;
    let place = ports.iter().position(|p| {
        p.port == f.orig_port
            && p.target_port == f.reply_port
            && p.address.map_or(true, |a| a == f.orig_dst)
            && if udp {
                p.protocol.has_udp()
            } else {
                p.protocol.has_tcp()
            }
    });
    if let Some(o) = place.and_then(|i| open.get_mut(i)) {
        *if udp { &mut o.udp } else { &mut o.tcp } += 1;
    }
}

impl Meter {
    fn new(tag: &str, link: &Link, ports: &[Port], stats: &Arc<Stats>) -> Self {
        Self {
            tag: tag.to_owned(),
            link: link.clone(),
            ports: ports.to_vec(),
            stats: stats.clone(),
            grown: tokio::sync::Mutex::new(vec![Default::default(); ports.len()]),
        }
    }

    /// The bytes of each forward and its connections so far, from the rules' counters.
    async fn read_traffic(&self) {
        // Held while they are read, so an older reading never comes after a newer one.
        let mut grown = self.grown.lock().await;
        let list = |table: &'static str, chain: &'static str| async move {
            let args = strings(&["-w", "1", "-t", table, "-S", chain, "-v"]);
            run_out("iptables", &args).await.map(|t| counters(&t))
        };
        let (moved, new) = tokio::join!(list("filter", "FORWARD"), list("nat", "PREROUTING"));
        for (i, (f, g)) in self.stats.forwards.iter().zip(grown.iter_mut()).enumerate() {
            if let Ok(counts) = &moved {
                let (up, down) = forward_bytes(counts, &self.tag, i);
                f.traffic.up.store(g[0].note(up), Relaxed);
                f.traffic.down.store(g[1].note(down), Relaxed);
            }
            if let Ok(counts) = &new {
                let (tcp, udp) = forward_new(counts, &self.tag, i);
                f.kernel_totals(g[2].note(tcp), g[3].note(udp));
            }
        }
    }

    /// Counts the open connections of each forward. Blocking.
    fn read_connections(&self) -> std::io::Result<()> {
        let mut open = vec![Open::default(); self.ports.len()];
        let kept = conntrack::established_timeout();
        conntrack::each_flow(|f| note_open(&mut open, &self.ports, self.link.peer, kept, &f))?;
        for (f, o) in self.stats.forwards.iter().zip(open) {
            f.kernel_open(o.tcp, o.udp);
        }
        Ok(())
    }
}

/// Keeps the number of open connections, for the tunnel's whole life.
async fn count_connections(meter: Arc<Meter>) -> Result<()> {
    let mut told = false;
    loop {
        let started = Instant::now();
        let m = meter.clone();
        let read = tokio::task::spawn_blocking(move || m.read_connections()).await?;
        if let Err(e) = read {
            if !std::mem::replace(&mut told, true) {
                warn!(error = %e, "gre: the kernel's connection table could not be read; open connections are not counted");
            }
        }
        tokio::time::sleep(CONNECTIONS_EVERY.max(started.elapsed() * 20)).await;
    }
}

/// The exit side's TCP ports, once each.
fn tcp_targets(ports: &[Port]) -> Vec<u16> {
    let mut out: Vec<u16> = Vec::new();
    for p in ports.iter().filter(|p| p.protocol.has_tcp()) {
        if !out.contains(&p.target_port) {
            out.push(p.target_port);
        }
    }
    out
}

const SILENT: &str = "the other side does not answer across the link";

/// What connecting across the link to `to`, a port of the exit server, says.
fn reached(
    tried: std::io::Result<()>,
    link_answers: bool,
    to: SocketAddr,
) -> (ProbeOutcome, Option<String>) {
    match tried {
        Ok(()) => (ProbeOutcome::Ok, None),
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => (
            ProbeOutcome::TargetFailed,
            Some(format!(
                "{to} refused the connection: is the service on the exit server running, and \
                 does it listen on 0.0.0.0 or {}, not only on 127.0.0.1?",
                to.ip()
            )),
        ),
        Err(e) if link_answers => (
            ProbeOutcome::TargetFailed,
            Some(format!(
                "the exit server answers, but not on {to} ({e}): does a firewall there drop it?"
            )),
        ),
        Err(_) => (ProbeOutcome::Failed, Some(SILENT.to_owned())),
    }
}

/// Checks every [`HEALTH_EVERY`] that a user gets through, like every other tunnel's health
/// probe: connects across the link to each of the exit side's ports in turn. With only UDP
/// ports, whether the link answers is what can be said.
async fn health(stats: Arc<Stats>, peer: Ipv4Addr, targets: Vec<u16>) -> Result<()> {
    tokio::time::sleep(HEALTH_FIRST).await;
    let mut turn = 0;
    loop {
        if targets.is_empty() {
            let rtt = stats.peer.answers();
            let (outcome, error) = match rtt {
                Some(_) => (ProbeOutcome::Ok, None),
                None => (ProbeOutcome::Failed, Some(SILENT.to_owned())),
            };
            stats.probe.record("", outcome, rtt.flatten(), error);
        } else {
            let to = SocketAddr::from((peer, targets[turn % targets.len()]));
            turn = turn.wrapping_add(1);
            let started = Instant::now();
            let tried = tokio::time::timeout(HEALTH_WAIT, tokio::net::TcpStream::connect(to)).await;
            let took = started.elapsed();
            let tried = tried.unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into()));
            let (outcome, error) = reached(tried.map(drop), stats.peer.answers().is_some(), to);
            let took = (outcome == ProbeOutcome::Ok).then_some(took);
            stats.probe.record(&to.to_string(), outcome, took, error);
        }
        tokio::time::sleep(HEALTH_EVERY).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link() -> Link {
        Link {
            dev: "kz-3c809".into(),
            local: "10.77.0.1".parse().unwrap(),
            peer: "10.77.0.2".parse().unwrap(),
        }
    }

    fn lines(rules: &[Rule]) -> Vec<String> {
        rules
            .iter()
            .map(|r| format!("-t {} {}", r.table, r.args.join(" ")))
            .collect()
    }

    #[test]
    fn the_entry_side_forwards_each_port_to_the_exit_side_over_the_link() {
        let ports = [
            Port {
                address: None,
                port: 443,
                target_port: 8443,
                protocol: ForwardProtocol::Tcp,
            },
            Port {
                address: Some("203.0.113.5".parse().unwrap()),
                port: 53,
                target_port: 53,
                protocol: ForwardProtocol::Udp,
            },
        ];
        let got = lines(&rules(Role::Entry, "web", &link(), &ports));
        assert_eq!(
            got,
            [
                "-t filter -I INPUT -i kz-3c809 -m comment --comment kariz-gre:web -j ACCEPT",
                "-t filter -I FORWARD -o kz-3c809 -d 10.77.0.2/32 -p tcp --dport 8443 -m comment --comment kariz-gre:web:f0:up -j ACCEPT",
                "-t filter -I FORWARD -i kz-3c809 -s 10.77.0.2/32 -p tcp --sport 8443 -m comment --comment kariz-gre:web:f0:down -j ACCEPT",
                "-t nat -A PREROUTING -p tcp -m addrtype --dst-type LOCAL --dport 443 -m comment --comment kariz-gre:web:f0:new -j DNAT --to-destination 10.77.0.2:8443",
                "-t filter -I FORWARD -o kz-3c809 -d 10.77.0.2/32 -p udp --dport 53 -m comment --comment kariz-gre:web:f1:up -j ACCEPT",
                "-t filter -I FORWARD -i kz-3c809 -s 10.77.0.2/32 -p udp --sport 53 -m comment --comment kariz-gre:web:f1:down -j ACCEPT",
                "-t nat -A PREROUTING -p udp -d 203.0.113.5 --dport 53 -m comment --comment kariz-gre:web:f1:new -j DNAT --to-destination 10.77.0.2:53",
                "-t nat -A POSTROUTING -o kz-3c809 -d 10.77.0.2/32 -m comment --comment kariz-gre:web -j SNAT --to-source 10.77.0.1",
                "-t mangle -A FORWARD -o kz-3c809 -p tcp --tcp-flags SYN,RST SYN -m comment --comment kariz-gre:web -j TCPMSS --clamp-mss-to-pmtu",
                "-t mangle -A FORWARD -i kz-3c809 -p tcp --tcp-flags SYN,RST SYN -m comment --comment kariz-gre:web -j TCPMSS --clamp-mss-to-pmtu",
            ]
        );
    }

    #[test]
    fn a_tcp_and_udp_port_gets_rules_for_both_and_the_exit_side_only_lets_the_link_in() {
        let ports = [Port {
            address: None,
            port: 443,
            target_port: 443,
            protocol: ForwardProtocol::TcpUdp,
        }];
        let got = lines(&rules(Role::Entry, "t", &link(), &ports));
        assert_eq!(got.iter().filter(|l| l.contains("DNAT")).count(), 2);
        assert_eq!(got.iter().filter(|l| l.contains(":f0:up")).count(), 2);
        let exit = lines(&rules(Role::Exit, "t", &link(), &ports));
        assert_eq!(
            exit,
            ["-t filter -I INPUT -i kz-3c809 -m comment --comment kariz-gre:t -j ACCEPT"]
        );
    }

    #[test]
    fn only_the_tunnels_own_rules_are_removed_and_the_counters_are_cut_off() {
        let text = "-P FORWARD ACCEPT\n\
            -A FORWARD -o kz-1 -d 10.77.0.2/32 -p tcp --dport 443 -m comment --comment \"kariz-gre:web:f0:up\" -c 10 4200 -j ACCEPT\n\
            -A FORWARD -m comment --comment \"kariz-gre:web\" -j ACCEPT\n\
            -A FORWARD -m comment --comment kariz-gre:webapp -j ACCEPT\n\
            -A FORWARD -m comment --comment kariz-gre:web2:f0:up -j ACCEPT\n\
            -A FORWARD -j DOCKER-USER\n";
        let gone: Vec<String> = removals(text, &tag("web"))
            .iter()
            .map(|a| a.join(" "))
            .collect();
        assert_eq!(
            gone,
            [
                "-D FORWARD -o kz-1 -d 10.77.0.2/32 -p tcp --dport 443 -m comment --comment kariz-gre:web:f0:up -j ACCEPT",
                "-D FORWARD -m comment --comment kariz-gre:web -j ACCEPT",
            ]
        );
    }

    #[test]
    fn the_traffic_of_each_port_is_read_from_its_counting_rules() {
        let text =
            "-A FORWARD -p tcp -m comment --comment \"kariz-gre:web:f0:up\" -c 10 4200 -j ACCEPT\n\
            -A FORWARD -p udp -m comment --comment \"kariz-gre:web:f0:up\" -c 2 100 -j ACCEPT\n\
            -A FORWARD -p tcp -m comment --comment \"kariz-gre:web:f0:down\" -c 30 90000 -j ACCEPT\n\
            -A FORWARD -p tcp -m comment --comment \"kariz-gre:web:f1:up\" -c 1 60 -j ACCEPT\n";
        let counts = counters(text);
        assert_eq!(forward_bytes(&counts, &tag("web"), 0), (4300, 90000));
        assert_eq!(forward_bytes(&counts, &tag("web"), 1), (60, 0));
        assert_eq!(forward_bytes(&counts, &tag("web"), 2), (0, 0));
        let text =
            "-A PREROUTING -p tcp -m addrtype --dst-type LOCAL -m tcp --dport 443 -m comment --comment \"kariz-gre:web:f0:new\" -c 646 39908 -j DNAT --to-destination 10.77.0.2:443\n\
            -A PREROUTING -p udp -m addrtype --dst-type LOCAL -m udp --dport 443 -m comment --comment \"kariz-gre:web:f0:new\" -c 215 142882 -j DNAT --to-destination 10.77.0.2:443\n";
        let counts = counters(text);
        assert_eq!(forward_new(&counts, &tag("web"), 0), (646, 215));
        assert_eq!(forward_new(&counts, &tag("web"), 1), (0, 0));
    }

    #[test]
    fn a_counter_keeps_growing_when_its_rule_is_put_back() {
        let mut g = Grown::default();
        assert_eq!(g.note(100), 100);
        assert_eq!(g.note(150), 150);
        assert_eq!(g.note(0), 150);
        assert_eq!(g.note(30), 180);
    }

    #[test]
    fn open_connections_are_counted_for_the_port_users_came_in_by() {
        let port = |address: Option<&str>, port, target_port, protocol| Port {
            address: address.map(|a| a.parse().unwrap()),
            port,
            target_port,
            protocol,
        };
        let ports = [
            port(None, 443, 8443, ForwardProtocol::TcpUdp),
            port(Some("203.0.113.5"), 80, 8080, ForwardProtocol::Tcp),
        ];
        let peer: Ipv4Addr = "10.77.0.2".parse().unwrap();
        let user = Flow {
            proto: conntrack::TCP,
            orig_dst: "203.0.113.5".parse().unwrap(),
            orig_port: 443,
            reply_src: peer,
            reply_port: 8443,
            tcp_state: 3,
            expires: 432_000,
        };
        let mut open = [Open::default(); 2];
        let mut note = |f: Flow| note_open(&mut open, &ports, peer, 432_000, &f);
        note(user);
        note(user);
        note(Flow {
            proto: conntrack::UDP,
            ..user
        });
        note(Flow {
            orig_port: 80,
            reply_port: 8080,
            ..user
        });
        // Not this tunnel's: another server's answer, a port it does not forward, a
        // protocol it does not, an address it does not listen on, the health check's own.
        note(Flow {
            reply_src: "10.78.0.2".parse().unwrap(),
            ..user
        });
        note(Flow {
            orig_port: 22,
            ..user
        });
        note(Flow {
            proto: conntrack::UDP,
            orig_port: 80,
            reply_port: 8080,
            ..user
        });
        note(Flow {
            orig_dst: "203.0.113.6".parse().unwrap(),
            orig_port: 80,
            reply_port: 8080,
            ..user
        });
        note(Flow {
            orig_dst: peer,
            ..user
        });
        assert_eq!(open, [Open { tcp: 2, udp: 1 }, Open { tcp: 1, udp: 0 }]);
    }

    #[test]
    fn the_round_trip_is_read_from_either_ping() {
        let ms = |t: &str| round_trip(t).map(|d| d.as_secs_f64() * 1000.0);
        let iputils = "PING 10.77.0.2 (10.77.0.2) from 10.77.0.1 kz-1: 56(84) bytes of data.\n\n\
            --- 10.77.0.2 ping statistics ---\n\
            1 packets transmitted, 1 received, 0% packet loss, time 0ms\n\
            rtt min/avg/max/mdev = 71.250/71.250/71.250/0.000 ms\n";
        assert_eq!(ms(iputils), Some(71.25));
        let busybox = "round-trip min/avg/max = 0.5/0.5/0.5 ms\n";
        assert_eq!(ms(busybox), Some(0.5));
        assert_eq!(ms("1 packets transmitted, 0 received"), None);
    }

    #[test]
    fn the_health_check_says_whether_the_link_or_the_service_is_at_fault() {
        let to: SocketAddr = "10.77.0.2:8443".parse().unwrap();
        let failed = |k: std::io::ErrorKind| Err(std::io::Error::from(k));
        assert_eq!(reached(Ok(()), true, to), (ProbeOutcome::Ok, None));
        let (outcome, why) = reached(failed(std::io::ErrorKind::ConnectionRefused), true, to);
        assert_eq!(outcome, ProbeOutcome::TargetFailed);
        assert!(why.unwrap().contains("0.0.0.0"));
        let (outcome, _) = reached(failed(std::io::ErrorKind::TimedOut), true, to);
        assert_eq!(outcome, ProbeOutcome::TargetFailed);
        let (outcome, _) = reached(failed(std::io::ErrorKind::TimedOut), false, to);
        assert_eq!(outcome, ProbeOutcome::Failed);
        let p = |port, target_port, protocol| Port {
            address: None,
            port,
            target_port,
            protocol,
        };
        let ports = [
            p(1, 443, ForwardProtocol::Tcp),
            p(2, 443, ForwardProtocol::TcpUdp),
            p(3, 53, ForwardProtocol::Udp),
        ];
        assert_eq!(tcp_targets(&ports), [443]);
    }

    #[test]
    fn the_entry_side_finds_the_link_by_the_route_to_the_exit_side() {
        let out = "10.77.0.2 dev kz-3c809 src 10.77.0.1 uid 0 \\    cache ";
        assert_eq!(
            parse_route("10.77.0.2".parse().unwrap(), out).unwrap(),
            link()
        );
        let via = "10.77.0.2 via 172.31.1.1 dev eth0 src 91.107.250.36 uid 0";
        assert!(parse_route("10.77.0.2".parse().unwrap(), via)
            .unwrap_err()
            .to_string()
            .contains("gateway"));
        let local = "local 10.77.0.1 dev lo src 10.77.0.1 uid 0";
        assert!(parse_route("10.77.0.1".parse().unwrap(), local).is_err());
    }

    #[test]
    fn the_exit_side_finds_the_link_by_its_address_and_the_other_host_of_the_30() {
        let out = "1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever\n\
            2: eth0    inet 91.107.250.36/32 metric 100 scope global dynamic eth0\\       valid_lft 85000sec\n\
            14: kz-3c809    inet 10.77.0.2/30 scope global kz-3c809\\       valid_lft forever preferred_lft forever\n";
        let l = parse_addrs("10.77.0.2".parse().unwrap(), out).unwrap();
        assert_eq!(
            (l.dev.as_str(), l.peer),
            ("kz-3c809", "10.77.0.1".parse().unwrap())
        );
        let l = parse_addrs(
            "10.77.0.1".parse().unwrap(),
            &out.replace("10.77.0.2/30", "10.77.0.1/30"),
        )
        .unwrap();
        assert_eq!(l.peer, "10.77.0.2".parse::<Ipv4Addr>().unwrap());
        assert!(parse_addrs("10.77.0.9".parse().unwrap(), out).is_err());
        assert!(
            parse_addrs("91.107.250.36".parse().unwrap(), out).is_err(),
            "a /32 is no link"
        );
    }

    #[test]
    fn one_lost_ping_is_no_flap_and_five_in_a_row_are() {
        let mut a = Answers::default();
        // Not answering from the start: said at once.
        assert_eq!(a.note(false), Change::Down);
        assert!(a.gone());
        assert_eq!(a.note(true), Change::Up);
        assert!(!a.gone());
        // A ping lost here and there on a lossy path: still up, nothing said.
        for _ in 0..3 {
            assert_eq!(a.note(false), Change::None);
            assert!(!a.gone());
            assert_eq!(a.note(true), Change::None);
        }
        for _ in 1..DOWN_AFTER {
            assert_eq!(a.note(false), Change::None);
            assert!(!a.gone());
        }
        assert_eq!(a.note(false), Change::Down);
        assert!(a.gone());
        assert_eq!(a.note(false), Change::None, "said once");
        assert!(a.gone());
        assert_eq!(a.note(true), Change::Up);
    }

    #[test]
    fn the_speed_test_runs_over_plain_tcp_without_forwards_or_a_socket_of_its_own() {
        let mut config = Config::parse(
            "role = \"entry\"\nmode = \"direct\"\n[tunnel]\ntransport = \"gre\"\n\
             remote = \"10.77.0.2:3080\"\ntoken = \"0123456789abcdef0123\"\n\
             [[forward]]\nlisten = \"0.0.0.0:443\"\ntarget = \"127.0.0.1:443\"\n",
        )
        .unwrap();
        config.path = Some("/etc/kariz/web.toml".into());
        assert!(config.control_socket().is_some());
        let speed = speedtest_config(&config);
        assert_eq!(speed.tunnel.transport, TransportKind::Tcp);
        assert!(!speed.mux().enabled);
        assert!(speed.forward.is_empty());
        assert!(speed.control_socket().is_none());
        assert_eq!(speed.tunnel.remote.as_deref(), Some("10.77.0.2:3080"));
        assert_eq!(speed.tunnel.token, config.tunnel.token);
        assert!(speedtest_opener(&config).is_ok());
    }

    #[test]
    fn hosts_are_read_with_or_without_a_port() {
        assert_eq!(host_of("10.77.0.2:443"), "10.77.0.2");
        assert_eq!(host_of("10.77.0.2"), "10.77.0.2");
        assert_eq!(host_of("[::1]:443"), "::1");
    }
}
