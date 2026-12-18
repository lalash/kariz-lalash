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
//! (pings across the link, like every other tunnel's "connected"), and to count the traffic
//! of each port from the rules' counters.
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
use crate::crypto::Crypto;
use crate::stats::Stats;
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

/// How often the rules' counters are read, and checked to still be there (a firewall
/// reload, `ufw reload` or Docker, can take them away).
const CHECK_EVERY: Duration = Duration::from_secs(10);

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
                &tag,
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

/// Bytes counted by each counting rule of `iptables -S FORWARD -v`, by its comment.
pub fn counters(text: &str) -> Vec<(String, u64)> {
    text.lines()
        .filter_map(|l| {
            let words: Vec<&str> = l.split_whitespace().collect();
            let comment = words
                .windows(2)
                .find(|w| w[0] == "--comment")
                .map(|w| w[1].trim_matches('"').to_owned())?;
            let bytes = words
                .windows(3)
                .find(|w| w[0] == "-c")
                .and_then(|w| w[2].parse().ok())?;
            Some((comment, bytes))
        })
        .collect()
}

/// Up and down bytes of forward `i` from the counters (both protocols of a `tcp+udp` rule).
fn forward_bytes(counts: &[(String, u64)], tag: &str, i: usize) -> (u64, u64) {
    let (up, down) = (count_tag(tag, i, true), count_tag(tag, i, false));
    counts.iter().fold((0, 0), |(u, d), (c, b)| {
        if *c == up {
            (u + b, d)
        } else if *c == down {
            (u, d + b)
        } else {
            (u, d)
        }
    })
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

/// Whether the other side answers a ping across the link.
async fn ping(link: &Link) -> bool {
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
    run_out("ping", &args).await.is_ok()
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

    let mut answers = Answers::default();
    let mut checked = Instant::now();
    loop {
        let answered = ping(&link).await;
        let change = answers.note(answered);
        if answered {
            stats.peer.link_up();
        } else if answers.gone() {
            stats.peer.failed(&format_args!(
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
            if config.role == Role::Entry {
                count_traffic(&tag, &stats).await;
            }
        }
        if let Some(Ok(Err(e))) = tasks.try_join_next() {
            warn!(error = %format!("{e:#}"), "gre: the control socket or the speed test listener stopped");
        }
        tokio::time::sleep(PING_EVERY).await;
    }
}

/// The bytes of each forward, from its counting rules.
async fn count_traffic(tag: &str, stats: &Arc<Stats>) {
    let Ok(text) = run_out(
        "iptables",
        &strings(&["-w", "10", "-t", "filter", "-S", "FORWARD", "-v"]),
    )
    .await
    else {
        return;
    };
    let counts = counters(&text);
    for (i, f) in stats.forwards.iter().enumerate() {
        let (up, down) = forward_bytes(&counts, tag, i);
        f.traffic.up.store(up, Relaxed);
        f.traffic.down.store(down, Relaxed);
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
                "-t nat -A PREROUTING -p tcp -m addrtype --dst-type LOCAL --dport 443 -m comment --comment kariz-gre:web -j DNAT --to-destination 10.77.0.2:8443",
                "-t filter -I FORWARD -o kz-3c809 -d 10.77.0.2/32 -p udp --dport 53 -m comment --comment kariz-gre:web:f1:up -j ACCEPT",
                "-t filter -I FORWARD -i kz-3c809 -s 10.77.0.2/32 -p udp --sport 53 -m comment --comment kariz-gre:web:f1:down -j ACCEPT",
                "-t nat -A PREROUTING -p udp -d 203.0.113.5 --dport 53 -m comment --comment kariz-gre:web -j DNAT --to-destination 10.77.0.2:53",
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
