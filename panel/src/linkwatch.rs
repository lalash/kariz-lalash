//! Ported from BackPack by Amin Mohammadi (AminMGMT), https://github.com/AminMGMT/BackPack
//! (AGPL-3.0): the liveness of a kernel GRE link (`internal/tunnel/l3/kernelgre.go`,
//! `greState` and its constants) and the reading of a firewall that drops GRE
//! (`internal/manage/health/grecheck.go`, `greFirewallBlock`). Rewritten in Rust for
//! Kariz's private network links.
//!
//! Whether the far end of a private network link is there. A GRE or VXLAN link has no
//! handshake: its interface is up the moment it is made, with or without anything on the
//! other side, and a path that drops IP protocol 47 (or the VXLAN port) leaves it up and
//! silent. So the agent finds out the way an operator would: it pings the far end's address
//! across the link every [`EVERY`], and a link that has not answered for [`SILENT_AFTER`] is
//! reported down. This module keeps what the pings found; [`crate::net::Net::watch_round`]
//! sends them.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::wire::LinkAlive;

/// How often the far end of every link is pinged.
pub const EVERY: Duration = Duration::from_secs(5);

/// How long without an answer before a link is reported down: long enough not to flap on a
/// lost reply or two.
pub const SILENT_AFTER: Duration = Duration::from_secs(15);

/// How long a link that has never answered waits before it says so: long enough for the
/// other end to be made a little later.
pub const NEVER_AFTER: Duration = Duration::from_secs(30);

/// How often a silent link's server reads its own firewall again for a cause.
pub const HINT_EVERY: Duration = Duration::from_secs(60);

#[derive(Debug, Clone)]
struct Seen {
    /// When this link began to be watched.
    since: Instant,
    last_ok: Option<Instant>,
    rtt_ms: Option<f64>,
    hint: Option<String>,
    /// When the firewall was last read for this link.
    hint_at: Option<Instant>,
}

impl Seen {
    fn new(now: Instant) -> Self {
        Self {
            since: now,
            last_ok: None,
            rtt_ms: None,
            hint: None,
            hint_at: None,
        }
    }

    fn alive(&self, now: Instant) -> bool {
        self.last_ok
            .is_some_and(|t| now.saturating_duration_since(t) < SILENT_AFTER)
    }
}

/// What the pings of an agent's links found.
#[derive(Debug, Default)]
pub struct Watch {
    links: HashMap<String, Seen>,
}

impl Watch {
    /// Watches exactly these links: one no longer there is forgotten, a new one starts its
    /// watch now.
    pub fn keep(&mut self, names: &[String], now: Instant) {
        self.links.retain(|n, _| names.contains(n));
        for n in names {
            self.links
                .entry(n.clone())
                .or_insert_with(|| Seen::new(now));
        }
    }

    /// The far end of `name` answered (in `rtt_ms`, when the ping said).
    pub fn answered(&mut self, name: &str, rtt_ms: Option<f64>, now: Instant) {
        if let Some(s) = self.links.get_mut(name) {
            s.last_ok = Some(now);
            s.rtt_ms = rtt_ms.or(s.rtt_ms);
            s.hint = None;
        }
    }

    /// Whether `name` is silent and its firewall has not been read for a cause lately.
    pub fn wants_hint(&self, name: &str, now: Instant) -> bool {
        self.links.get(name).is_some_and(|s| {
            !s.alive(now)
                && s.hint_at
                    .map_or(true, |t| now.saturating_duration_since(t) >= HINT_EVERY)
        })
    }

    /// What the firewall reading found for `name` (none: nothing in the way).
    pub fn set_hint(&mut self, name: &str, hint: Option<String>, now: Instant) {
        if let Some(s) = self.links.get_mut(name) {
            s.hint = hint;
            s.hint_at = Some(now);
        }
    }

    /// Every watched link's state, by name.
    pub fn report(&self, now: Instant) -> Vec<LinkAlive> {
        let mut out: Vec<LinkAlive> = self
            .links
            .iter()
            .map(|(name, s)| {
                let alive = s.alive(now);
                LinkAlive {
                    name: name.clone(),
                    alive,
                    rtt_ms: if alive { s.rtt_ms } else { None },
                    silent_secs: s
                        .last_ok
                        .map(|t| now.saturating_duration_since(t).as_secs()),
                    never: s.last_ok.is_none()
                        && now.saturating_duration_since(s.since) >= NEVER_AFTER,
                    hint: if alive { None } else { s.hint.clone() },
                }
            })
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }
}

/// What a link's packets are to a firewall: an IP protocol (by the names `iptables -S`
/// may print for it), or UDP to a port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Carried {
    Proto(&'static [&'static str], &'static str),
    Udp(u16),
    Tcp(u16),
}

impl Carried {
    pub const GRE: Self = Self::Proto(&["47", "gre"], "gre");
    pub const IPIP: Self = Self::Proto(&["4", "ipencap", "ipip"], "4");

    pub fn of(kind: crate::wire::LinkKind, port: u16) -> Self {
        use crate::wire::LinkKind;
        match kind {
            LinkKind::Gre => Self::GRE,
            LinkKind::Ipip => Self::IPIP,
            LinkKind::Vxlan | LinkKind::Fou | LinkKind::Obfs | LinkKind::Awg => Self::Udp(port),
            LinkKind::Faketcp => Self::Tcp(port),
        }
    }

    fn name(self) -> String {
        match self {
            Self::Proto(_, "gre") => "GRE".into(),
            Self::Proto(..) => "IPIP".into(),
            Self::Udp(port) => format!("UDP port {port}"),
            Self::Tcp(port) => format!("TCP port {port}"),
        }
    }
}

/// The rule in `iptables -S INPUT` (or `ip6tables`) output that drops GRE, if there is
/// one: a DROP or REJECT that takes GRE (or everything) before any ACCEPT that takes it,
/// or a DROP policy with no such ACCEPT. Rules narrowed by an interface, a port, a source
/// or a match module are passed over: they may well not touch the link's packets.
pub fn firewall_block(rules: &str) -> Option<String> {
    firewall_block_of(rules, Carried::GRE)
}

/// [`firewall_block`] for a link's packets of any kind. For UDP a rule for that port
/// counts (a port is what such a rule names); one for another port does not.
pub fn firewall_block_of(rules: &str, what: Carried) -> Option<String> {
    let (mut policy_drop, mut accepts) = (false, false);
    for line in rules.lines().map(str::trim) {
        if line == "-P INPUT DROP" {
            policy_drop = true;
            continue;
        }
        if !line.starts_with("-A INPUT") {
            continue;
        }
        let f: Vec<&str> = line.split_whitespace().collect();
        let (mut proto, mut target, mut narrowed, mut dport) = ("", "", false, None);
        for w in f.windows(2) {
            match w[0] {
                "-p" | "--protocol" => proto = w[1],
                "-j" | "--jump" => target = w[1],
                "--dport" | "--destination-port" => dport = Some(w[1]),
                // A rule narrowed by anything not read here says nothing either way about
                // the link. Connection state is read: both ends ping each other, so the
                // other end's packets are traffic the kernel tracks, and an ESTABLISHED
                // rule lets them in. `udp` is the module a port rule names.
                "-m" => {
                    narrowed |= !matches!(w[1], "comment" | "conntrack" | "state" | "udp" | "tcp")
                }
                "-i" | "--in-interface" | "--sport" | "-s" | "--source" => narrowed = true,
                _ => {}
            }
        }
        let ours = match what {
            Carried::Proto(names, _) => names.contains(&proto),
            Carried::Udp(port) => proto == "udp" && dport.map_or(true, |d| holds(d, port)),
            Carried::Tcp(port) => proto == "tcp" && dport.map_or(true, |d| holds(d, port)),
        };
        let everything = proto.is_empty() && !narrowed && dport.is_none();
        match target {
            "ACCEPT" if ours || everything => accepts = true,
            "DROP" | "REJECT" if (ours || everything) && !accepts => return Some(line.to_owned()),
            _ => {}
        }
    }
    (policy_drop && !accepts)
        .then(|| format!("-P INPUT DROP, and no rule that accepts {}", what.name()))
}

/// Whether a `--dport` value (a port, or a range `A:B`) holds `port`.
fn holds(dport: &str, port: u16) -> bool {
    match dport.split_once(':') {
        Some((a, b)) => match (a.parse::<u16>(), b.parse::<u16>()) {
            (Ok(a), Ok(b)) => (a..=b).contains(&port),
            _ => false,
        },
        None => dport.parse::<u16>() == Ok(port),
    }
}

/// The hint for a silent GRE link whose server's firewall (`tool`: `iptables` or
/// `ip6tables`) reads as `rules`, with the rule that lets the other server's (`peer`) GRE in.
/// Kariz never changes a firewall itself: the admin adds the rule.
pub fn gre_hint(rules: &str, tool: &str, peer: &str) -> Option<String> {
    hint(rules, tool, peer, Carried::GRE)
}

/// [`gre_hint`] for a link of any kind.
pub fn hint(rules: &str, tool: &str, peer: &str, what: Carried) -> Option<String> {
    let allow = match what {
        Carried::Proto(_, p) => format!("{tool} -I INPUT -p {p} -s {peer} -j ACCEPT"),
        Carried::Udp(port) => {
            format!("{tool} -I INPUT -p udp -s {peer} --dport {port} -j ACCEPT")
        }
        Carried::Tcp(port) => {
            format!("{tool} -I INPUT -p tcp -s {peer} --dport {port} -j ACCEPT")
        }
    };
    firewall_block_of(rules, what).map(|rule| {
        format!(
            "this server's firewall looks like it drops {} ({rule}); let the other server's in: \
             {allow}",
            what.name()
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_link_is_alive_while_answers_come_and_down_fifteen_seconds_after_the_last() {
        let t0 = Instant::now();
        let mut w = Watch::default();
        w.keep(&["kz-a".into()], t0);
        let r = w.report(t0);
        assert!(!r[0].alive && !r[0].never && r[0].silent_secs.is_none());
        w.answered("kz-a", Some(2.5), t0 + Duration::from_secs(1));
        let r = w.report(t0 + Duration::from_secs(10));
        assert!(r[0].alive);
        assert_eq!(r[0].rtt_ms, Some(2.5));
        let r = w.report(t0 + Duration::from_secs(1) + SILENT_AFTER);
        assert!(!r[0].alive && !r[0].never);
        assert_eq!(r[0].silent_secs, Some(15));
        assert_eq!(r[0].rtt_ms, None);
    }

    #[test]
    fn a_link_that_never_answered_says_so_after_thirty_seconds() {
        let t0 = Instant::now();
        let mut w = Watch::default();
        w.keep(&["kz-a".into()], t0);
        assert!(!w.report(t0 + Duration::from_secs(29))[0].never);
        assert!(w.report(t0 + NEVER_AFTER)[0].never);
    }

    #[test]
    fn links_no_longer_kept_are_forgotten_and_new_ones_start_now() {
        let t0 = Instant::now();
        let mut w = Watch::default();
        w.keep(&["kz-a".into(), "kz-b".into()], t0);
        w.answered("kz-a", None, t0);
        w.keep(
            &["kz-a".into(), "kz-c".into()],
            t0 + Duration::from_secs(40),
        );
        let r = w.report(t0 + Duration::from_secs(40));
        let names: Vec<&str> = r.iter().map(|l| l.name.as_str()).collect();
        assert_eq!(names, ["kz-a", "kz-c"]);
        assert!(!r[1].never, "kz-c's watch began just now");
        // An answer for a link that is not watched is ignored.
        w.answered("kz-b", None, t0);
        assert_eq!(w.report(t0).len(), 2);
    }

    #[test]
    fn the_firewall_is_read_once_a_minute_while_silent_and_the_hint_goes_with_an_answer() {
        let t0 = Instant::now();
        let mut w = Watch::default();
        w.keep(&["kz-a".into()], t0);
        assert!(w.wants_hint("kz-a", t0));
        w.set_hint("kz-a", Some("drops GRE".into()), t0);
        assert!(!w.wants_hint("kz-a", t0 + Duration::from_secs(59)));
        assert!(w.wants_hint("kz-a", t0 + HINT_EVERY));
        assert_eq!(w.report(t0)[0].hint.as_deref(), Some("drops GRE"));
        w.answered("kz-a", None, t0 + Duration::from_secs(62));
        assert!(
            !w.wants_hint("kz-a", t0 + Duration::from_secs(70)),
            "it answers"
        );
        assert_eq!(w.report(t0 + Duration::from_secs(63))[0].hint, None);
        // Silent again: read once more.
        assert!(w.wants_hint("kz-a", t0 + Duration::from_secs(62) + SILENT_AFTER));
    }

    #[test]
    fn a_firewall_that_drops_gre_is_named_with_its_rule() {
        let drop47 = "-P INPUT ACCEPT\n-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n-A INPUT -p gre -j DROP\n";
        assert_eq!(
            firewall_block(drop47).as_deref(),
            Some("-A INPUT -p gre -j DROP")
        );
        let policy = "-P INPUT DROP\n-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n";
        assert!(firewall_block(policy).unwrap().contains("-P INPUT DROP"));
        let drop_all = "-P INPUT ACCEPT\n-A INPUT -i lo -j ACCEPT\n-A INPUT -j REJECT --reject-with icmp-host-prohibited\n";
        assert!(firewall_block(drop_all).unwrap().contains("REJECT"));
    }

    #[test]
    fn a_firewall_that_lets_gre_in_or_says_nothing_about_it_is_not_blamed() {
        for rules in [
            "-P INPUT ACCEPT\n",
            "-P INPUT DROP\n-A INPUT -s 198.51.100.7/32 -p gre -j ACCEPT\n",
            "-P INPUT DROP\n-A INPUT -p 47 -j ACCEPT\n-A INPUT -p gre -j DROP\n",
            "-P INPUT DROP\n-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n",
            // A drop narrowed to one interface or source says nothing about GRE.
            "-P INPUT ACCEPT\n-A INPUT -i eth1 -j DROP\n-A INPUT -s 10.0.0.0/8 -j DROP\n",
        ] {
            assert_eq!(firewall_block(rules), None, "{rules}");
        }
    }

    #[test]
    fn the_hint_gives_the_rule_to_add() {
        let hint = gre_hint("-P INPUT DROP\n", "ip6tables", "2001:db8::7").unwrap();
        assert!(
            hint.ends_with("ip6tables -I INPUT -p gre -s 2001:db8::7 -j ACCEPT"),
            "{hint}"
        );
        assert_eq!(
            gre_hint("-P INPUT ACCEPT\n", "iptables", "198.51.100.7"),
            None
        );
    }

    #[test]
    fn the_hint_names_the_rule_for_the_link_kind() {
        let drop = "-P INPUT DROP\n-A INPUT -p tcp --dport 22 -j ACCEPT\n";
        let h = hint(drop, "iptables", "198.51.100.7", Carried::IPIP).unwrap();
        assert!(
            h.contains("drops IPIP")
                && h.ends_with("iptables -I INPUT -p 4 -s 198.51.100.7 -j ACCEPT")
        );
        let h = hint(drop, "iptables", "198.51.100.7", Carried::Udp(5555)).unwrap();
        assert!(h.ends_with("iptables -I INPUT -p udp -s 198.51.100.7 --dport 5555 -j ACCEPT"));
        // a rule that lets the link's packets in, and one for another port
        let ok = "-P INPUT DROP\n-A INPUT -p udp -m udp --dport 5555 -j ACCEPT\n";
        assert_eq!(firewall_block_of(ok, Carried::Udp(5555)), None);
        assert!(firewall_block_of(ok, Carried::Udp(4789)).is_some());
        let range = "-P INPUT DROP\n-A INPUT -p udp -m udp --dport 5000:6000 -j ACCEPT\n";
        assert_eq!(firewall_block_of(range, Carried::Udp(5555)), None);
        let ipip = "-A INPUT -p ipencap -j DROP\n";
        assert_eq!(
            firewall_block_of(ipip, Carried::IPIP).as_deref(),
            Some("-A INPUT -p ipencap -j DROP")
        );
        assert_eq!(firewall_block_of(ipip, Carried::GRE), None);
    }
}
