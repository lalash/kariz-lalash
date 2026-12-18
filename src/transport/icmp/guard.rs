//! The firewall rule that stops the answering host's own kernel from replying to the
//! echo requests the carrier rides on, so only this process's replies (which carry
//! `SO_MARK`) reach the peer.
//!
//! Without it, every echo request gets two replies: the kernel's and the carrier's. The
//! kernel's carries no tunnel payload and, arriving interleaved, looks to the dialer like
//! a flood of invalid echoes. One `iptables` OUTPUT rule drops outgoing echo replies that
//! do **not** carry the mark. It matches the tunnel's identifier with a `u32` load so it
//! touches only this tunnel's replies; where the kernel has no `u32` match it falls back
//! to the peer's address.
//!
//! The rule carries the comment `kariz-icmp pid=<pid>` and is removed when the socket is
//! dropped. Without `iptables` (or the right to run it) the tunnel still starts, with a
//! warning. Ported from C-Tunnel's `guardICMP` (CIAUB, AGPL-3.0),
//! cmd/ctunnel-engine/carrier_linux.go. See NOTICE.

use std::net::Ipv4Addr;
use std::process::{Command, Stdio};

use tracing::{debug, warn};

use super::REPLY_MARK;

const IPTABLES: &str = "iptables";
const MARK_TAG: &str = "kariz-icmp";

/// A hold on the installed rule; dropping it removes the rule.
pub(crate) struct ReplyGuard {
    /// The `iptables` match arguments (chain-independent), present when a rule is in.
    rule: Option<Vec<String>>,
}

impl ReplyGuard {
    /// No rule (the mark could not be set, or `iptables` is absent).
    pub(crate) fn none() -> Self {
        Self { rule: None }
    }

    /// Installs the drop rule for this tunnel's identifier. `peer` scopes the fallback
    /// rule to one address when the `u32` identifier match is unavailable.
    pub(crate) fn install(id: u16, peer: Option<Ipv4Addr>) -> Self {
        if which_iptables().is_none() {
            warn!(
                "icmp: iptables not found; the kernel's own echo replies will reach the peer too"
            );
            return Self::none();
        }
        let comment = format!("{MARK_TAG} pid={}", std::process::id());
        let tail = |extra: &[String]| -> Vec<String> {
            let mut spec = vec![
                "-p".into(),
                "icmp".into(),
                "--icmp-type".into(),
                "echo-reply".into(),
            ];
            spec.extend_from_slice(extra);
            spec.extend([
                "-m".into(),
                "mark".into(),
                "!".into(),
                "--mark".into(),
                REPLY_MARK.to_string(),
                "-m".into(),
                "comment".into(),
                "--comment".into(),
                comment.clone(),
                "-j".into(),
                "DROP".into(),
            ]);
            spec
        };

        // Prefer matching the echo identifier (ICMP id is at offset 4 of the ICMP header,
        // itself at IHL into the IP packet): `0>>22&0x3C@4>>16 = id`.
        let by_id = tail(&[
            "-m".into(),
            "u32".into(),
            "--u32".into(),
            format!("0>>22&0x3C@4>>16=0x{id:04x}"),
        ]);
        if run_insert(&by_id).is_ok() {
            return Self { rule: Some(by_id) };
        }
        // No u32 match in this kernel: scope the rule to the peer address instead.
        let scoped = match peer {
            Some(peer) => tail(&["-d".into(), peer.to_string()]),
            None => tail(&[]),
        };
        match run_insert(&scoped) {
            Ok(()) => Self { rule: Some(scoped) },
            Err(e) => {
                warn!(error = %e, "icmp: could not install the reply filter; the kernel's own echo replies will reach the peer too");
                Self::none()
            }
        }
    }
}

impl Drop for ReplyGuard {
    fn drop(&mut self) {
        if let Some(rule) = self.rule.take() {
            let mut args = vec!["-w".into(), "5".into(), "-D".into(), "OUTPUT".into()];
            args.extend(rule);
            if let Err(e) = run(&args) {
                debug!(error = %e, "icmp: could not remove the reply filter");
            }
        }
    }
}

fn run_insert(rule: &[String]) -> std::io::Result<()> {
    let mut args = vec![
        "-w".into(),
        "5".into(),
        "-I".into(),
        "OUTPUT".into(),
        "1".into(),
    ];
    args.extend_from_slice(rule);
    run(&args)
}

fn run(args: &[String]) -> std::io::Result<()> {
    let out = Command::new(IPTABLES)
        .args(args)
        .stdin(Stdio::null())
        .output()?;
    if out.status.success() {
        return Ok(());
    }
    Err(std::io::Error::other(format!(
        "iptables {}: {}",
        args.join(" "),
        String::from_utf8_lossy(&out.stderr).trim()
    )))
}

fn which_iptables() -> Option<()> {
    Command::new(IPTABLES)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .ok()
        .filter(std::process::ExitStatus::success)
        .map(|_| ())
}
