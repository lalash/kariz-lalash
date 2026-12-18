//! The network boost of a server: kernel settings for fast TCP over long, lossy paths,
//! turned on and off from the panel.
//!
//! On: BBR for every TCP connection of the server, the `fq` queue, larger socket buffer
//! limits and receive backlog, path-MTU probing by TCP itself, and no slow start after an
//! idle spell. The values the server had are saved first and written back when the boost
//! is turned off. The settings are also written to `/etc/sysctl.d/90-kariz-boost.conf`
//! (and `tcp_bbr` to `/etc/modules-load.d`) so they come back after a reboot.
//!
//! Like everything the agent does, it is a fixed operation: the panel only says on or off.
//!
//! The list of settings follows the `boost` of neotunnel by NeoAurora,
//! https://github.com/neoauroraproject/neotunnel (MIT License, Copyright (c) 2026
//! NeoAurora): `internal/sysctl/sysctl.go` (`Boost`), without its TCP Fast Open and
//! forwarding settings.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

/// The settings and their boosted values, in the order they are shown.
pub const SETTINGS: &[(&str, &str)] = &[
    ("net.ipv4.tcp_congestion_control", "bbr"),
    ("net.core.default_qdisc", "fq"),
    ("net.core.rmem_max", "67108864"),
    ("net.core.wmem_max", "67108864"),
    ("net.ipv4.tcp_rmem", "4096 131072 67108864"),
    ("net.ipv4.tcp_wmem", "4096 65536 67108864"),
    ("net.core.netdev_max_backlog", "16384"),
    ("net.ipv4.tcp_mtu_probing", "1"),
    ("net.ipv4.tcp_slow_start_after_idle", "0"),
];

/// One setting as the server has it now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoostSetting {
    pub key: String,
    /// What the kernel has now (`None`: it could not be read).
    #[serde(default)]
    pub now: Option<String>,
    /// What the boost sets.
    pub boosted: String,
    /// What the server had before the boost, while it is on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<String>,
}

/// The boost of one server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoostState {
    /// Turned on from the panel (its settings file is there).
    pub on: bool,
    pub settings: Vec<BoostSetting>,
    /// The kernel has BBR (now, or as a module it can load).
    pub bbr: bool,
    /// Other files under `/etc/sysctl.d` that set the congestion control too, such as
    /// another tunnel program's: they win over this one at boot when they sort after it.
    #[serde(default)]
    pub elsewhere: Vec<String>,
    /// What went wrong the last time it was turned on or off, if anything.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Where the boost reads and writes.
pub struct Boost {
    /// `/proc/sys`.
    sys: PathBuf,
    /// `/etc/sysctl.d/90-kariz-boost.conf`.
    conf: PathBuf,
    /// `/etc/modules-load.d/kariz-boost.conf`.
    modules: PathBuf,
    /// The values from before the boost (beside the agent's settings).
    saved: PathBuf,
    /// Loads `tcp_bbr`; the tests do nothing.
    load_bbr: fn(),
}

fn modprobe_bbr() {
    let _ = std::process::Command::new("modprobe")
        .arg("tcp_bbr")
        .status();
}

/// Whitespace as one space: the kernel prints `tcp_rmem` with tabs.
fn normal(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

impl Boost {
    /// The server's own, with the values from before saved in `saved`.
    pub fn system(saved: PathBuf) -> Self {
        Self {
            sys: PathBuf::from("/proc/sys"),
            conf: PathBuf::from("/etc/sysctl.d/90-kariz-boost.conf"),
            modules: PathBuf::from("/etc/modules-load.d/kariz-boost.conf"),
            saved,
            load_bbr: modprobe_bbr,
        }
    }

    /// Everything under `root` (the tests).
    pub fn under(root: &Path) -> Self {
        Self {
            sys: root.join("proc/sys"),
            conf: root.join("etc/sysctl.d/90-kariz-boost.conf"),
            modules: root.join("etc/modules-load.d/kariz-boost.conf"),
            saved: root.join("boost-before.toml"),
            load_bbr: || {},
        }
    }

    fn path(&self, key: &str) -> PathBuf {
        self.sys.join(key.replace('.', "/"))
    }

    fn read(&self, key: &str) -> Option<String> {
        std::fs::read_to_string(self.path(key))
            .ok()
            .map(|t| normal(&t))
    }

    fn write(&self, key: &str, value: &str) -> Result<()> {
        std::fs::write(self.path(key), value).with_context(|| format!("{key} = {value}"))
    }

    fn saved_values(&self) -> BTreeMap<String, String> {
        std::fs::read_to_string(&self.saved)
            .ok()
            .and_then(|t| toml::from_str(&t).ok())
            .unwrap_or_default()
    }

    fn bbr(&self) -> bool {
        let has = |name: &str| {
            std::fs::read_to_string(self.sys.join(name))
                .is_ok_and(|t| t.split_whitespace().any(|c| c == "bbr"))
        };
        has("net/ipv4/tcp_available_congestion_control")
            || Path::new("/sys/module/tcp_bbr").exists()
            || modinfo_has_bbr()
    }

    /// Other sysctl files that set the congestion control.
    fn elsewhere(&self) -> Vec<String> {
        let Some(dir) = self.conf.parent() else {
            return Vec::new();
        };
        let Ok(entries) = std::fs::read_dir(dir) else {
            return Vec::new();
        };
        let mut out: Vec<String> = entries
            .filter_map(|e| e.ok())
            .filter(|e| e.path() != self.conf)
            .filter(|e| {
                std::fs::read_to_string(e.path()).is_ok_and(|t| {
                    t.lines().any(|l| {
                        let l = l.trim();
                        !l.starts_with('#') && l.contains("tcp_congestion_control")
                    })
                })
            })
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        out.sort();
        out
    }

    pub fn status(&self) -> BoostState {
        let on = self.conf.exists();
        let saved = if on {
            self.saved_values()
        } else {
            BTreeMap::new()
        };
        BoostState {
            on,
            settings: SETTINGS
                .iter()
                .map(|(key, boosted)| BoostSetting {
                    key: (*key).to_owned(),
                    now: self.read(key),
                    boosted: (*boosted).to_owned(),
                    before: saved.get(*key).cloned(),
                })
                .collect(),
            bbr: self.bbr(),
            elsewhere: self.elsewhere(),
            error: None,
        }
    }

    /// Turns the boost on or off and says how the server is now. A setting the kernel
    /// refuses is named in `error`; the others are set all the same.
    pub fn set(&self, on: bool) -> BoostState {
        let result = if on { self.turn_on() } else { self.turn_off() };
        let mut state = self.status();
        state.error = result.err().map(|e| format!("{e:#}"));
        state
    }

    fn turn_on(&self) -> Result<()> {
        (self.load_bbr)();
        // The values from before are kept from the first time only: turning it on twice
        // must not save the boosted ones as "before".
        if !self.saved.exists() {
            let before: BTreeMap<String, String> = SETTINGS
                .iter()
                .filter_map(|(key, _)| Some(((*key).to_owned(), self.read(key)?)))
                .collect();
            if let Some(dir) = self.saved.parent() {
                std::fs::create_dir_all(dir)?;
            }
            crate::agent::write_private(&self.saved, toml::to_string(&before)?.as_bytes())?;
        }
        let mut failed = Vec::new();
        for (key, value) in SETTINGS {
            if let Err(e) = self.write(key, value) {
                failed.push(format!("{e:#}"));
            }
        }
        let mut text = String::from(
            "# Written by Kariz (the panel's network boost). Turning the boost off removes it.\n",
        );
        for (key, value) in SETTINGS {
            text.push_str(&format!("{key} = {value}\n"));
        }
        for path in [&self.conf, &self.modules] {
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir)?;
            }
        }
        std::fs::write(&self.conf, text)?;
        std::fs::write(
            &self.modules,
            "# Written by Kariz (network boost): BBR at boot.\ntcp_bbr\n",
        )?;
        if !failed.is_empty() {
            bail!("the kernel refused: {}", failed.join("; "));
        }
        Ok(())
    }

    fn turn_off(&self) -> Result<()> {
        let saved = self.saved_values();
        let mut failed = Vec::new();
        for (key, _) in SETTINGS {
            if let Some(value) = saved.get(*key) {
                if let Err(e) = self.write(key, value) {
                    failed.push(format!("{e:#}"));
                }
            }
        }
        for path in [&self.conf, &self.modules, &self.saved] {
            match std::fs::remove_file(path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => failed.push(format!("{}: {e}", path.display())),
            }
        }
        if !failed.is_empty() {
            bail!("not everything went back: {}", failed.join("; "));
        }
        Ok(())
    }
}

/// Whether the kernel ships `tcp_bbr` as a module (it can be loaded when needed).
fn modinfo_has_bbr() -> bool {
    std::process::Command::new("modinfo")
        .args(["-n", "tcp_bbr"])
        .output()
        .is_ok_and(|o| o.status.success())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fake `/proc/sys` with the values of a stock Ubuntu.
    fn stock(root: &Path) -> Boost {
        let b = Boost::under(root);
        let stock = [
            ("net.ipv4.tcp_congestion_control", "cubic"),
            ("net.core.default_qdisc", "fq_codel"),
            ("net.core.rmem_max", "212992"),
            ("net.core.wmem_max", "212992"),
            ("net.ipv4.tcp_rmem", "4096\t131072\t6291456"),
            ("net.ipv4.tcp_wmem", "4096\t16384\t4194304"),
            ("net.core.netdev_max_backlog", "1000"),
            ("net.ipv4.tcp_mtu_probing", "0"),
            ("net.ipv4.tcp_slow_start_after_idle", "1"),
            (
                "net.ipv4.tcp_available_congestion_control",
                "reno cubic bbr",
            ),
        ];
        for (key, value) in stock {
            let p = b.path(key);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, format!("{value}\n")).unwrap();
        }
        b
    }

    fn now(state: &BoostState, key: &str) -> String {
        state
            .settings
            .iter()
            .find(|s| s.key == key)
            .and_then(|s| s.now.clone())
            .unwrap()
    }

    #[test]
    fn on_sets_every_value_keeps_the_old_ones_and_off_puts_them_back() {
        let dir = tempfile::tempdir().unwrap();
        let b = stock(dir.path());
        let off = b.status();
        assert!(!off.on && off.bbr);
        assert_eq!(now(&off, "net.ipv4.tcp_rmem"), "4096 131072 6291456");

        let on = b.set(true);
        assert_eq!(on.error, None);
        assert!(on.on);
        for s in &on.settings {
            assert_eq!(s.now.as_deref(), Some(s.boosted.as_str()), "{}", s.key);
            assert!(s.before.is_some(), "{}", s.key);
        }
        let conf = std::fs::read_to_string(&b.conf).unwrap();
        assert!(conf.contains("net.ipv4.tcp_congestion_control = bbr"));
        assert!(std::fs::read_to_string(&b.modules)
            .unwrap()
            .contains("tcp_bbr"));

        // On twice: what it had before the first time is still what goes back.
        assert_eq!(b.set(true).error, None);
        let back = b.set(false);
        assert_eq!(back.error, None);
        assert!(!back.on);
        assert_eq!(now(&back, "net.ipv4.tcp_congestion_control"), "cubic");
        assert_eq!(now(&back, "net.ipv4.tcp_wmem"), "4096 16384 4194304");
        assert_eq!(now(&back, "net.core.default_qdisc"), "fq_codel");
        assert!(!b.conf.exists() && !b.modules.exists() && !b.saved.exists());
    }

    #[test]
    fn another_programs_congestion_setting_is_named() {
        let dir = tempfile::tempdir().unwrap();
        let b = stock(dir.path());
        let d = b.conf.parent().unwrap();
        std::fs::create_dir_all(d).unwrap();
        std::fs::write(
            d.join("90-neotunnel.conf"),
            "net.ipv4.tcp_congestion_control = bbr\n",
        )
        .unwrap();
        std::fs::write(d.join("10-other.conf"), "# tcp_congestion_control = x\n").unwrap();
        b.set(true);
        assert_eq!(b.status().elsewhere, vec!["90-neotunnel.conf".to_owned()]);
    }

    #[test]
    fn a_value_the_kernel_refuses_is_named_and_the_rest_are_set() {
        let dir = tempfile::tempdir().unwrap();
        let b = stock(dir.path());
        // A setting this kernel does not have.
        std::fs::remove_file(b.path("net.core.netdev_max_backlog")).unwrap();
        std::fs::create_dir_all(b.path("net.core.netdev_max_backlog")).unwrap();
        let state = b.set(true);
        let error = state.error.clone().unwrap();
        assert!(error.contains("netdev_max_backlog"), "{error}");
        assert_eq!(now(&state, "net.ipv4.tcp_congestion_control"), "bbr");
        assert!(state.on);
    }
}
