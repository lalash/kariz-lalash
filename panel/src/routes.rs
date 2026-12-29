//! The ways agents reach the panel: the panel's own address, a CDN domain (Cloudflare or
//! ArvanCloud) in front of the panel, or a SOCKS5 proxy the server has.
//!
//! Domains are the panel's (Settings): each is a name on a CDN that points at the panel's
//! server, and the panel listens for agents behind them on [`CDN_PORT`] (`wss`, with the
//! domain's Let's Encrypt certificate when it has one). Each server has its own ordered
//! list of routes: the agent tries them in that order, falls back to the next when one
//! does not get through, and moves back when an earlier one works again. The list is sent
//! to the agent while it is connected, and kept there, so it has it when it is needed.

use std::collections::HashSet;

use anyhow::{anyhow, bail, Result};
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::db::Db;
use crate::wire::{valid_domain, Route, RouteKind};

/// The port the panel listens on for agents behind a CDN (`wss`). Cloudflare proxies
/// HTTPS on 443, 2053, 2083, 2087, 2096 and 8443 only.
pub const CDN_PORT: u16 = 2053;

/// Where the panel keeps its domains' certificates for the listener behind the CDNs:
/// `<dir>/<domain>/fullchain.pem` and `privkey.pem`, links to the files certbot keeps (so
/// they follow its renewals).
pub const CERT_DIR: &str = "/etc/kariz-panel/domains";

/// The HTTPS ports Cloudflare proxies.
pub const CLOUDFLARE_PORTS: [u16; 6] = [443, 2053, 2083, 2087, 2096, 8443];

/// A domain of the panel on a CDN.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Domain {
    pub id: String,
    pub name: String,
    /// `cloudflare` or `arvan`.
    pub kind: RouteKind,
    /// An IP of the CDN that agents dial instead of the name (a "clean" IP that gets
    /// through where the name's do not); empty: the name.
    pub clean_ip: String,
    /// The CDN's port agents dial (it forwards to the panel's [`CDN_PORT`]).
    pub port: u16,
    pub created: i64,
    /// A Let's Encrypt certificate for it is on this server.
    pub cert: bool,
    /// When that certificate became valid and when it stops (Unix seconds), as read from it;
    /// none when there is none or it cannot be read. Certbot renews it about 30 days before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_from: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_until: Option<i64>,
}

/// One route of a server's list, as the panel keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteSpec {
    pub kind: RouteKind,
    /// Tried, or skipped.
    pub on: bool,
    /// A CDN route: the domain's id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// A proxy route: `socks5://[user:password@]host:port`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,
    /// A direct route to another address of the panel than the one the agent joined with
    /// (its end of a private link to the server): an IP address or a name, without a port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
}

impl RouteSpec {
    pub fn direct() -> Self {
        Self {
            kind: RouteKind::Direct,
            on: true,
            domain: None,
            proxy: None,
            host: None,
        }
    }

    /// The panel at `host`, directly.
    pub fn direct_to(host: &str) -> Self {
        Self {
            host: Some(host.to_owned()),
            ..Self::direct()
        }
    }
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn random_id() -> Result<String> {
    crate::config::random_hex(6)
}

fn kind_of(text: &str) -> Option<RouteKind> {
    match text {
        "cloudflare" => Some(RouteKind::Cloudflare),
        "arvan" => Some(RouteKind::Arvan),
        _ => None,
    }
}

pub struct Routes {
    db: Db,
    /// Where the certificates are looked for (the tests use another).
    cert_dir: std::path::PathBuf,
}

impl Routes {
    pub fn new(db: Db) -> Self {
        Self {
            db,
            cert_dir: CERT_DIR.into(),
        }
    }

    pub fn domains(&self) -> Result<Vec<Domain>> {
        let conn = self.db.conn();
        let mut stmt = conn.prepare(
            "SELECT id, name, kind, clean_ip, port, created FROM domains ORDER BY created, name",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, u16>(4)?,
                r.get::<_, i64>(5)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, name, kind, clean_ip, port, created) = row?;
            let Some(kind) = kind_of(&kind) else {
                continue;
            };
            let path = self.cert_dir.join(&name).join("fullchain.pem");
            let dates = std::fs::read_to_string(&path)
                .ok()
                .and_then(|pem| crate::certinfo::validity(&pem));
            out.push(Domain {
                id,
                name,
                kind,
                clean_ip,
                port,
                created,
                cert: path.exists(),
                cert_from: dates.map(|d| d.not_before),
                cert_until: dates.map(|d| d.not_after),
            });
        }
        Ok(out)
    }

    pub fn domain(&self, id: &str) -> Result<Domain> {
        self.domains()?
            .into_iter()
            .find(|d| d.id == id)
            .ok_or_else(|| anyhow!("no_such_domain"))
    }

    /// Adds a domain. Errors: `bad_domain`, `bad_kind`, `bad_ip`, `bad_port` (for
    /// Cloudflare, one of [`CLOUDFLARE_PORTS`]), `domain_taken`.
    pub fn add_domain(&self, name: &str, kind: &str, clean_ip: &str, port: u16) -> Result<Domain> {
        let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
        if !valid_domain(&name) {
            bail!("bad_domain");
        }
        let kind = kind_of(kind).ok_or_else(|| anyhow!("bad_kind"))?;
        let clean_ip = clean_ip.trim();
        if !clean_ip.is_empty() && clean_ip.parse::<std::net::IpAddr>().is_err() {
            bail!("bad_ip");
        }
        if port == 0 || (kind == RouteKind::Cloudflare && !CLOUDFLARE_PORTS.contains(&port)) {
            bail!("bad_port");
        }
        let id = random_id()?;
        let made = self.db.conn().execute(
            "INSERT INTO domains (id, name, kind, clean_ip, port, created) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![id, name, kind.name(), clean_ip, port, now()],
        );
        if let Err(rusqlite::Error::SqliteFailure(e, _)) = &made {
            if e.code == rusqlite::ErrorCode::ConstraintViolation {
                bail!("domain_taken");
            }
        }
        made?;
        self.domain(&id)
    }

    /// Makes `cert` and `key` (a certificate certbot keeps) the one the listener behind the
    /// CDNs serves for `name`: links in [`CERT_DIR`] that follow its renewals.
    pub fn link_cert(&self, name: &str, cert: &str, key: &str) -> Result<()> {
        if !valid_domain(name) {
            bail!("bad_domain");
        }
        let dir = self.cert_dir.join(name);
        std::fs::create_dir_all(&dir)?;
        for (link, to) in [("fullchain.pem", cert), ("privkey.pem", key)] {
            let path = dir.join(link);
            let _ = std::fs::remove_file(&path);
            #[cfg(unix)]
            std::os::unix::fs::symlink(to, &path)?;
            #[cfg(not(unix))]
            std::fs::copy(to, &path)?;
        }
        Ok(())
    }

    /// Removes a domain, and its route from every server's list. Returns the servers whose
    /// list changed.
    pub fn delete_domain(&self, id: &str) -> Result<Vec<String>> {
        if let Ok(d) = self.domain(id) {
            // Only the links: the certificate itself stays where certbot keeps it.
            let _ = std::fs::remove_dir_all(self.cert_dir.join(&d.name));
        }
        let gone = self
            .db
            .conn()
            .execute("DELETE FROM domains WHERE id = ?1", [id])?;
        if gone == 0 {
            bail!("no_such_domain");
        }
        let mut changed = Vec::new();
        for (server, mut list) in self.all_lists()? {
            let before = list.len();
            list.retain(|r| r.domain.as_deref() != Some(id));
            if list.len() != before {
                if !list.iter().any(|r| r.on) {
                    list.insert(0, RouteSpec::direct());
                }
                self.store(&server, &list)?;
                changed.push(server);
            }
        }
        Ok(changed)
    }

    fn all_lists(&self) -> Result<Vec<(String, Vec<RouteSpec>)>> {
        let conn = self.db.conn();
        let mut stmt = conn.prepare("SELECT server, routes FROM server_routes")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        let mut out = Vec::new();
        for row in rows {
            let (server, text) = row?;
            out.push((server, serde_json::from_str(&text).unwrap_or_default()));
        }
        Ok(out)
    }

    /// The servers that have a list of their own (the others go direct).
    pub fn servers_with_lists(&self) -> Result<Vec<String>> {
        Ok(self.all_lists()?.into_iter().map(|(s, _)| s).collect())
    }

    fn store(&self, server: &str, list: &[RouteSpec]) -> Result<()> {
        self.db.conn().execute(
            "INSERT INTO server_routes (server, routes) VALUES (?1, ?2)
             ON CONFLICT (server) DO UPDATE SET routes = excluded.routes",
            params![server, serde_json::to_string(list)?],
        )?;
        Ok(())
    }

    /// A server's list: its own, else the panel's address alone.
    pub fn list(&self, server: &str) -> Result<Vec<RouteSpec>> {
        let text: Option<String> = self
            .db
            .conn()
            .query_row(
                "SELECT routes FROM server_routes WHERE server = ?1",
                [server],
                |r| r.get(0),
            )
            .optional()?;
        Ok(text
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_else(|| vec![RouteSpec::direct()]))
    }

    /// Sets a server's list. Errors: `no_route` (none is on), `bad_route` (a CDN route
    /// without one of the panel's domains, a proxy route without a valid proxy, or one
    /// listed twice).
    pub fn set_list(&self, server: &str, list: &[RouteSpec]) -> Result<()> {
        self.check_list(list)?;
        self.store(server, list)
    }

    /// Checks a list as [`Routes::set_list`] does, keeping nothing.
    pub fn check_list(&self, list: &[RouteSpec]) -> Result<()> {
        let domains = self.domains()?;
        let mut seen = HashSet::new();
        for r in list {
            let ok = match r.kind {
                RouteKind::Direct => {
                    r.domain.is_none()
                        && r.proxy.is_none()
                        && r.host.as_deref().map_or(true, crate::join::valid_host)
                }
                RouteKind::Cloudflare | RouteKind::Arvan => {
                    r.proxy.is_none()
                        && r.domain.as_deref().is_some_and(|id| {
                            domains.iter().any(|d| d.id == id && d.kind == r.kind)
                        })
                }
                RouteKind::Proxy => {
                    r.domain.is_none()
                        && r.proxy
                            .as_deref()
                            .is_some_and(|p| kariz::transport::socks::Socks5::parse(p).is_some())
                }
            };
            let ok = ok && (r.kind == RouteKind::Direct || r.host.is_none());
            let key = (r.kind, r.domain.clone(), r.proxy.clone(), r.host.clone());
            if !ok || !seen.insert(key) {
                bail!("bad_route");
            }
        }
        if !list.iter().any(|r| r.on) {
            bail!("no_route");
        }
        Ok(())
    }

    /// The default list for a new server whose first route is `first`: it, then the panel's
    /// address, then the other domains; a proxy given is tried last.
    pub fn default_list(
        &self,
        first: Option<RouteSpec>,
        proxy: Option<&str>,
    ) -> Result<Vec<RouteSpec>> {
        let mut out = Vec::new();
        if let Some(f) = first {
            out.push(f);
        }
        if !out.iter().any(|r| r.kind == RouteKind::Direct) {
            out.push(RouteSpec::direct());
        }
        for d in self.domains()? {
            if !out
                .iter()
                .any(|r| r.domain.as_deref() == Some(d.id.as_str()))
            {
                out.push(RouteSpec {
                    kind: d.kind,
                    on: true,
                    domain: Some(d.id),
                    ..RouteSpec::direct()
                });
            }
        }
        if let Some(p) = proxy {
            if !out.iter().any(|r| r.proxy.as_deref() == Some(p)) {
                out.push(RouteSpec {
                    kind: RouteKind::Proxy,
                    on: true,
                    proxy: Some(p.to_owned()),
                    ..RouteSpec::direct()
                });
            }
        }
        Ok(out)
    }

    /// What the agent is told: the routes that are on, in order, with each domain's name
    /// and what to dial.
    pub fn for_agent(&self, list: &[RouteSpec]) -> Result<Vec<Route>> {
        let domains = self.domains()?;
        let mut out = Vec::new();
        for r in list.iter().filter(|r| r.on) {
            match r.kind {
                RouteKind::Direct => out.push(Route {
                    addr: r.host.clone(),
                    ..Route::direct()
                }),
                RouteKind::Cloudflare | RouteKind::Arvan => {
                    let Some(d) = r
                        .domain
                        .as_deref()
                        .and_then(|id| domains.iter().find(|d| d.id == id))
                    else {
                        continue;
                    };
                    let host = if d.clean_ip.is_empty() {
                        d.name.clone()
                    } else if d.clean_ip.contains(':') {
                        format!("[{}]", d.clean_ip)
                    } else {
                        d.clean_ip.clone()
                    };
                    out.push(Route {
                        kind: d.kind,
                        domain: Some(d.name.clone()),
                        addr: Some(format!("{host}:{}", d.port)),
                        proxy: None,
                    });
                }
                RouteKind::Proxy => out.push(Route {
                    kind: RouteKind::Proxy,
                    domain: None,
                    addr: None,
                    proxy: r.proxy.clone(),
                }),
            }
        }
        if out.is_empty() {
            out.push(Route::direct());
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn routes() -> Routes {
        Routes {
            db: Db::in_memory().unwrap(),
            cert_dir: std::env::temp_dir().join("kariz-no-certs"),
        }
    }

    #[test]
    fn domains_are_checked_and_cloudflare_takes_its_ports_only() {
        let r = routes();
        let why = |res: Result<Domain>| format!("{:#}", res.unwrap_err());
        let cf = r
            .add_domain("Kariz2.Example.com.", "cloudflare", "", 2053)
            .unwrap();
        assert_eq!(
            (cf.name.as_str(), cf.kind, cf.port),
            ("kariz2.example.com", RouteKind::Cloudflare, 2053)
        );
        assert_eq!(
            why(r.add_domain("kariz2.example.com", "arvan", "", 443)),
            "domain_taken"
        );
        assert_eq!(
            why(r.add_domain("a.example.com", "cloudflare", "", 2054)),
            "bad_port"
        );
        assert!(r.add_domain("a.example.com", "arvan", "", 2054).is_ok());
        assert_eq!(why(r.add_domain("1.2.3.4", "arvan", "", 443)), "bad_domain");
        assert_eq!(
            why(r.add_domain("b.example.com", "fastly", "", 443)),
            "bad_kind"
        );
        assert_eq!(
            why(r.add_domain("b.example.com", "cloudflare", "x", 443)),
            "bad_ip"
        );
    }

    #[test]
    fn a_list_is_checked_and_the_agent_gets_the_routes_that_are_on() {
        let r = routes();
        let cf = r
            .add_domain("cf.example.com", "cloudflare", "104.16.1.1", 2053)
            .unwrap();
        let ar = r.add_domain("ar.example.com", "arvan", "", 443).unwrap();
        // A new server: nothing of its own, so the panel's address.
        assert_eq!(r.list("s1").unwrap(), vec![RouteSpec::direct()]);
        let first = RouteSpec {
            kind: RouteKind::Cloudflare,
            on: true,
            domain: Some(cf.id.clone()),
            ..RouteSpec::direct()
        };
        let list = r
            .default_list(Some(first), Some("socks5://127.0.0.1:1080"))
            .unwrap();
        let kinds: Vec<_> = list.iter().map(|x| x.kind).collect();
        assert_eq!(
            kinds,
            [
                RouteKind::Cloudflare,
                RouteKind::Direct,
                RouteKind::Arvan,
                RouteKind::Proxy
            ]
        );
        let mut list = list;
        list[1].on = false;
        r.set_list("s1", &list).unwrap();
        let agent = r.for_agent(&r.list("s1").unwrap()).unwrap();
        assert_eq!(agent.len(), 3, "the direct route is off");
        assert_eq!(agent[0].addr.as_deref(), Some("104.16.1.1:2053"));
        assert_eq!(agent[0].domain.as_deref(), Some("cf.example.com"));
        assert_eq!(agent[1].addr.as_deref(), Some("ar.example.com:443"));
        assert!(agent.iter().all(Route::valid));
        // Nothing on, twice the same, a domain of the other kind: refused.
        let why = |l: &[RouteSpec]| format!("{:#}", r.set_list("s1", l).unwrap_err());
        let off: Vec<_> = list
            .iter()
            .map(|x| RouteSpec {
                on: false,
                ..x.clone()
            })
            .collect();
        assert_eq!(why(&off), "no_route");
        assert_eq!(
            why(&[RouteSpec::direct(), RouteSpec::direct()]),
            "bad_route"
        );
        let wrong = RouteSpec {
            kind: RouteKind::Arvan,
            on: true,
            domain: Some(cf.id.clone()),
            ..RouteSpec::direct()
        };
        assert_eq!(why(&[wrong]), "bad_route");
        // The panel at another address of its own, beside the one the agent joined with.
        let two = [RouteSpec::direct_to("10.77.0.2"), RouteSpec::direct()];
        r.check_list(&two).unwrap();
        let agent = r.for_agent(&two).unwrap();
        assert_eq!(agent[0].label(), "direct (10.77.0.2)");
        assert_eq!(agent[1], Route::direct());
        assert!(agent.iter().all(Route::valid));
        assert_eq!(why(&[RouteSpec::direct_to("no host")]), "bad_route");
        assert_eq!(
            why(&[
                RouteSpec::direct_to("10.77.0.2"),
                RouteSpec::direct_to("10.77.0.2")
            ]),
            "bad_route"
        );
        // Deleting a domain takes it out of every list.
        assert_eq!(r.delete_domain(&ar.id).unwrap(), vec!["s1".to_owned()]);
        assert!(r
            .list("s1")
            .unwrap()
            .iter()
            .all(|x| x.kind != RouteKind::Arvan));
    }
}
