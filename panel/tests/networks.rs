//! Private networks through the hub and a real agent, with the agents' `ip` and `ping`
//! recorded instead of run (the real thing is `tests/gre_ns.sh`): a link is made on both
//! servers with the right addresses, key and public ends, reused for a second request,
//! undone when the path test fails, and refused while a tunnel uses it.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kariz_panel::agent::{self, Agent};
use kariz_panel::db::Db;
use kariz_panel::hub::{GreWay, Hub, LOCAL};
use kariz_panel::manage::{Fut, Systemd};
use kariz_panel::net::Exec;
use kariz_panel::netops;
use kariz_panel::pair::{self, PairRequest};

#[derive(Default)]
struct Fake {
    calls: Mutex<Vec<String>>,
    ping_fails: AtomicBool,
    /// The kernel refuses VXLAN interfaces.
    fail_vxlan: AtomicBool,
    /// `ip link del` of a link does not come back while this is set (a server that hangs).
    hang_del: Arc<AtomicBool>,
}

impl Fake {
    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

impl Exec for Fake {
    fn run(&self, program: &str, args: Vec<String>) -> Fut<anyhow::Result<(bool, String)>> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("{program} {}", args.join(" ")));
        let ok = !(program == "ping" && self.ping_fails.load(Ordering::SeqCst))
            && !(args.iter().any(|a| a == "vxlan") && self.fail_vxlan.load(Ordering::SeqCst));
        let out = if program == "ping" {
            "rtt min/avg/max/mdev = 1.0/1.5/2.0/0.2 ms\n".to_owned()
        } else {
            String::new()
        };
        let hang = (program == "ip"
            && args.len() == 3
            && args[0] == "link"
            && args[1] == "del"
            && !args[2].starts_with("kz-probe"))
        .then(|| self.hang_del.clone());
        Box::pin(async move {
            if let Some(hang) = hang {
                while hang.load(Ordering::SeqCst) {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
            Ok((ok, out))
        })
    }
}

async fn finished(hub: &Hub, id: &str) -> kariz_panel::pair::Op {
    for _ in 0..300 {
        let op = hub.ops.get(id).expect("the operation is known");
        if op.state != "running" {
            return op;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the operation did not finish");
}

#[tokio::test]
async fn links_are_made_on_both_servers_reused_undone_and_protected() {
    let root = tempfile::tempdir().unwrap();
    let (local_fake, agent_fake) = (Arc::new(Fake::default()), Arc::new(Fake::default()));
    let hub = Hub::with_options(
        Db::in_memory().unwrap(),
        root.path().join("kariz"),
        Arc::new(Systemd),
        Duration::from_secs(5),
        Some(root.path().join("panel")),
        Some(local_fake.clone()),
    );
    std::fs::create_dir_all(root.path().join("panel")).unwrap();
    let acceptor = kariz::link::Acceptor::bind("127.0.0.1:0", &hub.link_token().unwrap())
        .await
        .unwrap();
    let addr = acceptor.local_addr().unwrap().to_string();
    tokio::spawn(hub.clone().serve_agents(acceptor));

    let code = hub.create_join(Some("far-away"), &addr).unwrap();
    let agent_dir = root.path().join("agent");
    std::fs::create_dir_all(&agent_dir).unwrap();
    let agent_file = agent_dir.join("agent.toml");
    let config = agent::enroll_from_code(&code, &agent_file).unwrap();
    config.save(&agent_file).unwrap();
    let agent = Agent::with_exec(&agent_file, config, Arc::new(Systemd), agent_fake.clone());
    tokio::spawn(agent.run());
    let mut remote = None;
    for _ in 0..100 {
        remote = hub
            .snapshot()
            .unwrap()
            .into_iter()
            .find(|s| !s.local && s.online)
            .map(|s| s.id);
        if remote.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let remote = remote.expect("the agent joined");
    let (a, b) = if LOCAL < remote.as_str() {
        (LOCAL.to_owned(), remote.clone())
    } else {
        (remote.clone(), LOCAL.to_owned())
    };

    // addresses: both ends need one, and it must be a unicast IPv4 address
    assert!(hub.set_addr(LOCAL, "127.0.0.1").is_err());
    assert!(hub.set_addr(LOCAL, "not an address").is_err());
    assert!(hub.set_addr("nobody", "192.0.2.9").is_err());
    let net = hub
        .networks
        .create_network("main", "10.77.0.0/24", &[])
        .unwrap();

    // without addresses the operation says which server lacks one, and makes nothing
    let both = vec![LOCAL.to_owned(), remote.clone()];
    let op = netops::create_links(&hub, &net.id, both.clone(), None).unwrap();
    let done = finished(&hub, &op).await;
    assert_eq!(done.state, "failed");
    assert!(done.error.unwrap().starts_with("no_address:"));
    assert!(hub.networks.links(None).unwrap().is_empty());

    hub.set_addr(LOCAL, "192.0.2.1").unwrap();
    hub.set_addr(&remote, "192.0.2.2").unwrap();
    assert_eq!(
        hub.snapshot()
            .unwrap()
            .iter()
            .find(|s| s.local)
            .unwrap()
            .addr
            .as_deref(),
        Some("192.0.2.1")
    );

    // ---- a link ----
    let op = netops::create_links(&hub, &net.id, both.clone(), None).unwrap();
    let done = finished(&hub, &op).await;
    assert_eq!(done.state, "done", "{done:?}");
    let links = hub.networks.links(None).unwrap();
    assert_eq!(links.len(), 1);
    let link = &links[0];
    assert_eq!((link.subnet.as_str(), link.gre_key), ("10.77.0.0/30", 1));
    assert_eq!((&link.a, &link.b), (&a, &b));
    let make = |fake: &Fake| {
        fake.calls()
            .into_iter()
            .find(|c| {
                c.starts_with("ip tunnel add kz-")
                    && !c.contains("kz-probe")
                    && c.contains("mode gre")
            })
            .expect("the interface was made")
    };
    // each side is the other's remote, and has its own private address
    let (local_line, remote_line) = (make(&local_fake), make(&agent_fake));
    assert!(
        local_line.contains("local 192.0.2.1 remote 192.0.2.2 key 1"),
        "{local_line}"
    );
    assert!(
        remote_line.contains("local 192.0.2.2 remote 192.0.2.1 key 1"),
        "{remote_line}"
    );
    let local_addr = if link.a == LOCAL {
        &link.addr_a
    } else {
        &link.addr_b
    };
    assert!(local_fake
        .calls()
        .iter()
        .any(|c| c == &format!("ip addr add {local_addr}/30 dev {}", link.ifname)));
    // the path was tested from the first server
    let pinged = |fake: &Fake| {
        fake.calls()
            .iter()
            .any(|c| c.starts_with("ping -c 3 -W 2 -I kz-"))
    };
    assert!(pinged(&local_fake) || pinged(&agent_fake));

    // ---- asking again reuses the link ----
    let op = netops::create_links(&hub, &net.id, both.clone(), None).unwrap();
    assert_eq!(finished(&hub, &op).await.state, "done");
    assert_eq!(hub.networks.links(None).unwrap().len(), 1);

    // ---- a tunnel over the link listens on the end of the server that accepts it ----
    let end = |server: &str| {
        if link.a == server {
            link.addr_a.clone()
        } else {
            link.addr_b.clone()
        }
    };
    let tunnel = |mode: &str, network: Option<String>| PairRequest {
        name: "over".into(),
        entry: LOCAL.into(),
        exit: remote.clone(),
        mode: mode.into(),
        transport: "tcpmux".into(),
        profile: None,
        listen: "0.0.0.0:3080".into(),
        dial: "203.0.113.5:3080".into(),
        pool: None,
        ws_path: None,
        ws_host: None,
        tls_sni: None,
        mux: None,
        encryption: None,
        quic_obfs: false,
        max_conns_per_ip: None,
        udp_max_flows: None,
        proxy_protocol: None,
        tls_cert: None,
        tls_key: None,
        tls_host: None,
        forwards: Vec::new(),
        rotate: false,
        network,
    };
    let mut made = None;
    let direct = pair::over_network(
        &hub,
        "x",
        &tunnel("direct", Some(net.id.clone())),
        &mut made,
    )
    .await
    .unwrap()
    .expect("a network was named");
    assert_eq!(
        direct.listen,
        format!("{}:3080", end(&remote)),
        "the exit listens"
    );
    assert_eq!(direct.dial, direct.listen);
    let reverse = pair::over_network(
        &hub,
        "x",
        &tunnel("reverse", Some(net.id.clone())),
        &mut made,
    )
    .await
    .unwrap()
    .expect("a network was named");
    assert_eq!(
        reverse.listen,
        format!("{}:3080", end(LOCAL)),
        "the entry listens"
    );
    assert_eq!(reverse.dial, reverse.listen);
    assert!(
        reverse.network.is_none() && made.is_none(),
        "the link was there already"
    );
    // No network: the request is used as it is (a tunnel taken off a network).
    assert!(
        pair::over_network(&hub, "x", &tunnel("reverse", None), &mut made)
            .await
            .unwrap()
            .is_none()
    );

    // ---- removing a link takes its interface down on both servers ----
    let (fake_a, fake_b) = (&local_fake, &agent_fake);
    let before = (fake_a.calls().len(), fake_b.calls().len());
    netops::delete_link(&hub, &link.id, false).await.unwrap();
    assert!(hub.networks.links(None).unwrap().is_empty());
    // both servers were told the new (empty) list and took the interface down
    for _ in 0..50 {
        if fake_a.calls().len() > before.0 && fake_b.calls().len() > before.1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(local_fake
        .calls()
        .iter()
        .any(|c| c == &format!("ip link del {}", link.ifname)));
    assert!(agent_fake
        .calls()
        .iter()
        .any(|c| c == &format!("ip link del {}", link.ifname)));

    // ---- a path that does not pass: undone on both servers, nothing kept ----
    local_fake.ping_fails.store(true, Ordering::SeqCst);
    agent_fake.ping_fails.store(true, Ordering::SeqCst);
    let op = netops::create_links(&hub, &net.id, both, None).unwrap();
    let done = finished(&hub, &op).await;
    assert_eq!(done.state, "failed");
    assert_eq!(done.error.as_deref(), Some("gre_blocked"));
    assert!(
        hub.networks.links(None).unwrap().is_empty(),
        "the link was removed"
    );
    assert_eq!(done.steps.last().unwrap().id, "net_up");

    // ---- removing a server takes its links with it ----
    local_fake.ping_fails.store(false, Ordering::SeqCst);
    agent_fake.ping_fails.store(false, Ordering::SeqCst);
    let op =
        netops::create_links(&hub, &net.id, vec![LOCAL.to_owned(), remote.clone()], None).unwrap();
    assert_eq!(finished(&hub, &op).await.state, "done");
    assert_eq!(hub.networks.links(None).unwrap().len(), 1);
    assert!(hub.remove(&remote).unwrap());
    assert!(hub.networks.links(None).unwrap().is_empty());
    assert_eq!(hub.addr_of(&remote), None);
}

/// *Add server* over a private network: the panel makes its own end of the GRE link at once
/// and lists the server as waiting; the code carries the other end, which the agent makes
/// before it dials the panel's private address. A reconnect code through that address
/// carries the link again.
#[tokio::test]
async fn a_server_added_over_gre_makes_its_end_from_the_code_and_comes_in() {
    let root = tempfile::tempdir().unwrap();
    let (local_fake, agent_fake) = (Arc::new(Fake::default()), Arc::new(Fake::default()));
    let hub = Hub::with_options(
        Db::in_memory().unwrap(),
        root.path().join("kariz"),
        Arc::new(Systemd),
        Duration::from_secs(5),
        Some(root.path().join("panel")),
        Some(local_fake.clone()),
    );
    std::fs::create_dir_all(root.path().join("panel")).unwrap();
    let acceptor = kariz::link::Acceptor::bind("127.0.0.1:0", &hub.link_token().unwrap())
        .await
        .unwrap();
    let addr = acceptor.local_addr().unwrap().to_string();
    let port: u16 = addr.rsplit(':').next().unwrap().parse().unwrap();
    tokio::spawn(hub.clone().serve_agents(acceptor));

    // The panel must know its own public address: GRE runs between the two.
    let why = |r: anyhow::Result<kariz_panel::hub::GreJoin>| format!("{:#}", r.unwrap_err());
    assert_eq!(hub.addr_of(LOCAL), None);
    assert_eq!(
        why(hub
            .create_gre_join(
                None,
                "192.0.2.2",
                None,
                None,
                GreWay::Dial {
                    agent_port: port,
                    own: None
                }
            )
            .await),
        "no_address:local"
    );
    hub.set_addr(LOCAL, "192.0.2.1").unwrap();
    for (bad, code) in [
        ("not-an-ip", "bad_input"),
        ("127.0.0.1", "bad_input"),
        ("192.0.2.1", "same_address"),
    ] {
        assert_eq!(
            why(hub
                .create_gre_join(
                    None,
                    bad,
                    None,
                    None,
                    GreWay::Dial {
                        agent_port: port,
                        own: None
                    }
                )
                .await),
            code,
            "{bad}"
        );
    }
    assert!(hub.networks.networks().unwrap().is_empty());

    let made = hub
        .create_gre_join(
            Some("behind-gre"),
            "192.0.2.2",
            None,
            None,
            GreWay::Dial {
                agent_port: port,
                own: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        (made.name.as_str(), made.network.as_str()),
        ("behind-gre", "kariz")
    );
    // A network was made for it, and the link took a /30 of it.
    let nets = hub.networks.networks().unwrap();
    assert_eq!((nets.len(), nets[0].cidr.as_str()), (1, "10.77.0.0/16"));
    let link = hub.networks.links(None).unwrap().remove(0);
    assert!(
        [&link.a, &link.b].contains(&&made.id) && [&link.a, &link.b].contains(&&LOCAL.to_owned())
    );
    // The panel's end is up already, from its public address to the new server's.
    assert!(
        local_fake.calls().iter().any(|c| c
            == &format!(
                "ip tunnel add {} mode gre local 192.0.2.1 remote 192.0.2.2 key 1 ttl 64",
                link.ifname
            )),
        "{:?}",
        local_fake.calls()
    );
    // Listed, waiting for its agent, as a server that comes in through the link.
    let listed = |hub: &Hub| {
        hub.snapshot()
            .unwrap()
            .into_iter()
            .find(|s| s.id == made.id)
            .unwrap()
    };
    let waiting = listed(&hub);
    assert!(!waiting.online && waiting.last_seen.is_none());
    assert_eq!(waiting.gre.map(|g| g.network).as_deref(), Some("kariz"));
    assert_eq!(waiting.addr.as_deref(), Some("192.0.2.2"));
    // The same address cannot be added twice: that server is reconnected instead.
    assert_eq!(
        why(hub
            .create_gre_join(
                None,
                "192.0.2.2",
                None,
                None,
                GreWay::Dial {
                    agent_port: port,
                    own: None
                }
            )
            .await),
        format!("address_taken:{}", made.id)
    );

    // The code: the panel's private address, and the new server's end of the link.
    let code = kariz_panel::join::decode(&made.code).unwrap();
    assert_eq!(code.p, format!("{}:{port}", made.panel_addr));
    let theirs = code.g.clone().expect("the code carries the link");
    assert_eq!(
        (theirs.local.as_str(), theirs.remote.as_str(), theirs.key),
        ("192.0.2.2", "192.0.2.1", link.gre_key)
    );
    assert_eq!(
        (theirs.address.as_str(), theirs.peer.as_str()),
        (made.server_addr.as_str(), made.panel_addr.as_str())
    );
    assert_eq!(theirs.name, link.ifname);

    // ---- the agent joins with it ----
    let agent_dir = root.path().join("agent");
    std::fs::create_dir_all(&agent_dir).unwrap();
    let agent_file = agent_dir.join("agent.toml");
    let mut config = agent::enroll_from_code(&made.code, &agent_file).unwrap();
    // Its end of the link is saved, to be made when the agent starts.
    let saved = std::fs::read_to_string(agent_dir.join("net.toml")).unwrap();
    assert!(
        saved.contains(&link.ifname) && saved.contains("192.0.2.1"),
        "{saved}"
    );
    // (Here the private address is not routed: the agent is sent to the panel directly,
    // as the link would carry it.)
    config.panel = addr.clone();
    config.save(&agent_file).unwrap();
    let agent = Agent::with_exec(&agent_file, config, Arc::new(Systemd), agent_fake.clone());
    tokio::spawn(agent.run());
    for _ in 0..100 {
        if listed(&hub).online {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let joined = listed(&hub);
    assert!(joined.online, "the agent came in as the waiting server");
    assert_eq!(joined.name, "behind-gre");
    // The agent made its end before it dialed: from its address to the panel's.
    let first = agent_fake.calls().into_iter().position(|c| {
        c.starts_with(&format!(
            "ip tunnel add {} mode gre local 192.0.2.2 remote 192.0.2.1",
            link.ifname
        ))
    });
    assert!(first.is_some(), "{:?}", agent_fake.calls());

    // ---- a code to reconnect it through the panel's private address carries the link ----
    let again = hub
        .create_rejoin(&made.id, &format!("{}:{port}", made.panel_addr), None)
        .unwrap();
    assert_eq!(kariz_panel::join::decode(&again).unwrap().g, Some(theirs));
    // One through a public address does not.
    let public = hub
        .create_rejoin(&made.id, "192.0.2.1:29001", None)
        .unwrap();
    assert_eq!(kariz_panel::join::decode(&public).unwrap().g, None);

    // ---- removing the server takes the link, and the panel's end of it, with it ----
    assert!(hub.remove(&made.id).unwrap());
    assert!(hub.networks.links(None).unwrap().is_empty());
    let mut gone = false;
    for _ in 0..50 {
        gone = local_fake
            .calls()
            .iter()
            .any(|c| c == &format!("ip link del {}", link.ifname));
        if gone {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(gone, "{:?}", local_fake.calls());
}

/// *Add server* with the panel connecting over a private network: the panel makes its end
/// of the GRE link and dials the new server at the server's end of it; the code carries
/// that end and makes the agent listen. *Edit* can move a known server onto such a link,
/// and a code for a server the panel dials across one carries the link again.
#[tokio::test]
async fn a_reverse_server_is_reached_across_a_gre_link() {
    let root = tempfile::tempdir().unwrap();
    let local_fake = Arc::new(Fake::default());
    let hub = Hub::with_options(
        Db::in_memory().unwrap(),
        root.path().join("kariz"),
        Arc::new(Systemd),
        Duration::from_secs(5),
        Some(root.path().join("panel")),
        Some(local_fake.clone()),
    );
    std::fs::create_dir_all(root.path().join("panel")).unwrap();
    hub.set_addr(LOCAL, "192.0.2.1").unwrap();
    let why = |r: anyhow::Result<kariz_panel::hub::GreJoin>| format!("{:#}", r.unwrap_err());
    for port in [0, u16::MAX] {
        assert_eq!(
            why(hub
                .create_gre_join(None, "192.0.2.2", None, None, GreWay::Reverse { port })
                .await),
            "bad_input"
        );
    }

    let made = hub
        .create_gre_join(
            Some("far"),
            "192.0.2.2",
            None,
            Some("kcp"),
            GreWay::Reverse { port: 29501 },
        )
        .await
        .unwrap();
    let link = hub.networks.links(None).unwrap().remove(0);
    // The panel's end is up, and the panel dials the server's end of the link.
    assert!(local_fake.calls().iter().any(|c| c.starts_with(&format!(
        "ip tunnel add {} mode gre local 192.0.2.1 remote 192.0.2.2",
        link.ifname
    ))));
    let target = hub.reverse_of(&made.id).expect("the panel dials it");
    assert_eq!(
        (
            target.host.as_str(),
            target.port,
            target.transport.as_deref()
        ),
        (made.server_addr.as_str(), 29501, Some("kcp"))
    );
    // The code makes the agent make its end, then listen; it dials nothing.
    let code = kariz_panel::join::decode(&made.code).unwrap();
    assert_eq!(code.p, "");
    assert_eq!(code.l.as_deref(), Some("0.0.0.0:29501"));
    assert_eq!(code.x.as_deref(), Some("kcp"));
    let theirs = code.g.clone().expect("the code carries the link");
    assert_eq!(
        (
            theirs.local.as_str(),
            theirs.remote.as_str(),
            theirs.address.as_str()
        ),
        ("192.0.2.2", "192.0.2.1", made.server_addr.as_str())
    );
    // Listed as one that uses the link, and the link cannot go while the panel dials across it.
    let listed = hub
        .snapshot()
        .unwrap()
        .into_iter()
        .find(|s| s.id == made.id)
        .unwrap();
    assert_eq!(listed.gre.map(|g| g.link), Some(link.id.clone()));
    assert_eq!(
        format!(
            "{:#}",
            netops::delete_link(&hub, &link.id, false)
                .await
                .unwrap_err()
        ),
        format!("agent_uses:{}", made.id)
    );
    // A code for it at that address carries the link again; at a public one it does not.
    let again = hub
        .create_reverse_rejoin(
            &made.id,
            kariz_panel::reverse::Reverse::new(&made.server_addr, 29501, None).unwrap(),
        )
        .unwrap();
    assert_eq!(kariz_panel::join::decode(&again).unwrap().g, Some(theirs));
    let public = hub
        .create_reverse_rejoin(
            &made.id,
            kariz_panel::reverse::Reverse::new("192.0.2.2", 29501, None).unwrap(),
        )
        .unwrap();
    assert_eq!(kariz_panel::join::decode(&public).unwrap().g, None);

    // ---- Edit: a server the panel dials at its public address moves onto a new link ----
    let plain = hub
        .create_reverse_join(
            Some("plain"),
            kariz_panel::reverse::Reverse::new("192.0.2.3", 29001, None).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        why(hub
            .create_gre_rejoin(
                &plain.id,
                "192.0.2.2",
                None,
                None,
                GreWay::Reverse { port: 29001 }
            )
            .await),
        format!("address_taken:{}", made.id)
    );
    assert_eq!(
        why(hub
            .create_gre_rejoin(
                "nobody",
                "192.0.2.9",
                None,
                None,
                GreWay::Reverse { port: 29001 }
            )
            .await),
        "no_such_server"
    );
    let moved = hub
        .create_gre_rejoin(
            &plain.id,
            "192.0.2.3",
            None,
            None,
            GreWay::Reverse { port: 29002 },
        )
        .await
        .unwrap();
    assert_eq!(
        (moved.id.as_str(), moved.name.as_str()),
        (plain.id.as_str(), "plain")
    );
    assert_eq!(hub.networks.links(None).unwrap().len(), 2);
    let target = hub.reverse_of(&plain.id).unwrap();
    assert_eq!(
        (target.host.as_str(), target.port),
        (moved.server_addr.as_str(), 29002)
    );
    let code = kariz_panel::join::decode(&moved.code).unwrap();
    assert_eq!(code.l.as_deref(), Some("0.0.0.0:29002"));
    assert_eq!(code.g.map(|g| g.address), Some(moved.server_addr.clone()));
    // Asked again, the link it has is taken, not a second one.
    hub.create_gre_rejoin(
        &plain.id,
        "192.0.2.3",
        None,
        None,
        GreWay::Reverse { port: 29002 },
    )
    .await
    .unwrap();
    assert_eq!(hub.networks.links(None).unwrap().len(), 2);
}

/// The panel's own server and one agent, both with their `ip` and `ping` recorded, and
/// both with a public address.
async fn two_servers(root: &std::path::Path) -> (Arc<Hub>, String, Arc<Fake>, Arc<Fake>) {
    let (local_fake, agent_fake) = (Arc::new(Fake::default()), Arc::new(Fake::default()));
    let hub = Hub::with_options(
        Db::in_memory().unwrap(),
        root.join("kariz"),
        Arc::new(Systemd),
        Duration::from_secs(5),
        Some(root.join("panel")),
        Some(local_fake.clone()),
    );
    std::fs::create_dir_all(root.join("panel")).unwrap();
    let acceptor = kariz::link::Acceptor::bind("127.0.0.1:0", &hub.link_token().unwrap())
        .await
        .unwrap();
    let addr = acceptor.local_addr().unwrap().to_string();
    tokio::spawn(hub.clone().serve_agents(acceptor));
    let code = hub.create_join(Some("far-away"), &addr).unwrap();
    let agent_dir = root.join("agent");
    std::fs::create_dir_all(&agent_dir).unwrap();
    let agent_file = agent_dir.join("agent.toml");
    let config = agent::enroll_from_code(&code, &agent_file).unwrap();
    config.save(&agent_file).unwrap();
    let agent = Agent::with_exec(&agent_file, config, Arc::new(Systemd), agent_fake.clone());
    tokio::spawn(agent.run());
    let mut remote = None;
    for _ in 0..100 {
        remote = hub
            .snapshot()
            .unwrap()
            .into_iter()
            .find(|s| !s.local && s.online)
            .map(|s| s.id);
        if remote.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let remote = remote.expect("the agent joined");
    hub.set_addr(LOCAL, "192.0.2.1").unwrap();
    hub.set_addr(&remote, "192.0.2.2").unwrap();
    (hub, remote, local_fake, agent_fake)
}

#[tokio::test]
async fn a_vxlan_network_makes_vxlan_links_on_its_port_with_a_vni_of_their_own() {
    use kariz_panel::wire::LinkKind;
    let root = tempfile::tempdir().unwrap();
    let (hub, remote, local_fake, agent_fake) = two_servers(root.path()).await;
    let both = vec![LOCAL.to_owned(), remote.clone()];

    // a port is VXLAN's alone, and a VXLAN network without one takes 4789
    assert!(hub
        .networks
        .create_network_of("g", "10.70.0.0/24", LinkKind::Gre, 4789, &[])
        .is_err());
    let plain = hub
        .networks
        .create_network_of("plain", "10.71.0.0/24", LinkKind::Vxlan, 0, &[])
        .unwrap();
    assert_eq!((plain.kind, plain.port), (LinkKind::Vxlan, 4789));

    let net = hub
        .networks
        .create_network_of("vx", "10.77.0.0/24", LinkKind::Vxlan, 8472, &[])
        .unwrap();
    let op = netops::create_links(&hub, &net.id, both.clone(), None).unwrap();
    let done = finished(&hub, &op).await;
    assert_eq!(done.state, "done", "{done:?}");
    let link = hub.networks.links(Some(&net.id)).unwrap().remove(0);
    assert_eq!(
        (link.kind, link.port, link.gre_key),
        (LinkKind::Vxlan, 8472, 1)
    );
    let made = |fake: &Fake| {
        fake.calls()
            .into_iter()
            .find(|c| c.starts_with(&format!("ip link add {} type vxlan", link.ifname)))
            .expect("the VXLAN interface was made")
    };
    assert_eq!(
        made(&local_fake),
        format!(
            "ip link add {} type vxlan id 1 local 192.0.2.1 remote 192.0.2.2 dstport 8472 ttl 64",
            link.ifname
        )
    );
    assert!(made(&agent_fake).contains("local 192.0.2.2 remote 192.0.2.1 dstport 8472"));
    assert!(local_fake
        .calls()
        .contains(&format!("ip link set {} mtu 1450 up", link.ifname)));
    // the panel's list for the agent carries the kind and port, so a reconnect keeps it VXLAN
    let specs = hub.net_specs(&remote).unwrap();
    assert_eq!((specs[0].kind, specs[0].port), (LinkKind::Vxlan, 8472));

    // a GRE network beside it: a GRE link between the same pair, with a key of its own
    let gre = hub
        .networks
        .create_network("gre", "10.78.0.0/24", &[])
        .unwrap();
    let op = netops::create_links(&hub, &gre.id, both.clone(), None).unwrap();
    assert_eq!(finished(&hub, &op).await.state, "done");
    let g = hub.networks.links(Some(&gre.id)).unwrap().remove(0);
    assert_eq!((g.kind, g.port, g.gre_key), (LinkKind::Gre, 0, 2));

    // a blocked UDP path: the test fails, says which port, and the link goes again
    let other = hub
        .networks
        .create_network_of("vx2", "10.79.0.0/24", LinkKind::Vxlan, 0, &[])
        .unwrap();
    agent_fake.ping_fails.store(true, Ordering::SeqCst);
    local_fake.ping_fails.store(true, Ordering::SeqCst);
    let op = netops::create_links(&hub, &other.id, both.clone(), None).unwrap();
    let done = finished(&hub, &op).await;
    assert_eq!(done.state, "failed");
    assert_eq!(done.error.as_deref(), Some("vxlan_blocked:4789"));
    assert!(hub.networks.links(Some(&other.id)).unwrap().is_empty());
}

#[tokio::test]
async fn a_server_that_cannot_make_vxlan_is_named_and_nothing_is_made() {
    use kariz_panel::wire::LinkKind;
    let root = tempfile::tempdir().unwrap();
    let (hub, remote, _local_fake, agent_fake) = two_servers(root.path()).await;
    // The far server's kernel refuses VXLAN (no module, a container).
    agent_fake.fail_vxlan.store(true, Ordering::SeqCst);
    let net = hub
        .networks
        .create_network_of("vx", "10.77.0.0/24", LinkKind::Vxlan, 0, &[])
        .unwrap();
    let op =
        netops::create_links(&hub, &net.id, vec![LOCAL.to_owned(), remote.clone()], None).unwrap();
    let done = finished(&hub, &op).await;
    assert_eq!(done.state, "failed");
    assert_eq!(done.error, Some(format!("no_vxlan:{remote}")));
    assert!(hub.networks.links(None).unwrap().is_empty());
    assert!(!agent_fake
        .calls()
        .iter()
        .any(|c| c.contains("type vxlan") && !c.contains("kz-probev")));
}

/// *Add server*, over a VXLAN link: with only a GRE network there, the panel makes a VXLAN one
/// (`kariz-vxlan`, UDP 4789) for it, brings up its own end as a VXLAN interface, and the code
/// carries the other end as VXLAN, which the agent makes before it dials.
#[tokio::test]
async fn a_server_added_over_vxlan_gets_a_vxlan_network_and_link() {
    use kariz_panel::wire::LinkKind;
    let root = tempfile::tempdir().unwrap();
    let (local_fake, agent_fake) = (Arc::new(Fake::default()), Arc::new(Fake::default()));
    let hub = Hub::with_options(
        Db::in_memory().unwrap(),
        root.path().join("kariz"),
        Arc::new(Systemd),
        Duration::from_secs(5),
        Some(root.path().join("panel")),
        Some(local_fake.clone()),
    );
    std::fs::create_dir_all(root.path().join("panel")).unwrap();
    let acceptor = kariz::link::Acceptor::bind("127.0.0.1:0", &hub.link_token().unwrap())
        .await
        .unwrap();
    let addr = acceptor.local_addr().unwrap().to_string();
    let port: u16 = addr.rsplit(':').next().unwrap().parse().unwrap();
    tokio::spawn(hub.clone().serve_agents(acceptor));
    hub.set_addr(LOCAL, "192.0.2.1").unwrap();
    let gre = hub
        .networks
        .create_network("kariz", "10.77.0.0/16", &[])
        .unwrap();

    // A GRE network asked for by id with VXLAN asked for too is a mistake of the page.
    let why = |r: anyhow::Result<kariz_panel::hub::GreJoin>| format!("{:#}", r.unwrap_err());
    assert_eq!(
        why(hub
            .create_link_join(
                None,
                "192.0.2.2",
                Some(&gre.id),
                Some(LinkKind::Vxlan),
                None,
                GreWay::Dial {
                    agent_port: port,
                    own: None
                }
            )
            .await),
        "bad_input"
    );

    let made = hub
        .create_link_join(
            Some("behind-vxlan"),
            "192.0.2.2",
            None,
            Some(LinkKind::Vxlan),
            None,
            GreWay::Dial {
                agent_port: port,
                own: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(made.kind, LinkKind::Vxlan);
    assert_eq!(made.network, "kariz-vxlan");
    let vx = hub
        .networks
        .networks()
        .unwrap()
        .into_iter()
        .find(|n| n.kind == LinkKind::Vxlan)
        .expect("a VXLAN network was made");
    assert_eq!((vx.name.as_str(), vx.port), ("kariz-vxlan", 4789));
    assert_eq!(vx.cidr, "10.88.0.0/16", "the next pool, beside the GRE one");
    let link = hub.networks.links(Some(&vx.id)).unwrap().remove(0);
    assert!(
        local_fake.calls().iter().any(|c| c
            == &format!(
            "ip link add {} type vxlan id 1 local 192.0.2.1 remote 192.0.2.2 dstport 4789 ttl 64",
            link.ifname
        )),
        "{:?}",
        local_fake.calls()
    );

    // The code carries the server's end as VXLAN.
    let code = kariz_panel::join::decode(&made.code).unwrap();
    let theirs = code.g.clone().expect("the code carries the link");
    assert_eq!(
        (theirs.kind, theirs.port, theirs.mtu),
        (LinkKind::Vxlan, 4789, 1450)
    );
    assert_eq!(
        (theirs.local.as_str(), theirs.remote.as_str()),
        ("192.0.2.2", "192.0.2.1")
    );

    // The agent joins with it, makes its VXLAN end, then comes in.
    let agent_dir = root.path().join("agent");
    std::fs::create_dir_all(&agent_dir).unwrap();
    let agent_file = agent_dir.join("agent.toml");
    let mut config = agent::enroll_from_code(&made.code, &agent_file).unwrap();
    let saved = std::fs::read_to_string(agent_dir.join("net.toml")).unwrap();
    assert!(saved.contains(r#"kind = "vxlan""#), "{saved}");
    config.panel = addr.clone();
    config.save(&agent_file).unwrap();
    let agent = Agent::with_exec(&agent_file, config, Arc::new(Systemd), agent_fake.clone());
    tokio::spawn(agent.run());
    let mut online = false;
    for _ in 0..100 {
        online = hub
            .snapshot()
            .unwrap()
            .iter()
            .any(|s| s.id == made.id && s.online);
        if online {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(online, "the agent came in");
    assert!(
        agent_fake.calls().iter().any(|c| c.starts_with(&format!(
            "ip link add {} type vxlan id 1 local 192.0.2.2 remote 192.0.2.1 dstport 4789",
            link.ifname
        ))),
        "{:?}",
        agent_fake.calls()
    );
}

/// *Add server* with several ways at once, a private link among them: the code carries the
/// link and every way in the order asked for, and the server's list is the same. A list that
/// is not valid leaves nothing made.
#[tokio::test]
async fn a_server_is_added_with_a_private_link_among_its_ways() {
    use kariz_panel::routes::RouteSpec;
    use kariz_panel::wire::{LinkKind, RouteKind};
    let root = tempfile::tempdir().unwrap();
    let hub = Hub::with_options(
        Db::in_memory().unwrap(),
        root.path().join("kariz"),
        Arc::new(Systemd),
        Duration::from_secs(5),
        Some(root.path().join("panel")),
        Some(Arc::new(Fake::default())),
    );
    std::fs::create_dir_all(root.path().join("panel")).unwrap();
    hub.set_addr(LOCAL, "192.0.2.1").unwrap();
    let domain = hub
        .routes
        .add_domain("cdn.example.com", "cloudflare", "", 2053)
        .unwrap();
    let cdn = RouteSpec {
        kind: RouteKind::Cloudflare,
        domain: Some(domain.id.clone()),
        ..RouteSpec::direct()
    };
    let way = GreWay::Dial {
        agent_port: 40000,
        own: None,
    };
    let add = |ip: &'static str, panel: Option<&'static str>, ways: Vec<Option<RouteSpec>>| {
        let hub = hub.clone();
        async move {
            hub.create_link_join_ways(None, ip, None, Some(LinkKind::Gre), None, way, panel, &ways)
                .await
        }
    };

    // Cloudflare first, then the link, then the panel's own address.
    let ways = vec![Some(cdn.clone()), None, Some(RouteSpec::direct())];
    let made = add("192.0.2.2", Some("192.0.2.1"), ways).await.unwrap();
    let code = kariz_panel::join::decode(&made.code).unwrap();
    assert_eq!(code.p, "192.0.2.1:40000");
    assert_eq!(code.g.as_ref().unwrap().address, made.server_addr);
    let labels: Vec<_> = code.r.iter().map(|r| r.label()).collect();
    let link = format!("direct ({})", made.panel_addr);
    assert_eq!(labels, ["cloudflare (cdn.example.com)", &link, "direct"]);
    assert_eq!(
        hub.routes.list(&made.id).unwrap(),
        [
            cdn.clone(),
            RouteSpec::direct_to(&made.panel_addr),
            RouteSpec::direct()
        ]
    );
    // A new code for it later carries the link too, with the panel's own address dialed.
    let again = hub
        .create_rejoin(&made.id, "192.0.2.1:40000", None)
        .unwrap();
    let again = kariz_panel::join::decode(&again).unwrap();
    assert_eq!(again.g.unwrap().name, code.g.unwrap().name);
    assert_eq!(again.r, code.r);

    // Without the panel's own address, the link is what the agent dials.
    let made = add("192.0.2.3", None, vec![None, Some(cdn.clone())])
        .await
        .unwrap();
    let code = kariz_panel::join::decode(&made.code).unwrap();
    assert_eq!(code.p, format!("{}:40000", made.panel_addr));
    let labels: Vec<_> = code.r.iter().map(|r| r.label()).collect();
    assert_eq!(labels, ["direct", "cloudflare (cdn.example.com)"]);

    // The same way twice: refused before anything is made.
    let before = hub.snapshot().unwrap().len();
    let twice = vec![None, Some(cdn.clone()), Some(cdn)];
    let why = add("192.0.2.4", None, twice).await.unwrap_err();
    assert_eq!(format!("{why:#}"), "bad_route");
    assert_eq!(hub.snapshot().unwrap().len(), before);
}

/// *Add server* over a GRE link with an agents port of the server's own: the panel listens
/// on it before any link is made, the code dials it across the link, and a reconnect keeps
/// it (or clears it, given the panel's port). A port that is taken leaves nothing made.
#[tokio::test]
async fn a_server_added_over_gre_dials_an_agents_port_of_its_own() {
    let root = tempfile::tempdir().unwrap();
    let local_fake = Arc::new(Fake::default());
    let hub = Hub::with_options(
        Db::in_memory().unwrap(),
        root.path().join("kariz"),
        Arc::new(Systemd),
        Duration::from_secs(5),
        Some(root.path().join("panel")),
        Some(local_fake.clone()),
    );
    std::fs::create_dir_all(root.path().join("panel")).unwrap();
    let acceptor = kariz::link::Acceptor::bind("127.0.0.1:0", &hub.link_token().unwrap())
        .await
        .unwrap();
    let main = acceptor.local_addr().unwrap().port();
    tokio::spawn(hub.clone().serve_agents(acceptor));
    hub.set_agent_listen(kariz_panel::agent_ports::AgentListen {
        listen: format!("127.0.0.1:{main}"),
        web_port: 1,
        cert: root.path().join("none.pem"),
        key: root.path().join("none.key"),
    });
    hub.set_addr(LOCAL, "192.0.2.1").unwrap();
    let dial = |own| GreWay::Dial {
        agent_port: main,
        own,
    };

    // The port after the panel's agents port is taken (WSS and QUIC use it).
    let taken = hub
        .create_gre_join(None, "192.0.2.2", None, None, dial(Some(main + 1)))
        .await;
    assert_eq!(format!("{:#}", taken.unwrap_err()), "port_taken:agents");
    assert_eq!(hub.snapshot().unwrap().len(), 1, "only the panel's server");
    assert!(hub.networks.links(None).unwrap().is_empty());
    assert!(!local_fake
        .calls()
        .iter()
        .any(|c| c.contains("remote 192.0.2.2") && !c.contains("kz-probe")));

    // A free port (and the next one).
    let mut made = None;
    for _ in 0..20 {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let p = probe.local_addr().unwrap().port();
        drop(probe);
        if p == u16::MAX {
            continue;
        }
        if let Ok(m) = hub
            .create_gre_join(Some("own-port"), "192.0.2.2", None, None, dial(Some(p)))
            .await
        {
            made = Some((m, p));
            break;
        }
    }
    let (made, own) = made.expect("a free port was found");
    let code = kariz_panel::join::decode(&made.code).unwrap();
    assert_eq!(code.p, format!("{}:{own}", made.panel_addr));
    assert!(code.g.is_some(), "the code carries the link");
    assert_eq!(hub.agent_port_of(&made.id), Some(own));
    let view = hub
        .snapshot()
        .unwrap()
        .into_iter()
        .find(|s| s.id == made.id)
        .unwrap();
    assert_eq!(view.agent_port, Some(own));

    // A reconnect across the link keeps the port it has, or clears it.
    let again = hub
        .create_gre_rejoin(&made.id, "192.0.2.2", None, None, dial(None))
        .await
        .unwrap();
    assert_eq!(
        kariz_panel::join::decode(&again.code).unwrap().p,
        format!("{}:{own}", made.panel_addr)
    );
    let cleared = hub
        .create_gre_rejoin(&made.id, "192.0.2.2", None, None, dial(Some(main)))
        .await
        .unwrap();
    assert_eq!(
        kariz_panel::join::decode(&cleared.code).unwrap().p,
        format!("{}:{main}", made.panel_addr)
    );
    assert_eq!(hub.agent_port_of(&made.id), None);
}

/// Waits for `what` to be true, or fails the test after ten seconds.
async fn until(what: &str, mut ok: impl FnMut() -> bool) {
    for _ in 0..200 {
        if ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

fn online(hub: &Hub, id: &str) -> bool {
    hub.snapshot()
        .unwrap()
        .iter()
        .any(|s| s.id == id && s.online)
}

/// Whether `fake` was asked to remove `ifname` after its first `from` calls.
fn deleted(fake: &Fake, from: usize, ifname: &str) -> bool {
    fake.calls()[from..]
        .iter()
        .any(|c| c == &format!("ip link del {ifname}"))
}

/// Deleting never fails or waits because of a server: a link or a whole network goes from
/// the panel at once whatever state its servers are in, and the interface goes from a
/// server that was offline as soon as it connects again.
#[tokio::test]
async fn a_link_and_a_network_are_deleted_while_a_server_is_offline_and_it_cleans_up_on_return() {
    let root = tempfile::tempdir().unwrap();
    let (local_fake, agent_fake) = (Arc::new(Fake::default()), Arc::new(Fake::default()));
    let hub = Hub::with_options(
        Db::in_memory().unwrap(),
        root.path().join("kariz"),
        Arc::new(Systemd),
        Duration::from_secs(5),
        Some(root.path().join("panel")),
        Some(local_fake.clone()),
    );
    std::fs::create_dir_all(root.path().join("panel")).unwrap();
    let acceptor = kariz::link::Acceptor::bind("127.0.0.1:0", &hub.link_token().unwrap())
        .await
        .unwrap();
    let addr = acceptor.local_addr().unwrap().to_string();
    tokio::spawn(hub.clone().serve_agents(acceptor));
    let code = hub.create_join(Some("far-away"), &addr).unwrap();
    let agent_file = root.path().join("agent").join("agent.toml");
    std::fs::create_dir_all(agent_file.parent().unwrap()).unwrap();
    let config = agent::enroll_from_code(&code, &agent_file).unwrap();
    config.save(&agent_file).unwrap();
    let agent = Agent::with_exec(&agent_file, config, Arc::new(Systemd), agent_fake.clone());
    let running = tokio::spawn(agent.run());
    let mut remote = String::new();
    until("the agent to join", || {
        if let Some(s) = hub
            .snapshot()
            .unwrap()
            .into_iter()
            .find(|s| !s.local && s.online)
        {
            remote = s.id;
        }
        !remote.is_empty()
    })
    .await;
    hub.set_addr(LOCAL, "192.0.2.1").unwrap();
    hub.set_addr(&remote, "192.0.2.2").unwrap();
    let both = vec![LOCAL.to_owned(), remote.clone()];
    let one = hub
        .networks
        .create_network("one", "10.77.0.0/24", &[])
        .unwrap();
    let two = hub
        .networks
        .create_network("two", "10.78.0.0/24", &[])
        .unwrap();
    for net in [&one, &two] {
        let op = netops::create_links(&hub, &net.id, both.clone(), None).unwrap();
        assert_eq!(finished(&hub, &op).await.state, "done");
    }
    let first = hub.networks.links(Some(&one.id)).unwrap().remove(0);
    let second = hub.networks.links(Some(&two.id)).unwrap().remove(0);

    // ---- the agent goes away ----
    running.abort();
    until("the server to show offline", || !online(&hub, &remote)).await;

    // A link: gone from the panel at once, and from the panel's own server; the other
    // server is named as the one that removes it later.
    let (mark_l, mark_a) = (local_fake.calls().len(), agent_fake.calls().len());
    let started = std::time::Instant::now();
    let later = netops::delete_link(&hub, &first.id, false).await.unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "no waiting on an offline server"
    );
    assert_eq!(later, vec![remote.clone()]);
    assert_eq!(hub.networks.links(None).unwrap().len(), 1);
    assert!(deleted(&local_fake, mark_l, &first.ifname));
    assert_eq!(
        hub.networks.pending_downs(&remote).unwrap(),
        vec![first.ifname.clone()]
    );
    assert!(hub.networks.pending_downs(LOCAL).unwrap().is_empty());

    // A network that has links is refused unless its links are to go too...
    assert!(hub.networks.delete_network(&two.id).is_err());
    // ...and with them it goes at once, the same way.
    let later = netops::delete_network(&hub, &two.id, false).await.unwrap();
    assert_eq!(later, vec![remote.clone()]);
    assert!(hub.networks.links(None).unwrap().is_empty());
    assert!(!hub
        .networks
        .networks()
        .unwrap()
        .iter()
        .any(|n| n.id == two.id));
    assert!(deleted(&local_fake, mark_l, &second.ifname));
    let mut waiting = vec![first.ifname.clone(), second.ifname.clone()];
    waiting.sort();
    assert_eq!(hub.networks.pending_downs(&remote).unwrap(), waiting);
    assert!(
        matches!(netops::delete_network(&hub, &two.id, false).await, Err(e) if e.to_string() == "no_such_network")
    );

    // ---- it comes back: both interfaces go before anything else ----
    assert!(
        !deleted(&agent_fake, mark_a, &first.ifname),
        "an offline server is not reached"
    );
    let back = Agent::with_exec(
        &agent_file,
        agent::AgentConfig::load(&agent_file).unwrap(),
        Arc::new(Systemd),
        agent_fake.clone(),
    );
    let running = tokio::spawn(back.run());
    until("the interfaces to be removed on return", || {
        hub.networks.servers_with_downs().unwrap().is_empty()
    })
    .await;
    assert!(deleted(&agent_fake, mark_a, &first.ifname));
    assert!(deleted(&agent_fake, mark_a, &second.ifname));
    // and it no longer keeps them to make again after a reboot
    let kept = std::fs::read_to_string(agent_file.with_file_name("net.toml")).unwrap_or_default();
    assert!(
        !kept.contains(&first.ifname) && !kept.contains(&second.ifname),
        "{kept}"
    );
    running.abort();
}

/// A server that is connected but does not answer holds nothing up either: the delete comes
/// back within a few seconds, and the interface is removed when the server answers again.
/// A server that leaves the panel takes its interfaces down first.
#[tokio::test]
async fn a_server_that_does_not_answer_does_not_hold_up_a_delete() {
    let root = tempfile::tempdir().unwrap();
    let (hub, remote, local_fake, agent_fake) = two_servers(root.path()).await;
    let net = hub
        .networks
        .create_network("main", "10.77.0.0/24", &[])
        .unwrap();
    let both = vec![LOCAL.to_owned(), remote.clone()];
    let op = netops::create_links(&hub, &net.id, both.clone(), None).unwrap();
    assert_eq!(finished(&hub, &op).await.state, "done");
    let link = hub.networks.links(None).unwrap().remove(0);

    agent_fake.hang_del.store(true, Ordering::SeqCst);
    let mark = local_fake.calls().len();
    let started = std::time::Instant::now();
    let later = netops::delete_link(&hub, &link.id, false).await.unwrap();
    let took = started.elapsed();
    assert!(
        took < netops::DOWN_WAIT + Duration::from_secs(2),
        "it took {took:?}"
    );
    assert_eq!(later, vec![remote.clone()]);
    assert!(hub.networks.links(None).unwrap().is_empty());
    assert!(deleted(&local_fake, mark, &link.ifname));
    assert_eq!(
        hub.networks.pending_downs(&remote).unwrap(),
        vec![link.ifname.clone()]
    );

    // the server answers again: the next try removes it
    agent_fake.hang_del.store(false, Ordering::SeqCst);
    hub.net_flush(&remote).await.unwrap();
    assert!(hub.networks.servers_with_downs().unwrap().is_empty());

    // a server removed from the panel is told to take its interfaces down first
    let op = netops::create_links(&hub, &net.id, both, None).unwrap();
    assert_eq!(finished(&hub, &op).await.state, "done");
    let link = hub.networks.links(None).unwrap().remove(0);
    let (mark_l, mark_a) = (local_fake.calls().len(), agent_fake.calls().len());
    assert!(hub.clear_net(&remote).await);
    assert!(deleted(&agent_fake, mark_a, &link.ifname));
    assert!(hub.remove(&remote).unwrap());
    assert!(hub.networks.links(None).unwrap().is_empty());
    // the panel's own end is asked to go too, and nobody waits for the removed server
    until("the panel's end to go", || {
        hub.networks.servers_with_downs().unwrap().is_empty()
    })
    .await;
    assert!(deleted(&local_fake, mark_l, &link.ifname));
}

/// A link's MTU: measured when the link is made (the fake path passes 1500 bytes, so it
/// keeps 1472), then set by hand, measured again, and put back, each time on both servers
/// at once.
#[tokio::test]
async fn a_links_mtu_is_changed_in_place_on_both_servers() {
    use kariz_panel::netops::MtuChoice;
    let root = tempfile::tempdir().unwrap();
    let (hub, remote, local_fake, agent_fake) = two_servers(root.path()).await;
    let net = hub
        .networks
        .create_network("main", "10.77.0.0/24", &[])
        .unwrap();
    let op =
        netops::create_links(&hub, &net.id, vec![LOCAL.to_owned(), remote.clone()], None).unwrap();
    let done = finished(&hub, &op).await;
    assert_eq!(done.state, "done");
    assert!(
        done.steps.iter().any(|s| s.id == "net_mtu"),
        "{:?}",
        done.steps
    );
    let link = hub.networks.links(None).unwrap().remove(0);
    assert_eq!(
        (link.mtu, link.mtu_how.as_str()),
        (0, ""),
        "a full path keeps the default"
    );
    // the path was measured with pings that may not be fragmented, from both ends
    for fake in [&local_fake, &agent_fake] {
        assert!(fake
            .calls()
            .iter()
            .any(|c| c.starts_with("ping") && c.contains("-M do")));
    }
    let mtu_line = |m: u32| format!("ip link set {} mtu {m} up", link.ifname);

    let marks = (local_fake.calls().len(), agent_fake.calls().len());
    let set = netops::set_link_mtu(&hub, &link.id, MtuChoice::Set(1372))
        .await
        .unwrap();
    assert_eq!(
        (set.mtu, set.how.as_str(), set.later.len()),
        (1372, "set", 0)
    );
    for (fake, from) in [(&local_fake, marks.0), (&agent_fake, marks.1)] {
        // (in place on a real kernel: net.rs and tests/gre_ns.sh check that; here the
        // interface is not in /sys, so the agent makes it)
        assert!(fake.calls()[from..].contains(&mtu_line(1372)));
    }
    assert_eq!(
        hub.net_specs(&remote).unwrap()[0].mtu,
        1372,
        "and kept for a reconnect"
    );

    let measured = netops::set_link_mtu(&hub, &link.id, MtuChoice::Measure)
        .await
        .unwrap();
    assert_eq!((measured.mtu, measured.path), (1472, Some(1500)));
    assert_eq!(measured.how, "measured");
    let back = netops::set_link_mtu(&hub, &link.id, MtuChoice::Default)
        .await
        .unwrap();
    assert_eq!((back.mtu, back.how.as_str()), (1472, ""));
    for bad in [1473, 575] {
        let e = netops::set_link_mtu(&hub, &link.id, MtuChoice::Set(bad))
            .await
            .unwrap_err();
        assert_eq!(e.to_string(), "bad_mtu");
    }
    let e = netops::set_link_mtu(&hub, "nope", MtuChoice::Default)
        .await
        .unwrap_err();
    assert_eq!(e.to_string(), "no_such_link");
}

/// GRE over IPv6: a network whose links run between the servers' IPv6 addresses makes
/// `ip6gre` links (with no encapsulation limit, and an MTU 20 bytes smaller) that keep IPv4
/// /30s of their own; one link can be made the other way, and moved between IPv4 and IPv6
/// later; a server without an IPv6 address is named before anything is made.
#[tokio::test]
async fn links_run_over_ipv6_and_move_between_ipv4_and_ipv6() {
    use kariz_panel::wire::LinkKind;
    let root = tempfile::tempdir().unwrap();
    let (hub, remote, local_fake, agent_fake) = two_servers(root.path()).await;
    let both = vec![LOCAL.to_owned(), remote.clone()];
    let six = hub
        .networks
        .create_network_with("six", "10.77.0.0/24", LinkKind::Gre, 0, true, &[])
        .unwrap();
    assert!(six.ipv6);

    // no IPv6 address for the far server yet: said, nothing made
    hub.set_addr6(LOCAL, "2001:db8:1::5").unwrap();
    let op = netops::create_links(&hub, &six.id, both.clone(), None).unwrap();
    let done = finished(&hub, &op).await;
    assert_eq!(done.state, "failed");
    assert_eq!(done.error.unwrap(), format!("no_address6:{remote}"));
    assert!(hub.networks.links(None).unwrap().is_empty());
    assert!(
        hub.set_addr6(&remote, "fe80::1").is_err(),
        "not a link-local one"
    );
    assert!(hub.set_addr6(&remote, "198.51.100.7").is_err());
    hub.set_addr6(&remote, "2001:DB8:2:0::7").unwrap();
    assert_eq!(
        hub.addr6_of(&remote).as_deref(),
        Some("2001:db8:2::7"),
        "one spelling"
    );

    let op = netops::create_links(&hub, &six.id, both.clone(), None).unwrap();
    let done = finished(&hub, &op).await;
    assert_eq!(done.state, "done", "{done:?}");
    let link = hub.networks.links(None).unwrap().remove(0);
    assert!(link.ipv6);
    assert_eq!(
        link.subnet, "10.77.0.0/30",
        "the link's own addresses are IPv4"
    );
    let made = |fake: &Fake, local: &str, remote: &str| {
        let want = format!(
            "ip link add {} type ip6gre local {local} remote {remote} key {} hoplimit 64 encaplimit none",
            link.ifname, link.gre_key
        );
        fake.calls().contains(&want)
    };
    assert!(made(&local_fake, "2001:db8:1::5", "2001:db8:2::7"));
    assert!(made(&agent_fake, "2001:db8:2::7", "2001:db8:1::5"));
    assert!(local_fake
        .calls()
        .contains(&format!("ip link set {} mtu 1452 up", link.ifname)));
    // the agent's list says so after a reconnect too
    let spec = hub.net_specs(&remote).unwrap().remove(0);
    assert_eq!((spec.local.as_str(), spec.mtu), ("2001:db8:2::7", 1452));
    // the path MTU was measured over IPv6
    assert!(local_fake
        .calls()
        .iter()
        .any(|c| c.starts_with("ping") && c.contains("-M do") && c.ends_with("2001:db8:2::7")));

    // ---- moved to IPv4, and back ----
    let op = netops::set_link_family(&hub, &link.id, false).unwrap();
    let done = finished(&hub, &op).await;
    assert_eq!(done.state, "done", "{done:?}");
    let moved = hub.networks.links(None).unwrap().remove(0);
    assert!(!moved.ipv6);
    assert_eq!(
        (moved.addr_a.as_str(), moved.ifname.as_str()),
        (link.addr_a.as_str(), link.ifname.as_str())
    );
    assert!(local_fake.calls().iter().any(|c| c
        == &format!(
            "ip tunnel add {} mode gre local 192.0.2.1 remote 192.0.2.2 key {} ttl 64",
            link.ifname, link.gre_key
        )));
    assert_eq!(hub.net_specs(&remote).unwrap()[0].local, "192.0.2.2");

    // a path that does not pass over IPv6: the link is put back on IPv4 and says why
    agent_fake.ping_fails.store(true, Ordering::SeqCst);
    local_fake.ping_fails.store(true, Ordering::SeqCst);
    let op = netops::set_link_family(&hub, &link.id, true).unwrap();
    let done = finished(&hub, &op).await;
    assert_eq!(done.state, "failed");
    assert_eq!(done.error.as_deref(), Some("gre6_blocked"));
    assert!(!hub.networks.links(None).unwrap()[0].ipv6, "back on IPv4");
    agent_fake.ping_fails.store(false, Ordering::SeqCst);
    local_fake.ping_fails.store(false, Ordering::SeqCst);

    // ---- an IPv4 network with one link over IPv6 ----
    let four = hub
        .networks
        .create_network("four", "10.78.0.0/24", &[])
        .unwrap();
    assert!(!four.ipv6);
    let op = netops::create_links_as(&hub, &four.id, both, None, Some(true)).unwrap();
    assert_eq!(finished(&hub, &op).await.state, "done");
    assert!(hub.networks.links(Some(&four.id)).unwrap()[0].ipv6);
}
