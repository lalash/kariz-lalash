//! An agent with more than one way to the panel: the first does not get through, so it
//! comes in by the next one (a CDN-style `wss` link that asks for the panel's domain), says
//! which way it came by, and its checks of each way are seen by the panel, which lets each
//! check's link go without dropping the working one.

use std::time::Duration;

use kariz_panel::agent::{self, Agent};
use kariz_panel::db::Db;
use kariz_panel::hub::Hub;
use kariz_panel::routes::RouteSpec;
use kariz_panel::wire::{Request, RouteCheck, RouteKind};

#[tokio::test]
async fn an_agent_falls_back_to_the_next_way_and_says_which_it_came_by() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("kariz_panel=debug,kariz=warn")
        .with_test_writer()
        .try_init();
    let panel_dir = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let hub = Hub::new(Db::in_memory().unwrap(), panel_dir.path().to_path_buf());
    let token = hub.link_token().unwrap();
    let c = rcgen::generate_simple_self_signed(vec!["panel.example".to_owned()]).unwrap();
    let (cert, key) = (
        panel_dir.path().join("c.pem"),
        panel_dir.path().join("k.pem"),
    );
    std::fs::write(&cert, c.cert.pem()).unwrap();
    std::fs::write(&key, c.signing_key.serialize_pem()).unwrap();
    // The panel's listener "behind the CDN": wss, certificates by name in an empty
    // directory (so the panel's own is served).
    let names = panel_dir.path().join("live");
    std::fs::create_dir_all(&names).unwrap();
    let cdn = kariz::link::Acceptor::bind_wss_named("127.0.0.1:0", &token, &cert, &key, &names)
        .await
        .unwrap();
    let cdn_addr = cdn.local_addr().unwrap().to_string();
    tokio::spawn(hub.clone().serve_agents(cdn));

    // A domain whose "CDN" is the listener above, and a code whose first way is the
    // panel's address, which nothing answers (a closed port), then the domain.
    let port: u16 = cdn_addr.rsplit_once(':').unwrap().1.parse().unwrap();
    let domain = hub
        .routes
        .add_domain("cdn.example.com", "arvan", "127.0.0.1", port)
        .unwrap();
    let dead = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().to_string()
    };
    let list = vec![
        RouteSpec::direct(),
        RouteSpec {
            kind: RouteKind::Arvan,
            on: true,
            domain: Some(domain.id.clone()),
            ..RouteSpec::direct()
        },
    ];
    let code = hub
        .create_join_routed(Some("behind-a-cdn"), &dead, Some("tcpmux"), Some(&list))
        .unwrap();
    let path = dir.path().join("agent.toml");
    let mut config = agent::enroll_from_code(&code, &path).unwrap();
    assert_eq!(config.routes.len(), 2, "the code carries the ways");
    config.kariz_dir = dir.path().join("kariz");
    config.save(&path).unwrap();
    let _running = tokio::spawn(Agent::new(&path, config).run());

    let mut via = None;
    for _ in 0..600 {
        let servers = hub.snapshot().unwrap();
        if let Some(h) = servers
            .iter()
            .find(|s| !s.local && s.online)
            .and_then(|s| s.health.clone())
        {
            if h.via.is_some() {
                via = h.via;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(via.as_deref(), Some("arvan (cdn.example.com)"));
    let id = hub
        .snapshot()
        .unwrap()
        .into_iter()
        .find(|s| !s.local)
        .unwrap()
        .id;
    // The server's list is the code's.
    assert_eq!(hub.routes.list(&id).unwrap(), list);

    // A check of every way now: the CDN one works, the direct one does not, and the
    // working link is still the one it was.
    let checks: Vec<RouteCheck> = hub
        .ask_as_within(&id, &Request::RoutesCheck, Duration::from_secs(90))
        .await
        .unwrap();
    let by = |k: RouteKind| checks.iter().find(|c| c.kind == k).unwrap().clone();
    assert!(by(RouteKind::Arvan).ok, "{checks:?}");
    assert!(!by(RouteKind::Direct).ok, "{checks:?}");
    tokio::time::sleep(Duration::from_secs(3)).await;
    let still = hub
        .snapshot()
        .unwrap()
        .into_iter()
        .find(|s| s.id == id)
        .unwrap();
    assert!(still.online, "a check never drops the working link");
    assert_eq!(
        hub.ask_as::<kariz_panel::wire::Health>(&id, &Request::Health)
            .await
            .unwrap()
            .via
            .as_deref(),
        Some("arvan (cdn.example.com)")
    );

    // The panel sends a list without the way the link came by, whose only way is blocked:
    // the link stays, so the server is not cut off.
    let cdn_only = |on: bool| RouteSpec {
        on,
        ..list[1].clone()
    };
    hub.routes
        .set_list(&id, &[RouteSpec::direct(), cdn_only(false)])
        .unwrap();
    hub.push_routes(&id).await.unwrap();
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(
        via_now(&hub, &id).await.as_deref(),
        Some("arvan (cdn.example.com)")
    );
}

/// The way a server's link came by, asked now; none while it has no link.
async fn via_now(hub: &std::sync::Arc<Hub>, id: &str) -> Option<String> {
    hub.ask_as::<kariz_panel::wire::Health>(id, &Request::Health)
        .await
        .ok()?
        .via
}

#[tokio::test]
async fn a_new_list_is_followed_at_once_without_restarting_the_agent() {
    let panel_dir = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let hub = Hub::new(Db::in_memory().unwrap(), panel_dir.path().to_path_buf());
    let token = hub.link_token().unwrap();
    let c = rcgen::generate_simple_self_signed(vec!["panel.example".to_owned()]).unwrap();
    let (cert, key) = (
        panel_dir.path().join("c.pem"),
        panel_dir.path().join("k.pem"),
    );
    std::fs::write(&cert, c.cert.pem()).unwrap();
    std::fs::write(&key, c.signing_key.serialize_pem()).unwrap();
    let names = panel_dir.path().join("live");
    std::fs::create_dir_all(&names).unwrap();
    // The panel's own address (tcpmux), and its listener behind the CDN.
    let own = kariz::link::Acceptor::bind("127.0.0.1:0", &token)
        .await
        .unwrap();
    let own_addr = own.local_addr().unwrap().to_string();
    tokio::spawn(hub.clone().serve_agents(own));
    let cdn = kariz::link::Acceptor::bind_wss_named("127.0.0.1:0", &token, &cert, &key, &names)
        .await
        .unwrap();
    let port = cdn.local_addr().unwrap().port();
    tokio::spawn(hub.clone().serve_agents(cdn));
    let domain = hub
        .routes
        .add_domain("cdn.example.com", "arvan", "127.0.0.1", port)
        .unwrap();
    let by_cdn = RouteSpec {
        kind: RouteKind::Arvan,
        on: true,
        domain: Some(domain.id.clone()),
        ..RouteSpec::direct()
    };

    // An agent that joined with the panel's address alone.
    let code = hub
        .create_join_routed(Some("moves"), &own_addr, Some("tcpmux"), None)
        .unwrap();
    let path = dir.path().join("agent.toml");
    let mut config = agent::enroll_from_code(&code, &path).unwrap();
    config.kariz_dir = dir.path().join("kariz");
    config.save(&path).unwrap();
    let _running = tokio::spawn(Agent::new(&path, config).run());
    let mut id = None;
    for _ in 0..300 {
        id = hub
            .snapshot()
            .unwrap()
            .into_iter()
            .find(|s| !s.local && s.online)
            .map(|s| s.id);
        if id.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let id = id.expect("the agent joined");
    assert_eq!(via_now(&hub, &id).await.as_deref(), Some("direct/tcpmux"));

    let comes_by = |want: &'static str| {
        let (hub, id) = (hub.clone(), id.clone());
        async move {
            let mut via = None;
            for _ in 0..200 {
                via = via_now(&hub, &id).await;
                if via.as_deref() == Some(want) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            panic!("still by {via:?}, not {want}");
        }
    };
    // The CDN first: it moves there. The panel's address first: it moves back. The CDN
    // alone: it moves there again.
    for (list, want) in [
        (
            vec![by_cdn.clone(), RouteSpec::direct()],
            "arvan (cdn.example.com)",
        ),
        (vec![RouteSpec::direct(), by_cdn.clone()], "direct/tcpmux"),
        (vec![by_cdn.clone()], "arvan (cdn.example.com)"),
        // The panel at another of its addresses (the same port), as across a private link.
        (
            vec![RouteSpec::direct_to("localhost"), by_cdn.clone()],
            "direct (localhost)/tcpmux",
        ),
    ] {
        hub.routes.set_list(&id, &list).unwrap();
        hub.push_routes(&id).await.unwrap();
        comes_by(want).await;
    }
}

/// A TCP relay to `to` that cuts every connection after `hold`, as a filter that lets a link
/// in and stalls it: returns its address and how many connections it took.
async fn cuts_after(
    to: String,
    hold: Duration,
) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    let relay = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = relay.local_addr().unwrap().to_string();
    let taken = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = taken.clone();
    tokio::spawn(async move {
        while let Ok((mut near, _)) = relay.accept().await {
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let to = to.clone();
            tokio::spawn(async move {
                let Ok(mut far) = tokio::net::TcpStream::connect(to).await else {
                    return;
                };
                let _ =
                    tokio::time::timeout(hold, tokio::io::copy_bidirectional(&mut near, &mut far))
                        .await;
            });
        }
    });
    (addr, taken)
}

/// A way that gets through, answers for a few seconds and then drops the link, again and
/// again, is left for the next one: each of its links works, so failures alone never would.
#[tokio::test]
async fn a_way_whose_links_do_not_last_is_left_for_the_next() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("kariz_panel=debug,kariz=warn")
        .with_test_writer()
        .try_init();
    let panel_dir = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let hub = Hub::new(Db::in_memory().unwrap(), panel_dir.path().to_path_buf());
    let token = hub.link_token().unwrap();
    let c = rcgen::generate_simple_self_signed(vec!["panel.example".to_owned()]).unwrap();
    let (cert, key) = (
        panel_dir.path().join("c.pem"),
        panel_dir.path().join("k.pem"),
    );
    std::fs::write(&cert, c.cert.pem()).unwrap();
    std::fs::write(&key, c.signing_key.serialize_pem()).unwrap();
    let names = panel_dir.path().join("live");
    std::fs::create_dir_all(&names).unwrap();
    let own = kariz::link::Acceptor::bind("127.0.0.1:0", &token)
        .await
        .unwrap();
    let own_addr = own.local_addr().unwrap().to_string();
    tokio::spawn(hub.clone().serve_agents(own));
    let (cut, taken) = cuts_after(own_addr, Duration::from_secs(7)).await;
    let cdn = kariz::link::Acceptor::bind_wss_named("127.0.0.1:0", &token, &cert, &key, &names)
        .await
        .unwrap();
    let port = cdn.local_addr().unwrap().port();
    tokio::spawn(hub.clone().serve_agents(cdn));
    let domain = hub
        .routes
        .add_domain("cdn.example.com", "arvan", "127.0.0.1", port)
        .unwrap();
    let list = [
        RouteSpec::direct(),
        RouteSpec {
            kind: RouteKind::Arvan,
            on: true,
            domain: Some(domain.id.clone()),
            ..RouteSpec::direct()
        },
    ];
    let code = hub
        .create_join_routed(Some("stalls"), &cut, Some("tcpmux"), Some(&list))
        .unwrap();
    let path = dir.path().join("agent.toml");
    let mut config = agent::enroll_from_code(&code, &path).unwrap();
    config.kariz_dir = dir.path().join("kariz");
    config.save(&path).unwrap();
    let _running = tokio::spawn(Agent::new(&path, config).run());

    let mut via = None;
    let mut first = None;
    for _ in 0..600 {
        let id = hub
            .snapshot()
            .unwrap()
            .into_iter()
            .find(|s| !s.local && s.online)
            .map(|s| s.id);
        if let Some(id) = id {
            via = via_now(&hub, &id).await;
            first = first.or_else(|| via.clone());
            if via.as_deref() == Some("arvan (cdn.example.com)") {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(first.as_deref(), Some("direct/tcpmux"), "it starts there");
    assert_eq!(via.as_deref(), Some("arvan (cdn.example.com)"));
    // Three links that worked and were cut, not one that failed.
    assert_eq!(taken.load(std::sync::atomic::Ordering::SeqCst), 3);
}
