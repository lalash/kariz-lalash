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
            proxy: None,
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
}
