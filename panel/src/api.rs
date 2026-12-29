//! The panel's JSON API for sign-in and sessions.
//!
//! * The session cookie is `__Host-kariz` (`Secure`, `HttpOnly`, `SameSite=Strict`,
//!   `Path=/`); its value is a random token of which only a hash is stored.
//! * Every request that changes something needs the header `X-Kariz-CSRF` with the value
//!   the session was given (`GET /api/session` shows it to the page). Sign-in requests
//!   have no session yet; they need `Content-Type: application/json`, which a page on
//!   another site cannot send without the browser asking first.
//! * Failed tries are counted per address; five lock it out for 15 minutes.

// Handlers leave early with a ready `Response` as the `Err`; that is how axum code is
// usually written, and the response is built once, on a slow path.
#![allow(clippy::result_large_err)]

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, DefaultBodyLimit, Extension, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::{self, Session};
use crate::http::AppState;
use crate::pair::{self, PairRequestWithKcp};
use crate::wire::LinkKind;

const COOKIE: &str = "__Host-kariz";
const CSRF_HEADER: &str = "x-kariz-csrf";

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/session", get(session))
        .route("/api/login", post(login))
        .route("/api/link", post(link_login))
        .route("/api/logout", post(logout))
        .route("/api/servers", get(servers))
        .route("/api/servers/join-code", post(join_code))
        .route("/api/servers/join-gre", post(join_gre))
        .route("/api/servers/join-reverse", post(join_reverse))
        .route("/api/servers/panel-addresses", get(panel_addresses))
        .route("/api/servers/remove", post(remove_server))
        .route("/api/servers/reconnect", post(reconnect_server))
        .route("/api/servers/rename", post(rename_server))
        .route("/api/servers/order", post(order_servers))
        .route("/api/schedules", get(schedules_list).post(schedule_set))
        .route("/api/schedules/delete", post(schedule_delete))
        .route("/api/schedules/run", post(schedule_run))
        // A tunnel with many ports is a bigger body than the other calls take.
        .route(
            "/api/tunnels/check",
            post(tunnel_check).layer(DefaultBodyLimit::max(128 * 1024)),
        )
        .route(
            "/api/tunnels",
            post(tunnel_create).layer(DefaultBodyLimit::max(128 * 1024)),
        )
        .route(
            "/api/tunnels/edit",
            post(tunnel_edit).layer(DefaultBodyLimit::max(128 * 1024)),
        )
        .route("/api/tunnels/control", post(tunnel_control))
        .route("/api/tunnels/label", post(label_tunnel))
        .route("/api/tunnels/order", post(order_tunnels))
        .route("/api/tunnels/delete", post(tunnel_delete))
        .route("/api/op", get(op_status))
        .route("/api/ports", get(server_ports))
        .route("/api/tunnel", get(tunnel_spec))
        .route("/api/history", get(history))
        .route("/api/events", get(events))
        .route("/api/logs", get(tunnel_logs))
        .route("/api/bench", post(bench_start).get(bench_state))
        .route("/api/bench/stop", post(bench_stop))
        .route("/api/bench/last", get(bench_last))
        .route("/api/tunnels/speedtest", post(tunnel_speedtest))
        .route("/api/tunnels/cert", post(tunnel_cert))
        .route("/api/tunnels/speedtest/start", post(tunnel_speedtest_start))
        .route("/api/tunnels/speedtest/poll", post(tunnel_speedtest_poll))
        .route("/api/tunnels/speedtest/stop", post(tunnel_speedtest_stop))
        .route("/api/networks", get(networks_list).post(network_create))
        .route("/api/networks/delete", post(network_delete))
        .route("/api/networks/links", post(links_create))
        .route("/api/networks/links/delete", post(link_delete))
        .route("/api/networks/links/mtu", post(link_mtu))
        .route("/api/networks/links/family", post(link_family))
        .route("/api/servers/address", post(server_address))
        .route("/api/servers/boost", get(boost_get).post(boost_set))
        .route("/api/domains", get(domains_list).post(domain_add))
        .route("/api/domains/delete", post(domain_delete))
        .route("/api/domains/cert", post(domain_cert))
        .route("/api/servers/routes", get(routes_get).post(routes_set))
        .route("/api/servers/routes/check", post(routes_check))
        .route("/api/update", get(update_status))
        .route("/api/update/check", post(update_check))
        .route("/api/update/settings", post(update_settings))
        .route("/api/update/apply", post(update_apply))
        .route("/api/update/servers", post(update_servers))
        .route("/api/backup", post(backup))
        .route(
            "/api/restore",
            post(restore).layer(DefaultBodyLimit::max(1024 * 1024)),
        )
        .route("/api/sessions", get(sessions))
        .route("/api/sessions/revoke", post(revoke))
        .route("/api/password", post(password))
        .route("/api/links", post(new_link))
        .route("/api/telegram", get(telegram_get).post(telegram_set))
        .route("/api/telegram/pair", post(telegram_pair))
        .route("/api/telegram/chats/remove", post(telegram_remove_chat))
        .route("/api/telegram/test", post(telegram_test))
        .route("/api/usage", get(usage_series))
        .route("/api/usage/summary", get(usage_summary))
        .route("/api/usage/reset", post(usage_reset))
        .route("/api/usage/quota", post(usage_quota))
        .route(
            "/api/usage/settings",
            get(usage_settings_get).post(usage_settings_set),
        )
        .layer(DefaultBodyLimit::max(16 * 1024))
}

type Peer = Option<Extension<ConnectInfo<SocketAddr>>>;

fn ip_of(peer: &Peer) -> String {
    peer.as_ref().map_or_else(
        || "unknown".to_owned(),
        |Extension(ConnectInfo(a))| a.ip().to_string(),
    )
}

fn agent_of(headers: &HeaderMap) -> String {
    headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned()
}

fn reply(status: StatusCode, body: Value) -> Response {
    let mut response = (status, Json(body)).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn error(status: StatusCode, code: &str) -> Response {
    reply(status, json!({ "error": code }))
}

fn internal(e: impl std::fmt::Display) -> Response {
    tracing::error!(error = %e, "api error");
    error(StatusCode::INTERNAL_SERVER_ERROR, "internal")
}

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|pair| {
            let (k, v) = pair.trim().split_once('=')?;
            (k == name).then(|| v.to_owned())
        })
}

fn set_cookie(token: &str, max_age: i64) -> HeaderValue {
    HeaderValue::from_str(&format!(
        "{COOKIE}={token}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={max_age}"
    ))
    .expect("a cookie made of hex")
}

/// The signed-in session of a request. With `csrf`, the request must also carry the
/// session's CSRF value.
fn authenticate(state: &AppState, headers: &HeaderMap, csrf: bool) -> Result<Session, Response> {
    let token = cookie_value(headers, COOKIE)
        .ok_or_else(|| error(StatusCode::UNAUTHORIZED, "signed_out"))?;
    let session = auth::find_session(&state.db, &token, auth::now())
        .map_err(internal)?
        .ok_or_else(|| error(StatusCode::UNAUTHORIZED, "signed_out"))?;
    if csrf {
        let sent = headers.get(CSRF_HEADER).and_then(|v| v.to_str().ok());
        if sent != Some(session.csrf.as_str()) {
            return Err(error(StatusCode::FORBIDDEN, "csrf"));
        }
    }
    Ok(session)
}

fn audit(state: &AppState, who: &str, ip: &str, what: &str) {
    if let Err(e) = state.db.audit(who, Some(ip), what) {
        tracing::warn!(error = %e, "could not write the audit log");
    }
}

/// Starts a session for a request that just proved itself.
fn sign_in(state: &AppState, ip: &str, headers: &HeaderMap, how: &str) -> Response {
    let now = auth::now();
    if let Err(e) = auth::clear_failures(&state.db, ip) {
        return internal(e);
    }
    let made = match auth::create_session(&state.db, ip, &agent_of(headers), now) {
        Ok(made) => made,
        Err(e) => return internal(e),
    };
    audit(state, "anonymous", ip, &format!("signed in ({how})"));
    let mut response = reply(StatusCode::OK, json!({ "csrf": made.csrf }));
    response.headers_mut().insert(
        header::SET_COOKIE,
        set_cookie(&made.token, auth::SESSION_IDLE),
    );
    response
}

/// The answer to a failed try, counting it first.
fn refuse(state: &AppState, ip: &str, what: &str) -> Response {
    match auth::record_failure(&state.db, ip, auth::now()) {
        Ok(left) => {
            audit(state, "anonymous", ip, &format!("failed sign-in ({what})"));
            reply(
                StatusCode::UNAUTHORIZED,
                json!({ "error": "wrong", "tries_left": left }),
            )
        }
        Err(e) => internal(e),
    }
}

fn locked(state: &AppState, ip: &str) -> Result<(), Response> {
    match auth::locked_out(&state.db, ip, auth::now()).map_err(internal)? {
        Some(secs) => Err(reply(
            StatusCode::TOO_MANY_REQUESTS,
            json!({ "error": "locked", "retry_after": secs }),
        )),
        None => Ok(()),
    }
}

async fn session(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let has_password = auth::has_password(&state.db).unwrap_or(false);
    match authenticate(&state, &headers, false) {
        Ok(s) => reply(
            StatusCode::OK,
            json!({ "authenticated": true, "csrf": s.csrf, "has_password": has_password }),
        ),
        Err(_) => reply(
            StatusCode::OK,
            json!({ "authenticated": false, "has_password": has_password }),
        ),
    }
}

#[derive(Deserialize)]
struct LoginBody {
    password: String,
}

async fn login(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Json(body): Json<LoginBody>,
) -> Response {
    let ip = ip_of(&peer);
    if let Err(r) = locked(&state, &ip) {
        return r;
    }
    // A password check costs real CPU and memory (that is its point): only a few at once, so
    // a flood of tries from many addresses cannot make the panel unusable.
    let Ok(_permit) = state.login_gate.clone().try_acquire_owned() else {
        return error(StatusCode::TOO_MANY_REQUESTS, "busy");
    };
    let db = state.db.clone();
    let password = body.password;
    let ok = tokio::task::spawn_blocking(move || auth::check_password(&db, &password))
        .await
        .map_err(internal)
        .and_then(|r| r.map_err(internal));
    match ok {
        Ok(true) => sign_in(&state, &ip, &headers, "password"),
        Ok(false) => refuse(&state, &ip, "password"),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
struct LinkBody {
    token: String,
}

async fn link_login(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Json(body): Json<LinkBody>,
) -> Response {
    let ip = ip_of(&peer);
    if let Err(r) = locked(&state, &ip) {
        return r;
    }
    match auth::spend_link(&state.db, body.token.trim(), auth::now()) {
        Ok(true) => sign_in(&state, &ip, &headers, "login link"),
        Ok(false) => refuse(&state, &ip, "login link"),
        Err(e) => internal(e),
    }
}

async fn logout(State(state): State<AppState>, peer: Peer, headers: HeaderMap) -> Response {
    let session = match authenticate(&state, &headers, true) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let _ = auth::revoke_session(&state.db, session.id);
    audit(
        &state,
        &format!("session {}", session.id),
        &ip_of(&peer),
        "signed out",
    );
    let mut response = reply(StatusCode::OK, json!({}));
    response
        .headers_mut()
        .insert(header::SET_COOKIE, set_cookie("", 0));
    response
}

async fn sessions(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let me = match authenticate(&state, &headers, false) {
        Ok(s) => s,
        Err(r) => return r,
    };
    match auth::list_sessions(&state.db) {
        Ok(list) => reply(
            StatusCode::OK,
            json!({ "sessions": list.iter().map(|s| json!({
                "id": s.id,
                "ip": s.ip,
                "agent": s.agent,
                "created": s.created,
                "last_seen": s.last_seen,
                "current": s.id == me.id,
            })).collect::<Vec<_>>() }),
        ),
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
struct RevokeBody {
    id: i64,
}

async fn revoke(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Json(body): Json<RevokeBody>,
) -> Response {
    let me = match authenticate(&state, &headers, true) {
        Ok(s) => s,
        Err(r) => return r,
    };
    if body.id == me.id {
        return error(StatusCode::BAD_REQUEST, "current_session");
    }
    match auth::revoke_session(&state.db, body.id) {
        Ok(true) => {
            audit(
                &state,
                &format!("session {}", me.id),
                &ip_of(&peer),
                &format!("revoked session {}", body.id),
            );
            reply(StatusCode::OK, json!({}))
        }
        Ok(false) => error(StatusCode::NOT_FOUND, "no_such_session"),
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
struct PasswordBody {
    /// Needed when a password is set already.
    current: Option<String>,
    new: String,
}

async fn password(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Json(body): Json<PasswordBody>,
) -> Response {
    let me = match authenticate(&state, &headers, true) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let ip = ip_of(&peer);
    if let Err(r) = locked(&state, &ip) {
        return r;
    }
    if body.new.chars().count() < auth::MIN_PASSWORD {
        return reply(
            StatusCode::BAD_REQUEST,
            json!({ "error": "too_short", "min": auth::MIN_PASSWORD }),
        );
    }
    let db = state.db.clone();
    let done = tokio::task::spawn_blocking(move || -> anyhow::Result<Option<()>> {
        if auth::has_password(&db)?
            && !auth::check_password(&db, body.current.as_deref().unwrap_or(""))?
        {
            return Ok(None);
        }
        auth::set_password(&db, &body.new, Some(me.id))?;
        Ok(Some(()))
    })
    .await
    .map_err(internal)
    .and_then(|r| r.map_err(internal));
    match done {
        Ok(Some(())) => {
            audit(
                &state,
                &format!("session {}", me.id),
                &ip,
                "changed the password",
            );
            reply(StatusCode::OK, json!({}))
        }
        Ok(None) => refuse(&state, &ip, "password change"),
        Err(r) => r,
    }
}

async fn new_link(State(state): State<AppState>, peer: Peer, headers: HeaderMap) -> Response {
    let me = match authenticate(&state, &headers, true) {
        Ok(s) => s,
        Err(r) => return r,
    };
    match auth::create_link(&state.db, auth::now()) {
        Ok(token) => {
            audit(
                &state,
                &format!("session {}", me.id),
                &ip_of(&peer),
                "made a login link",
            );
            reply(
                StatusCode::OK,
                json!({ "token": token, "valid_for": auth::LINK_TTL }),
            )
        }
        Err(e) => internal(e),
    }
}

/// The servers the panel knows: its own and every connected agent's, with their health and
/// tunnels as of the last time they were asked (every couple of seconds).
async fn servers(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = authenticate(&state, &headers, false) {
        return r;
    }
    match state.hub.snapshot() {
        Ok(list) => reply(
            StatusCode::OK,
            json!({
                "servers": list,
                "agents": state.agent_port.is_some(),
                // The names tunnels are shown by and their places, by tunnel name.
                "tunnel_meta": crate::tunnel_meta::all(&state.db).unwrap_or_default(),
            }),
        ),
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
struct JoinBody {
    name: Option<String>,
    /// The address the browser reached the panel by: what the new server should dial.
    host: String,
    /// The one link transport the agent is to use; none or `auto`: all of them in turn.
    transport: Option<String>,
    /// An agents port of the server's own (and the next one): the panel listens there for
    /// its agent alone. None, or the panel's agents port: that port.
    #[serde(default)]
    port: Option<u16>,
    /// The way the agent tries first: `direct` (none), `cloudflare` or `arvan` (with
    /// `domain`, the id of one of the panel's domains) or `proxy` (with `proxy`). The
    /// others follow as fallbacks (see `routes::Routes::default_list`).
    #[serde(default)]
    route: Option<String>,
    #[serde(default)]
    domain: Option<String>,
    #[serde(default)]
    proxy: Option<String>,
    /// The ways the agent is to have, in the order it tries them, instead of `route`: these
    /// and no others.
    #[serde(default)]
    ways: Option<Vec<WayBody>>,
    /// With a `link` way: the private link to make for it.
    #[serde(default)]
    gre: Option<GreBody>,
}

/// One way of [`JoinBody::ways`]: `direct` (the panel's address, `host`), `link` (across the
/// private link the panel makes for the server), `cloudflare` or `arvan` (with `domain`) or
/// `proxy` (with `proxy`).
#[derive(Deserialize)]
struct WayBody {
    way: String,
    #[serde(default)]
    domain: Option<String>,
    #[serde(default)]
    proxy: Option<String>,
}

/// A way asked for by name, as a server's list keeps it.
fn asked_way(
    state: &AppState,
    way: Option<&str>,
    domain: Option<&str>,
    proxy: Option<&str>,
) -> Result<crate::routes::RouteSpec, Response> {
    use crate::routes::RouteSpec;
    use crate::wire::RouteKind;
    let bad = || error(StatusCode::BAD_REQUEST, "bad_route");
    match way.map(str::trim) {
        None | Some("") | Some("direct") => Ok(RouteSpec::direct()),
        Some(k @ ("cloudflare" | "arvan")) => {
            let kind = if k == "cloudflare" {
                RouteKind::Cloudflare
            } else {
                RouteKind::Arvan
            };
            match domain.map(|id| state.hub.routes.domain(id)) {
                Some(Ok(d)) if d.kind == kind => Ok(RouteSpec {
                    kind,
                    domain: Some(d.id),
                    ..RouteSpec::direct()
                }),
                _ => Err(bad()),
            }
        }
        Some("proxy") => proxy
            .map(str::trim)
            .filter(|p| kariz::transport::socks::Socks5::parse(p).is_some())
            .map(|p| RouteSpec {
                kind: RouteKind::Proxy,
                proxy: Some(p.to_owned()),
                ..RouteSpec::direct()
            })
            .ok_or_else(|| error(StatusCode::BAD_REQUEST, "bad_proxy")),
        Some(_) => Err(bad()),
    }
}

/// The first route a join asks for, and the list it makes; none when it is the panel's
/// address and the panel has no domain (an agent as before routes).
fn join_routes(
    state: &AppState,
    body: &JoinBody,
) -> Result<Option<Vec<crate::routes::RouteSpec>>, Response> {
    use crate::wire::RouteKind;
    if let Some(ways) = &body.ways {
        let list = ways
            .iter()
            .map(|w| asked_way(state, Some(&w.way), w.domain.as_deref(), w.proxy.as_deref()))
            .collect::<Result<Vec<_>, _>>()?;
        state.hub.routes.check_list(&list).map_err(route_error)?;
        return Ok(Some(list));
    }
    let first = asked_way(
        state,
        body.route.as_deref(),
        body.domain.as_deref(),
        body.proxy.as_deref(),
    )?;
    let list = state
        .hub
        .routes
        .default_list(Some(first), None)
        .map_err(internal)?;
    Ok((list.len() > 1 || list[0].kind != RouteKind::Direct).then_some(list))
}

/// An error from giving a server an agents port of its own, as the page explains it.
fn port_failed(e: &anyhow::Error) -> Response {
    let why = format!("{e:#}");
    match why.split(':').next().unwrap_or_default() {
        "bad_port" => error(StatusCode::BAD_REQUEST, &why),
        "port_taken" | "port_busy" | "agents_off" => error(StatusCode::CONFLICT, &why),
        "no_such_server" => error(StatusCode::NOT_FOUND, &why),
        _ => internal(anyhow::anyhow!(why)),
    }
}

/// The panel's own public addresses, to offer in *Add server*, and its agents ports.
async fn panel_addresses(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = authenticate(&state, &headers, false) {
        return r;
    }
    let (v4, v6) = tokio::task::spawn_blocking(crate::join::own_addresses)
        .await
        .unwrap_or((None, None));
    let gre = state.hub.gre_addresses().unwrap_or_default();
    // The panel server's public address as private network links use it (one that was set
    // for it, else its own).
    let gre_local = state.hub.addr_of(crate::hub::LOCAL);
    // ...and its IPv6 one, for a link over IPv6.
    let gre_local6 = state.hub.addr6_of(crate::hub::LOCAL);
    reply(
        StatusCode::OK,
        json!({ "v4": v4, "v6": v6, "agent_port": state.agent_port, "gre": gre, "gre_local": gre_local, "gre_local6": gre_local6 }),
    )
}

#[derive(Deserialize)]
struct JoinGreBody {
    name: Option<String>,
    /// The new server's public IPv4 address, or its IPv6 one for a link over IPv6: the other
    /// end of the link.
    ip: String,
    /// The private network to take the link's addresses from; none: the first, or a new one.
    network: Option<String>,
    /// `gre` or `vxlan`: without a network, the first one of that kind (or a new one).
    #[serde(default)]
    kind: Option<String>,
    transport: Option<String>,
    /// An agents port of the server's own (as in [`JoinBody`]), dialed across the link.
    #[serde(default)]
    port: Option<u16>,
}

/// A link kind a request asked for: none, `gre` or `vxlan`; anything else is `None` inside
/// an error.
fn asked_kind(kind: Option<&str>) -> Result<Option<LinkKind>, ()> {
    match kind.map(str::trim).filter(|k| !k.is_empty()) {
        None => Ok(None),
        Some(k) => LinkKind::parse(k).map(Some).ok_or(()),
    }
}

/// *Add server* over a private network: the server is listed, the panel's end of a GRE link
/// to it is made, and the code makes the other end before the agent dials across it.
async fn join_gre(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Json(body): Json<JoinGreBody>,
) -> Response {
    let me = match authenticate(&state, &headers, true) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let Some(port) = state.agent_port else {
        return error(StatusCode::CONFLICT, "agents_off");
    };
    let name = body
        .name
        .as_deref()
        .map(str::trim)
        .filter(|n| !n.is_empty());
    let transport = body
        .transport
        .as_deref()
        .map(str::trim)
        .filter(|x| !x.is_empty() && *x != "auto");
    let network = body
        .network
        .as_deref()
        .map(str::trim)
        .filter(|n| !n.is_empty());
    let Ok(kind) = asked_kind(body.kind.as_deref()) else {
        return error(StatusCode::BAD_REQUEST, "bad_input");
    };
    match state
        .hub
        .create_link_join(
            name,
            body.ip.trim(),
            network,
            kind,
            transport,
            crate::hub::GreWay::Dial {
                agent_port: port,
                own: body.port,
            },
        )
        .await
    {
        Ok(made) => {
            let on = match body.port.filter(|p| *p != port) {
                Some(own) => format!(", on an agents port of its own, {own}"),
                None => String::new(),
            };
            audit(
                &state,
                &format!("session {}", me.id),
                &ip_of(&peer),
                &format!(
                    "added server {} ({}) to join over a private network from {}{on}",
                    made.name,
                    made.id,
                    body.ip.trim()
                ),
            );
            gre_made(&made)
        }
        Err(e) => gre_failed(&e),
    }
}

/// The answer to a join over a GRE link: the code, and what the panel set up for it.
fn gre_made(made: &crate::hub::GreJoin) -> Response {
    reply(
        StatusCode::OK,
        json!({
            "code": made.code,
            "valid_for": crate::join::JOIN_TTL,
            "id": made.id,
            "name": made.name,
            "network": made.network,
            "panel_addr": made.panel_addr,
            "server_addr": made.server_addr,
            "kind": made.kind,
        }),
    )
}

fn gre_failed(e: &anyhow::Error) -> Response {
    let why = format!("{e:#}");
    match why.as_str() {
        "bad_input" => error(StatusCode::BAD_REQUEST, "bad_input"),
        "no_such_server" => error(StatusCode::NOT_FOUND, "no_such_server"),
        "bad_port" => error(StatusCode::BAD_REQUEST, "bad_port"),
        // A code the page explains, or what the panel's own server said.
        _ => error(StatusCode::CONFLICT, &why),
    }
}

/// A GRE link to make between the panel's server and another one, for that server's link to
/// the panel to go across.
#[derive(Deserialize)]
struct GreBody {
    /// The server's public IPv4 address: the other end of the GRE link.
    ip: String,
    /// The private network to take the link's addresses from; none: the first, or a new one.
    network: Option<String>,
    /// `gre` or `vxlan`: without a network, the first one of that kind (or a new one).
    #[serde(default)]
    kind: Option<String>,
}

impl GreBody {
    fn network(&self) -> Option<&str> {
        self.network
            .as_deref()
            .map(str::trim)
            .filter(|n| !n.is_empty())
    }
}

async fn join_code(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Json(body): Json<JoinBody>,
) -> Response {
    let me = match authenticate(&state, &headers, true) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let Some(port) = state.agent_port else {
        return error(StatusCode::CONFLICT, "agents_off");
    };
    let host = body.host.trim();
    let name = body
        .name
        .as_deref()
        .map(str::trim)
        .filter(|n| !n.is_empty());
    let transport = body
        .transport
        .as_deref()
        .map(str::trim)
        .filter(|x| !x.is_empty() && *x != "auto");
    if !crate::join::valid_host(host)
        || name.is_some_and(|n| !crate::join::valid_name(n))
        || transport.is_some_and(|x| !crate::join::valid_transport(x))
    {
        return error(StatusCode::BAD_REQUEST, "bad_input");
    }
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    if let Some(gre) = &body.gre {
        let by = (format!("session {}", me.id), ip_of(&peer));
        return join_ways(&state, by, &body, gre, &host, port).await;
    }
    let routes = match join_routes(&state, &body) {
        Ok(r) => r,
        Err(response) => return response,
    };
    // A port of its own: the server is listed now (waiting for its agent), the panel
    // listens on that port for it, and the code makes the agent that server.
    if let Some(own) = body.port.filter(|p| *p != port) {
        let (id, name) = match state.hub.add_waiting(name, "") {
            Ok(made) => made,
            Err(e) => return internal(e),
        };
        if let Err(e) = state.hub.set_agent_port(&id, Some(own)).await {
            let _ = state.hub.remove(&id);
            return port_failed(&e);
        }
        if let Some(list) = &routes {
            if let Err(e) = state.hub.routes.set_list(&id, list) {
                let _ = state.hub.remove(&id);
                return internal(e);
            }
        }
        return match state
            .hub
            .rejoin_code(&id, &format!("{host}:{own}"), transport, None, None)
        {
            Ok(code) => {
                audit(
                    &state,
                    &format!("session {}", me.id),
                    &ip_of(&peer),
                    &format!(
                        "added server {name} ({id}) to join on an agents port of its own, {own}"
                    ),
                );
                reply(
                    StatusCode::OK,
                    json!({ "code": code, "valid_for": crate::join::JOIN_TTL, "id": id, "name": name, "port": own }),
                )
            }
            Err(e) => {
                let _ = state.hub.remove(&id);
                internal(e)
            }
        };
    }
    match state.hub.create_join_routed(
        name,
        &format!("{host}:{port}"),
        transport,
        routes.as_deref(),
    ) {
        Ok(code) => {
            audit(
                &state,
                &format!("session {}", me.id),
                &ip_of(&peer),
                "made a join code",
            );
            reply(
                StatusCode::OK,
                json!({ "code": code, "valid_for": crate::join::JOIN_TTL }),
            )
        }
        Err(e) => internal(e),
    }
}

/// *Add server* with a private link among its ways: the link is made, and the code carries
/// the server's end of it with every way, in order. `by`: who asked, and from where.
async fn join_ways(
    state: &AppState,
    by: (String, String),
    body: &JoinBody,
    gre: &GreBody,
    host: &str,
    port: u16,
) -> Response {
    let asked = body.ways.as_deref().unwrap_or_default();
    if asked.iter().filter(|w| w.way == "link").count() != 1 {
        return error(StatusCode::BAD_REQUEST, "bad_route");
    }
    let mut ways = Vec::new();
    for w in asked {
        ways.push(if w.way == "link" {
            None
        } else {
            match asked_way(state, Some(&w.way), w.domain.as_deref(), w.proxy.as_deref()) {
                Ok(spec) => Some(spec),
                Err(response) => return response,
            }
        });
    }
    let Ok(kind) = asked_kind(gre.kind.as_deref()) else {
        return error(StatusCode::BAD_REQUEST, "bad_input");
    };
    // The panel's own address is dialed directly, and through a proxy.
    let dialed = asked.iter().any(|w| w.way == "direct" || w.way == "proxy");
    let made = state
        .hub
        .create_link_join_ways(
            body.name
                .as_deref()
                .map(str::trim)
                .filter(|n| !n.is_empty()),
            gre.ip.trim(),
            gre.network(),
            kind,
            body.transport
                .as_deref()
                .map(str::trim)
                .filter(|x| !x.is_empty() && *x != "auto"),
            crate::hub::GreWay::Dial {
                agent_port: port,
                own: body.port,
            },
            dialed.then_some(host),
            &ways,
        )
        .await;
    match made {
        Ok(made) => {
            let order: Vec<&str> = asked.iter().map(|w| w.way.as_str()).collect();
            audit(
                state,
                &by.0,
                &by.1,
                &format!(
                    "added server {} ({}) with a private network link from {}; its ways to the panel: {}",
                    made.name,
                    made.id,
                    gre.ip.trim(),
                    order.join(", ")
                ),
            );
            gre_made(&made)
        }
        Err(e) => match format!("{e:#}").as_str() {
            "bad_route" | "no_route" => route_error(e),
            _ => gre_failed(&e),
        },
    }
}

#[derive(Deserialize)]
struct JoinReverseBody {
    name: Option<String>,
    /// Where the panel reaches the new server: an IP address or a host name, and the port
    /// its agent is to listen on (and the next one).
    #[serde(default)]
    host: String,
    port: u16,
    transport: Option<String>,
    /// The panel reaches it across a GRE link made for it instead (`host` is then the
    /// server's end of that link).
    gre: Option<GreBody>,
}

/// *Add server* the other way round: the panel connects to the new server. The server is
/// listed, the panel starts dialing it, and the code makes its agent listen there. It works
/// on a panel that takes no agents too.
async fn join_reverse(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Json(body): Json<JoinReverseBody>,
) -> Response {
    let me = match authenticate(&state, &headers, true) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let name = body
        .name
        .as_deref()
        .map(str::trim)
        .filter(|n| !n.is_empty());
    if let Some(gre) = &body.gre {
        let transport = body
            .transport
            .as_deref()
            .map(str::trim)
            .filter(|x| !x.is_empty() && *x != "auto");
        let Ok(kind) = asked_kind(gre.kind.as_deref()) else {
            return error(StatusCode::BAD_REQUEST, "bad_input");
        };
        return match state
            .hub
            .create_link_join(
                name,
                gre.ip.trim(),
                gre.network(),
                kind,
                transport,
                crate::hub::GreWay::Reverse { port: body.port },
            )
            .await
        {
            Ok(made) => {
                audit(
                    &state,
                    &format!("session {}", me.id),
                    &ip_of(&peer),
                    &format!(
                        "added server {} ({}) for the panel to connect to across a private network link from {}",
                        made.name,
                        made.id,
                        gre.ip.trim()
                    ),
                );
                gre_made(&made)
            }
            Err(e) => gre_failed(&e),
        };
    }
    let Ok(target) = crate::reverse::Reverse::new(&body.host, body.port, body.transport.as_deref())
    else {
        return error(StatusCode::BAD_REQUEST, "bad_input");
    };
    let at = target.addr();
    match state.hub.create_reverse_join(name, target).await {
        Ok(made) => {
            audit(
                &state,
                &format!("session {}", me.id),
                &ip_of(&peer),
                &format!(
                    "added server {} ({}) for the panel to connect to at {at}",
                    made.name, made.id
                ),
            );
            reply(
                StatusCode::OK,
                json!({
                    "code": made.code,
                    "valid_for": crate::join::JOIN_TTL,
                    "id": made.id,
                    "name": made.name,
                }),
            )
        }
        Err(e) => {
            let why = format!("{e:#}");
            if why == "bad_input" {
                error(StatusCode::BAD_REQUEST, "bad_input")
            } else if why.starts_with("address_taken:") {
                error(StatusCode::CONFLICT, &why)
            } else {
                internal(e)
            }
        }
    }
}

#[derive(Deserialize)]
struct ReconnectBody {
    id: String,
    /// The address the browser reached the panel by: what the server should dial.
    #[serde(default)]
    host: String,
    /// The one link transport the agent is to use; none or `auto`: all of them in turn.
    transport: Option<String>,
    /// The panel connects to the server instead (reverse), there; left out, the server's
    /// agent dials the panel (and a server the panel connected to stops being one).
    reverse: Option<ReverseBody>,
    /// A GRE link is made between the panel's server and this one, and the link to the
    /// panel goes across it (with `reverse`, its port; `host` is then not used).
    gre: Option<GreBody>,
    /// The agents port its agent dials: one of its own, or the panel's agents port (it then
    /// has none of its own). Left out: the one it has.
    #[serde(default)]
    port: Option<u16>,
}

#[derive(Deserialize)]
struct ReverseBody {
    #[serde(default)]
    host: String,
    port: u16,
}

/// A join code for a server that is already known: its agent is replaced by one that joins
/// with it, and the server keeps its name, its tunnels and its private network links.
async fn reconnect_server(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Json(body): Json<ReconnectBody>,
) -> Response {
    let me = match authenticate(&state, &headers, true) {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Some(gre) = &body.gre {
        let way = match (&body.reverse, state.agent_port) {
            (Some(r), _) => crate::hub::GreWay::Reverse { port: r.port },
            (None, Some(agent_port)) => crate::hub::GreWay::Dial {
                agent_port,
                own: body.port,
            },
            (None, None) => return error(StatusCode::CONFLICT, "agents_off"),
        };
        let transport = body
            .transport
            .as_deref()
            .map(str::trim)
            .filter(|x| !x.is_empty() && *x != "auto");
        let Ok(kind) = asked_kind(gre.kind.as_deref()) else {
            return error(StatusCode::BAD_REQUEST, "bad_input");
        };
        return match state
            .hub
            .create_link_rejoin(&body.id, gre.ip.trim(), gre.network(), kind, transport, way)
            .await
        {
            Ok(made) => {
                audit(
                    &state,
                    &format!("session {}", me.id),
                    &ip_of(&peer),
                    &format!(
                        "made a code to reconnect server {} across a new private network link ({} to {})",
                        body.id, made.panel_addr, made.server_addr
                    ),
                );
                gre_made(&made)
            }
            Err(e) => gre_failed(&e),
        };
    }
    if let Some(r) = &body.reverse {
        let target = match crate::reverse::Reverse::new(&r.host, r.port, body.transport.as_deref())
        {
            Ok(t) => t,
            Err(_) => return error(StatusCode::BAD_REQUEST, "bad_input"),
        };
        if body.id == crate::hub::LOCAL {
            return error(StatusCode::BAD_REQUEST, "bad_input");
        }
        let at = target.addr();
        return match state.hub.create_reverse_rejoin(&body.id, target) {
            Ok(code) => {
                audit(
                    &state,
                    &format!("session {}", me.id),
                    &ip_of(&peer),
                    &format!(
                        "made a code to reconnect server {} (the panel connects to it at {at})",
                        body.id
                    ),
                );
                reply(
                    StatusCode::OK,
                    json!({ "code": code, "valid_for": crate::join::JOIN_TTL }),
                )
            }
            Err(e) if format!("{e:#}") == "no_such_server" => {
                error(StatusCode::NOT_FOUND, "no_such_server")
            }
            Err(e) => internal(e),
        };
    }
    let Some(port) = state.agent_port else {
        return error(StatusCode::CONFLICT, "agents_off");
    };
    let host = body.host.trim();
    let transport = body
        .transport
        .as_deref()
        .map(str::trim)
        .filter(|x| !x.is_empty() && *x != "auto");
    if body.id == crate::hub::LOCAL
        || !crate::join::valid_host(host)
        || transport.is_some_and(|x| !crate::join::valid_transport(x))
    {
        return error(StatusCode::BAD_REQUEST, "bad_input");
    }
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    if let Some(want) = body.port {
        let own = (want != port).then_some(want);
        if let Err(e) = state.hub.set_agent_port(&body.id, own).await {
            return port_failed(&e);
        }
    }
    let port = state.hub.agent_port_of(&body.id).unwrap_or(port);
    match state
        .hub
        .create_rejoin(&body.id, &format!("{host}:{port}"), transport)
    {
        Ok(code) => {
            // Its agent dials the panel again: the panel stops dialing it.
            if let Err(e) = state.hub.set_reverse(&body.id, None) {
                return internal(e);
            }
            audit(
                &state,
                &format!("session {}", me.id),
                &ip_of(&peer),
                &format!("made a code to reconnect server {}", body.id),
            );
            reply(
                StatusCode::OK,
                json!({ "code": code, "valid_for": crate::join::JOIN_TTL }),
            )
        }
        Err(e) if format!("{e:#}") == "no_such_server" => {
            error(StatusCode::NOT_FOUND, "no_such_server")
        }
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
struct RenameBody {
    id: String,
    name: String,
}

async fn rename_server(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Json(body): Json<RenameBody>,
) -> Response {
    let me = match authenticate(&state, &headers, true) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let name = body.name.trim();
    match state.hub.rename(&body.id, name) {
        Ok(()) => {
            audit(
                &state,
                &format!("session {}", me.id),
                &ip_of(&peer),
                &format!("renamed server {} to {name}", body.id),
            );
            reply(StatusCode::OK, json!({}))
        }
        Err(e) => match format!("{e:#}").as_str() {
            "bad_name" | "local" => error(StatusCode::BAD_REQUEST, "bad_name"),
            "name_taken" => error(StatusCode::CONFLICT, "name_taken"),
            "no_such_server" => error(StatusCode::NOT_FOUND, "no_such_server"),
            _ => internal(e),
        },
    }
}

#[derive(Deserialize)]
struct OrderBody {
    /// Every server's id once, the panel's own (`local`) included, in the order to keep.
    ids: Vec<String>,
}

async fn order_servers(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Json(body): Json<OrderBody>,
) -> Response {
    let me = match authenticate(&state, &headers, true) {
        Ok(s) => s,
        Err(r) => return r,
    };
    match state.hub.reorder(&body.ids) {
        Ok(()) => {
            audit(
                &state,
                &format!("session {}", me.id),
                &ip_of(&peer),
                "arranged the servers",
            );
            reply(StatusCode::OK, json!({}))
        }
        Err(e) if format!("{e:#}") == "bad_order" => error(StatusCode::BAD_REQUEST, "bad_order"),
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
struct TunnelLabelBody {
    name: String,
    /// Empty: shown by its own name again.
    label: String,
}

/// The name a tunnel is shown by. Its own name (its files and services) stays.
async fn label_tunnel(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Json(body): Json<TunnelLabelBody>,
) -> Response {
    let me = match authenticate(&state, &headers, true) {
        Ok(s) => s,
        Err(r) => return r,
    };
    match crate::tunnel_meta::set_label(&state.db, &body.name, &body.label) {
        Ok(()) => {
            audit(
                &state,
                &format!("session {}", me.id),
                &ip_of(&peer),
                &format!("renamed tunnel {} to \"{}\"", body.name, body.label.trim()),
            );
            reply(StatusCode::OK, json!({}))
        }
        Err(e) => match format!("{e:#}").as_str() {
            code @ ("bad_name" | "bad_label") => error(StatusCode::BAD_REQUEST, code),
            _ => internal(e),
        },
    }
}

#[derive(Deserialize)]
struct TunnelOrderBody {
    /// Tunnel names in the order to keep; the ones left out come after them.
    names: Vec<String>,
}

async fn order_tunnels(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Json(body): Json<TunnelOrderBody>,
) -> Response {
    let me = match authenticate(&state, &headers, true) {
        Ok(s) => s,
        Err(r) => return r,
    };
    match crate::tunnel_meta::set_order(&state.db, &body.names) {
        Ok(()) => {
            audit(
                &state,
                &format!("session {}", me.id),
                &ip_of(&peer),
                "arranged the tunnels",
            );
            reply(StatusCode::OK, json!({}))
        }
        Err(e) if format!("{e:#}") == "bad_order" => error(StatusCode::BAD_REQUEST, "bad_order"),
        Err(e) => internal(e),
    }
}

// ---- automatic restarts ----

async fn schedules_list(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = authenticate(&state, &headers, false) {
        return r;
    }
    match crate::schedule::list(&state.hub.db) {
        Ok(list) => reply(StatusCode::OK, json!({ "schedules": list })),
        Err(e) => internal(e),
    }
}

async fn schedule_set(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Json(body): Json<crate::schedule::NewSchedule>,
) -> Response {
    let me = match authenticate(&state, &headers, true) {
        Ok(s) => s,
        Err(r) => return r,
    };
    match crate::schedule::set(&state.hub, &body) {
        Ok(()) => {
            audit(
                &state,
                &format!("session {}", me.id),
                &ip_of(&peer),
                &format!("set an automatic restart of {} {}", body.kind, body.subject),
            );
            reply(StatusCode::OK, json!({}))
        }
        Err(e) => match format!("{e:#}").as_str() {
            "bad_name" | "bad_input" => error(StatusCode::BAD_REQUEST, "bad_input"),
            "no_such_tunnel" => error(StatusCode::NOT_FOUND, "no_such_tunnel"),
            "no_such_server" => error(StatusCode::NOT_FOUND, "no_such_server"),
            _ => internal(e),
        },
    }
}

#[derive(Deserialize)]
struct ScheduleKey {
    kind: String,
    subject: String,
}

async fn schedule_delete(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Json(body): Json<ScheduleKey>,
) -> Response {
    let me = match authenticate(&state, &headers, true) {
        Ok(s) => s,
        Err(r) => return r,
    };
    match crate::schedule::delete(&state.hub.db, &body.kind, &body.subject) {
        Ok(_) => {
            audit(
                &state,
                &format!("session {}", me.id),
                &ip_of(&peer),
                &format!(
                    "removed the automatic restart of {} {}",
                    body.kind, body.subject
                ),
            );
            reply(StatusCode::OK, json!({}))
        }
        Err(e) => internal(e),
    }
}

/// Runs a timer's restart now. It goes on in the background; the list shows how it went.
async fn schedule_run(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<ScheduleKey>,
) -> Response {
    if let Err(r) = authenticate(&state, &headers, true) {
        return r;
    }
    let known = crate::schedule::list(&state.hub.db)
        .map(|l| {
            l.iter()
                .any(|s| s.kind == body.kind && s.subject == body.subject)
        })
        .unwrap_or(false);
    if !known {
        return error(StatusCode::NOT_FOUND, "no_such_schedule");
    }
    if crate::schedule::run_now(&state.hub, &body.kind, &body.subject) {
        reply(StatusCode::OK, json!({}))
    } else {
        error(StatusCode::CONFLICT, "busy")
    }
}

#[derive(Deserialize)]
struct RemoveBody {
    id: String,
}

async fn remove_server(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Json(body): Json<RemoveBody>,
) -> Response {
    let me = match authenticate(&state, &headers, true) {
        Ok(s) => s,
        Err(r) => return r,
    };
    // Its private network interfaces go first, while it can still be asked; one that is
    // offline keeps them (the page says how to remove them there).
    let cleared = body.id == crate::hub::LOCAL || state.hub.clear_net(&body.id).await;
    match state.hub.remove(&body.id) {
        Ok(true) => {
            audit(
                &state,
                &format!("session {}", me.id),
                &ip_of(&peer),
                &format!("removed server {}", body.id),
            );
            reply(StatusCode::OK, json!({ "net_left": !cleared }))
        }
        Ok(false) => error(StatusCode::NOT_FOUND, "no_such_server"),
        Err(e) => internal(e),
    }
}

// ---- tunnels ----

/// Turns a refusal from the pair code into a response.
fn pair_error(e: anyhow::Error) -> Response {
    let code = format!("{e:#}");
    match code.as_str() {
        "bad_name" | "same_server" | "bad_mode" | "bad_action" | "bad_encryption"
        | "encryption_quic" | "bad_tls_host" | "bad_proxy_protocol" | "bad_udp_flows"
        | "gre_direct" | "gre_proxy" | "gre_network_kind" => error(StatusCode::BAD_REQUEST, &code),
        "no_such_network" => error(StatusCode::NOT_FOUND, &code),
        "busy" | "pool_full" => error(StatusCode::CONFLICT, &code),
        // `old_agent:`, and the ones that name what needs the newer version
        // (`old_agent_enc:`, `old_agent_limits:`, ...): the page says which server to update.
        _ if code.starts_with("old_agent") => error(StatusCode::CONFLICT, &code),
        // A server a tunnel is to move to must be connected: the page says which.
        _ if code.starts_with("offline:") => error(StatusCode::CONFLICT, &code),
        _ => internal(e),
    }
}

async fn tunnel_check(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<PairRequestWithKcp>,
) -> Response {
    if let Err(r) = authenticate(&state, &headers, true) {
        return r;
    }
    let (request, kcp) = body.parts();
    match pair::check_with_kcp(&state.hub, request, kcp).await {
        Ok((entry, exit)) => reply(StatusCode::OK, json!({ "entry": entry, "exit": exit })),
        Err(e) => pair_error(e),
    }
}

async fn tunnel_create(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Json(body): Json<PairRequestWithKcp>,
) -> Response {
    let me = match authenticate(&state, &headers, true) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let name = body.request.name.clone();
    match pair::create_with_kcp(&state.hub, body.request, body.kcp) {
        Ok(op) => {
            audit(
                &state,
                &format!("session {}", me.id),
                &ip_of(&peer),
                &format!("made tunnel {name}"),
            );
            reply(StatusCode::ACCEPTED, json!({ "op": op }))
        }
        Err(e) => pair_error(e),
    }
}

async fn tunnel_edit(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Json(body): Json<PairRequestWithKcp>,
) -> Response {
    let me = match authenticate(&state, &headers, true) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let what = format!(
        "edited tunnel {}{}",
        body.request.name,
        if body.request.rotate {
            " (new token)"
        } else {
            ""
        }
    );
    match pair::edit_with_kcp(&state.hub, body.request, body.kcp) {
        Ok(op) => {
            audit(&state, &format!("session {}", me.id), &ip_of(&peer), &what);
            reply(StatusCode::ACCEPTED, json!({ "op": op }))
        }
        Err(e) => pair_error(e),
    }
}

#[derive(Deserialize)]
struct ControlBody {
    name: String,
    action: String,
}

async fn tunnel_control(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Json(body): Json<ControlBody>,
) -> Response {
    let me = match authenticate(&state, &headers, true) {
        Ok(s) => s,
        Err(r) => return r,
    };
    match pair::control(&state.hub, &body.name, &body.action) {
        Ok(op) => {
            audit(
                &state,
                &format!("session {}", me.id),
                &ip_of(&peer),
                &format!("{} tunnel {}", body.action, body.name),
            );
            reply(StatusCode::ACCEPTED, json!({ "op": op }))
        }
        Err(e) => pair_error(e),
    }
}

#[derive(Deserialize)]
struct NameBody {
    name: String,
}

async fn tunnel_delete(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Json(body): Json<NameBody>,
) -> Response {
    let me = match authenticate(&state, &headers, true) {
        Ok(s) => s,
        Err(r) => return r,
    };
    match pair::delete(&state.hub, &body.name) {
        Ok(op) => {
            audit(
                &state,
                &format!("session {}", me.id),
                &ip_of(&peer),
                &format!("deleted tunnel {}", body.name),
            );
            reply(StatusCode::ACCEPTED, json!({ "op": op }))
        }
        Err(e) => pair_error(e),
    }
}

#[derive(Deserialize)]
struct IdQuery {
    id: String,
}

async fn op_status(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<IdQuery>,
) -> Response {
    if let Err(r) = authenticate(&state, &headers, false) {
        return r;
    }
    match state.hub.ops.get(&q.id) {
        Some(op) => reply(StatusCode::OK, json!(op)),
        None => error(StatusCode::NOT_FOUND, "no_such_operation"),
    }
}

/// Starts a benchmark between two servers (about 20 seconds); follow it with
/// `GET /api/bench?id=`.
async fn bench_start(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Json(body): Json<crate::bench::Ask>,
) -> Response {
    let me = match authenticate(&state, &headers, true) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let (entry, exit) = (body.entry.clone(), body.exit.clone());
    match crate::bench::start(&state.hub, body) {
        Ok(id) => {
            audit(
                &state,
                &format!("session {}", me.id),
                &ip_of(&peer),
                &format!("ran a benchmark between {entry} and {exit}"),
            );
            reply(StatusCode::OK, json!({ "id": id }))
        }
        Err(e) => {
            let why = format!("{e:#}");
            match why.split(':').next().unwrap_or_default() {
                "bad_input" | "same_server" => error(StatusCode::BAD_REQUEST, &why),
                "offline" | "busy" => error(StatusCode::CONFLICT, &why),
                _ => internal(e),
            }
        }
    }
}

/// A benchmark run: what has been measured so far, and the scores.
async fn bench_state(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<IdQuery>,
) -> Response {
    if let Err(r) = authenticate(&state, &headers, false) {
        return r;
    }
    match state.hub.bench.get(&q.id) {
        Some(b) => reply(StatusCode::OK, json!(b)),
        None => error(StatusCode::NOT_FOUND, "no_such_benchmark"),
    }
}

#[derive(Deserialize)]
struct BenchStopBody {
    id: String,
}

/// Stops a benchmark at its next step; what it measured so far is scored and kept.
async fn bench_stop(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<BenchStopBody>,
) -> Response {
    if let Err(r) = authenticate(&state, &headers, true) {
        return r;
    }
    if state.hub.bench.stop(&body.id) {
        reply(StatusCode::OK, json!({}))
    } else {
        error(StatusCode::NOT_FOUND, "no_such_benchmark")
    }
}

#[derive(Deserialize)]
struct PairQuery {
    entry: String,
    exit: String,
}

/// The last finished benchmark between two servers (in that order), if there is one.
async fn bench_last(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<PairQuery>,
) -> Response {
    if let Err(r) = authenticate(&state, &headers, false) {
        return r;
    }
    match crate::bench::last(&state.hub, &q.entry, &q.exit) {
        Ok(b) => reply(StatusCode::OK, json!({ "bench": b })),
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
struct ServerQuery {
    server: String,
}

/// An error about domains or routes, as the page explains it.
fn route_error(e: anyhow::Error) -> Response {
    let text = format!("{e:#}");
    match text.split(':').next().unwrap_or_default() {
        "bad_domain" | "bad_kind" | "bad_ip" | "bad_port" | "bad_route" | "no_route"
        | "bad_proxy" => error(StatusCode::BAD_REQUEST, &text),
        "domain_taken" | "old_agent_routes" | "offline" => error(StatusCode::CONFLICT, &text),
        "no_such_domain" => error(StatusCode::NOT_FOUND, &text),
        _ => internal(e),
    }
}

/// The panel's domains on CDNs, and the port agents behind them come in on.
async fn domains_list(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = authenticate(&state, &headers, false) {
        return r;
    }
    match state.hub.routes.domains() {
        Ok(domains) => reply(
            StatusCode::OK,
            json!({
                "domains": domains,
                "cdn_port": crate::routes::CDN_PORT,
                "cloudflare_ports": crate::routes::CLOUDFLARE_PORTS,
                "agents_on": state.agent_port.is_some(),
            }),
        ),
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
struct DomainBody {
    name: String,
    kind: String,
    #[serde(default)]
    clean_ip: Option<String>,
    #[serde(default)]
    port: Option<u16>,
}

async fn domain_add(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Json(body): Json<DomainBody>,
) -> Response {
    let me = match authenticate(&state, &headers, true) {
        Ok(s) => s,
        Err(r) => return r,
    };
    match state.hub.routes.add_domain(
        &body.name,
        &body.kind,
        body.clean_ip.as_deref().unwrap_or(""),
        body.port.unwrap_or(crate::routes::CDN_PORT),
    ) {
        Ok(d) => {
            audit(
                &state,
                &format!("session {}", me.id),
                &ip_of(&peer),
                &format!("added the domain {} ({})", d.name, d.kind.name()),
            );
            let hub = state.hub.clone();
            tokio::spawn(async move { hub.cdn_listen().await });
            reply(StatusCode::OK, json!(d))
        }
        Err(e) => route_error(e),
    }
}

#[derive(Deserialize)]
struct IdBody {
    id: String,
}

async fn domain_delete(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Json(body): Json<IdBody>,
) -> Response {
    let me = match authenticate(&state, &headers, true) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let name = state
        .hub
        .routes
        .domain(&body.id)
        .map(|d| d.name)
        .unwrap_or_default();
    match state.hub.routes.delete_domain(&body.id) {
        Ok(changed) => {
            audit(
                &state,
                &format!("session {}", me.id),
                &ip_of(&peer),
                &format!("deleted the domain {name}"),
            );
            let hub = state.hub.clone();
            tokio::spawn(async move {
                for server in changed {
                    let _ = hub.push_routes(&server).await;
                }
                hub.cdn_listen().await;
            });
            reply(StatusCode::OK, json!({}))
        }
        Err(e) => route_error(e),
    }
}

#[derive(Deserialize)]
struct DomainCertBody {
    id: String,
    #[serde(default)]
    email: Option<String>,
}

/// A Let's Encrypt certificate for one of the panel's domains, on the panel's server (port
/// 80 must reach it through the CDN). The listener behind the CDN picks it up by itself.
async fn domain_cert(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Json(body): Json<DomainCertBody>,
) -> Response {
    let me = match authenticate(&state, &headers, true) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let domain = match state.hub.routes.domain(&body.id) {
        Ok(d) => d,
        Err(e) => return route_error(e),
    };
    audit(
        &state,
        &format!("session {}", me.id),
        &ip_of(&peer),
        &format!("asked for a certificate for the domain {}", domain.name),
    );
    match pair::certificate(
        &state.hub,
        crate::hub::LOCAL,
        &domain.name,
        body.email.as_deref(),
    )
    .await
    {
        Ok(r) => {
            let linked = match (r.ok, &r.cert, &r.key) {
                (true, Some(cert), Some(key)) => state
                    .hub
                    .routes
                    .link_cert(&domain.name, cert, key)
                    .map_err(|e| format!("{e:#}")),
                _ => Ok(()),
            };
            match linked {
                Ok(()) => reply(StatusCode::OK, json!({ "ok": r.ok, "error": r.error })),
                Err(e) => reply(StatusCode::OK, json!({ "ok": false, "error": e })),
            }
        }
        Err(e) => internal(e),
    }
}

/// A server's ways to the panel: its list, and the panel's domains to pick from.
async fn routes_get(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ServerQuery>,
) -> Response {
    if let Err(r) = authenticate(&state, &headers, false) {
        return r;
    }
    match (state.hub.routes.list(&q.server), state.hub.routes.domains()) {
        (Ok(list), Ok(domains)) => {
            reply(StatusCode::OK, json!({ "list": list, "domains": domains }))
        }
        (Err(e), _) | (_, Err(e)) => internal(e),
    }
}

#[derive(Deserialize)]
struct RoutesBody {
    server: String,
    list: Vec<crate::routes::RouteSpec>,
}

/// Sets a server's ways to the panel and sends them to its agent (now if it is connected,
/// else when it comes back).
async fn routes_set(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Json(body): Json<RoutesBody>,
) -> Response {
    let me = match authenticate(&state, &headers, true) {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Err(e) = state.hub.routes.set_list(&body.server, &body.list) {
        return route_error(e);
    }
    let order: Vec<&str> = body
        .list
        .iter()
        .filter(|r| r.on)
        .map(|r| r.kind.name())
        .collect();
    audit(
        &state,
        &format!("session {}", me.id),
        &ip_of(&peer),
        &format!(
            "set the ways to the panel of server {}: {}",
            body.server,
            order.join(", ")
        ),
    );
    let pushed = state.hub.push_routes(&body.server).await;
    reply(
        StatusCode::OK,
        json!({ "sent": pushed.is_ok(), "error": pushed.err().map(|e| format!("{e:#}")) }),
    )
}

/// Has a server's agent try each of its ways to the panel now.
async fn routes_check(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<crate::api::ServerBody>,
) -> Response {
    if let Err(r) = authenticate(&state, &headers, true) {
        return r;
    }
    match state
        .hub
        .ask_as_within::<Vec<crate::wire::RouteCheck>>(
            &body.server,
            &crate::wire::Request::RoutesCheck,
            std::time::Duration::from_secs(150),
        )
        .await
    {
        Ok(checks) => reply(StatusCode::OK, json!({ "checks": checks })),
        Err(_) if state.hub.is_online(&body.server) => error(
            StatusCode::CONFLICT,
            &format!(
                "old_agent_routes:{}:{}",
                body.server,
                state.hub.version_of(&body.server)
            ),
        ),
        Err(_) => error(StatusCode::CONFLICT, &format!("offline:{}", body.server)),
    }
}

#[derive(Deserialize)]
pub(crate) struct ServerBody {
    server: String,
}

/// Why a server's agent did not answer about its boost: `offline:ID`, or
/// `old_agent_boost:ID:VERSION` when it is connected but does not know the request.
fn boost_error(state: &AppState, server: &str) -> Response {
    if state.hub.is_online(server) {
        error(
            StatusCode::CONFLICT,
            &format!("old_agent_boost:{server}:{}", state.hub.version_of(server)),
        )
    } else {
        error(StatusCode::CONFLICT, &format!("offline:{server}"))
    }
}

/// How a server's network boost stands (see `crate::boost`).
async fn boost_get(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ServerQuery>,
) -> Response {
    if let Err(r) = authenticate(&state, &headers, false) {
        return r;
    }
    match state
        .hub
        .ask_as::<crate::boost::BoostState>(&q.server, &crate::wire::Request::Boost)
        .await
    {
        Ok(boost) => reply(StatusCode::OK, json!(boost)),
        Err(_) => boost_error(&state, &q.server),
    }
}

#[derive(Deserialize)]
struct BoostBody {
    server: String,
    on: bool,
}

/// Turns a server's network boost on or off; answers with how it stands then.
async fn boost_set(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Json(body): Json<BoostBody>,
) -> Response {
    let me = match authenticate(&state, &headers, true) {
        Ok(s) => s,
        Err(r) => return r,
    };
    match state
        .hub
        .ask_as::<crate::boost::BoostState>(
            &body.server,
            &crate::wire::Request::BoostSet { on: body.on },
        )
        .await
    {
        Ok(boost) => {
            audit(
                &state,
                &format!("session {}", me.id),
                &ip_of(&peer),
                &format!(
                    "turned the network boost of server {} {}{}",
                    body.server,
                    if body.on { "on" } else { "off" },
                    boost
                        .error
                        .as_ref()
                        .map(|e| format!(" ({e})"))
                        .unwrap_or_default()
                ),
            );
            reply(StatusCode::OK, json!(boost))
        }
        Err(_) => boost_error(&state, &body.server),
    }
}

/// The listening ports of a server, for the wizard to show what is taken.
async fn server_ports(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ServerQuery>,
) -> Response {
    if let Err(r) = authenticate(&state, &headers, false) {
        return r;
    }
    match state
        .hub
        .ask_as::<Vec<crate::wire::PortOwner>>(&q.server, &crate::wire::Request::Ports)
        .await
    {
        Ok(ports) => reply(StatusCode::OK, json!({ "ports": ports })),
        Err(_) => error(StatusCode::NOT_FOUND, "server_offline"),
    }
}

#[derive(Deserialize)]
struct SpecQuery {
    server: String,
    name: String,
}

/// One side of a tunnel as its server keeps it (no token), for the wizard to edit.
async fn tunnel_spec(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<SpecQuery>,
) -> Response {
    if let Err(r) = authenticate(&state, &headers, false) {
        return r;
    }
    match state
        .hub
        .ask_as::<crate::wire::Spec>(&q.server, &crate::wire::Request::TunnelGet { name: q.name })
        .await
    {
        Ok(spec) => reply(StatusCode::OK, json!(spec)),
        Err(e) => {
            let (status, code) = spec_error(&q.server, &format!("{e:#}"));
            error(status, &code)
        }
    }
}

/// Why a server did not give one side of a tunnel, as `code:server[:detail]`: an agent that
/// is not connected, one that did not answer in time, a tunnel it does not have (its config
/// file is gone), or the server's own reason (a config it cannot read, say).
fn spec_error(server: &str, why: &str) -> (StatusCode, String) {
    if why.contains("not connected") {
        (StatusCode::BAD_GATEWAY, format!("offline:{server}"))
    } else if why.contains("did not answer in time") {
        (StatusCode::GATEWAY_TIMEOUT, format!("spec_slow:{server}"))
    } else if why.contains("no_such_tunnel") || why.contains("No such file or directory") {
        // (An agent before this one says the config file could not be read.)
        (StatusCode::NOT_FOUND, format!("spec_missing:{server}"))
    } else {
        (
            StatusCode::BAD_GATEWAY,
            format!("spec_failed:{server}:{why}"),
        )
    }
}

#[derive(Deserialize)]
struct HistoryQuery {
    key: String,
    range: Option<String>,
}

/// One series for a chart: `srv:ID:cpu|mem|rx|tx`, `tun:NAME:rate|conns|rtt`.
async fn history(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<HistoryQuery>,
) -> Response {
    if let Err(r) = authenticate(&state, &headers, false) {
        return r;
    }
    let range = crate::history::Range::parse(q.range.as_deref().unwrap_or("1h"));
    let (true, Some(range)) = (crate::history::valid_key(&q.key), range) else {
        return error(StatusCode::BAD_REQUEST, "bad_input");
    };
    match state.hub.history.series(&q.key, range) {
        Ok(points) => reply(StatusCode::OK, json!({ "points": points })),
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
struct EventsQuery {
    limit: Option<u32>,
}

async fn events(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<EventsQuery>,
) -> Response {
    if let Err(r) = authenticate(&state, &headers, false) {
        return r;
    }
    match state.hub.history.events(q.limit.unwrap_or(100)) {
        Ok(events) => reply(StatusCode::OK, json!({ "events": events })),
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
struct LogsQuery {
    name: String,
    lines: Option<u32>,
}

async fn tunnel_logs(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<LogsQuery>,
) -> Response {
    if let Err(r) = authenticate(&state, &headers, false) {
        return r;
    }
    match pair::logs(&state.hub, &q.name, q.lines.unwrap_or(200).clamp(1, 1000)).await {
        Ok(lines) => reply(StatusCode::OK, json!({ "lines": lines })),
        Err(e) => match format!("{e:#}").as_str() {
            "no_such_tunnel" => error(StatusCode::NOT_FOUND, "no_such_tunnel"),
            "bad_name" => error(StatusCode::BAD_REQUEST, "bad_name"),
            _ => internal(e),
        },
    }
}

#[derive(Deserialize)]
struct SpeedBody {
    name: String,
    seconds: Option<u32>,
    streams: Option<u32>,
    udp: Option<bool>,
}

async fn tunnel_speedtest(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Json(body): Json<SpeedBody>,
) -> Response {
    let me = match authenticate(&state, &headers, true) {
        Ok(s) => s,
        Err(r) => return r,
    };
    audit(
        &state,
        &format!("session {}", me.id),
        &ip_of(&peer),
        &format!("ran a speed test on {}", body.name),
    );
    match pair::speedtest(
        &state.hub,
        &body.name,
        body.seconds.unwrap_or(10),
        body.streams.unwrap_or(4),
        body.udp.unwrap_or(true),
    )
    .await
    {
        Ok(r) => reply(
            StatusCode::OK,
            json!({ "ok": r.ok, "error": r.error, "text": r.text, "report": r.report }),
        ),
        Err(e) => match format!("{e:#}").as_str() {
            "no_such_tunnel" => error(StatusCode::NOT_FOUND, "no_such_tunnel"),
            "bad_name" => error(StatusCode::BAD_REQUEST, "bad_name"),
            _ => internal(e),
        },
    }
}

async fn tunnel_speedtest_start(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Json(body): Json<SpeedBody>,
) -> Response {
    let me = match authenticate(&state, &headers, true) {
        Ok(s) => s,
        Err(r) => return r,
    };
    audit(
        &state,
        &format!("session {}", me.id),
        &ip_of(&peer),
        &format!("ran a speed test on {}", body.name),
    );
    match pair::speedtest_start(
        &state.hub,
        &body.name,
        body.seconds.unwrap_or(10),
        body.streams.unwrap_or(4),
        body.udp.unwrap_or(true),
    )
    .await
    {
        Ok(r) => reply(
            StatusCode::OK,
            json!({ "ok": r.ok, "error": r.error, "id": r.id }),
        ),
        Err(e) => match format!("{e:#}").as_str() {
            "no_such_tunnel" => error(StatusCode::NOT_FOUND, "no_such_tunnel"),
            "bad_name" => error(StatusCode::BAD_REQUEST, "bad_name"),
            _ => internal(e),
        },
    }
}

#[derive(Deserialize)]
struct CertBody {
    server: String,
    host: String,
    email: Option<String>,
}

/// Gets a certificate for a wss tunnel's listening server (it can take a minute).
async fn tunnel_cert(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Json(body): Json<CertBody>,
) -> Response {
    let me = match authenticate(&state, &headers, true) {
        Ok(s) => s,
        Err(r) => return r,
    };
    audit(
        &state,
        &format!("session {}", me.id),
        &ip_of(&peer),
        &format!(
            "asked for a certificate for {} on {}",
            body.host, body.server
        ),
    );
    match pair::certificate(&state.hub, &body.server, &body.host, body.email.as_deref()).await {
        Ok(r) => reply(
            StatusCode::OK,
            json!({ "ok": r.ok, "error": r.error, "cert": r.cert, "key": r.key }),
        ),
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
struct SpeedPollBody {
    name: String,
    id: String,
    after: Option<u32>,
}

async fn tunnel_speedtest_poll(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<SpeedPollBody>,
) -> Response {
    if let Err(r) = authenticate(&state, &headers, true) {
        return r;
    }
    match pair::speedtest_poll(&state.hub, &body.name, &body.id, body.after.unwrap_or(0)).await {
        Ok(r) => reply(
            StatusCode::OK,
            json!({ "ok": r.ok, "error": r.error, "lines": r.lines, "next": r.next, "done": r.done, "report": r.report }),
        ),
        Err(e) => match format!("{e:#}").as_str() {
            "no_such_tunnel" => error(StatusCode::NOT_FOUND, "no_such_tunnel"),
            "bad_name" => error(StatusCode::BAD_REQUEST, "bad_name"),
            _ => internal(e),
        },
    }
}

#[derive(Deserialize)]
struct SpeedStopBody {
    name: String,
    id: String,
}

/// Stops a speed test that is running.
async fn tunnel_speedtest_stop(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<SpeedStopBody>,
) -> Response {
    if let Err(r) = authenticate(&state, &headers, true) {
        return r;
    }
    match pair::speedtest_stop(&state.hub, &body.name, &body.id).await {
        Ok(()) => reply(StatusCode::OK, json!({ "ok": true })),
        Err(e) => match format!("{e:#}").as_str() {
            "no_such_tunnel" | "no_such_test" => error(StatusCode::NOT_FOUND, "no_such_test"),
            "bad_name" => error(StatusCode::BAD_REQUEST, "bad_name"),
            _ => internal(e),
        },
    }
}

#[derive(Deserialize)]
struct BackupBody {
    passphrase: String,
}

/// The backup file, sealed with the passphrase, as base64 in JSON.
async fn backup(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Json(body): Json<BackupBody>,
) -> Response {
    let me = match authenticate(&state, &headers, true) {
        Ok(s) => s,
        Err(r) => return r,
    };
    match crate::backup::export(&state.db, &body.passphrase) {
        Ok(file) => {
            audit(
                &state,
                &format!("session {}", me.id),
                &ip_of(&peer),
                "downloaded a backup",
            );
            use base64::Engine;
            reply(
                StatusCode::OK,
                json!({ "data": base64::engine::general_purpose::STANDARD.encode(file) }),
            )
        }
        Err(e) if format!("{e:#}") == "short_passphrase" => {
            error(StatusCode::BAD_REQUEST, "short_passphrase")
        }
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
struct RestoreBody {
    passphrase: String,
    data: String,
    #[serde(default)]
    replace: bool,
}

async fn restore(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Json(body): Json<RestoreBody>,
) -> Response {
    let me = match authenticate(&state, &headers, true) {
        Ok(s) => s,
        Err(r) => return r,
    };
    use base64::Engine;
    let Ok(file) = base64::engine::general_purpose::STANDARD.decode(body.data.trim()) else {
        return error(StatusCode::BAD_REQUEST, "not_a_backup");
    };
    match crate::backup::import(&state.db, &body.passphrase, &file, body.replace) {
        Ok(n) => {
            // The servers it connects to, from the backup, are dialed from now on, and the
            // ports of their own agents dial are listened on.
            state.hub.start_reverse_links();
            let hub = state.hub.clone();
            tokio::spawn(async move { hub.open_saved_agent_ports().await });
            audit(
                &state,
                &format!("session {}", me.id),
                &ip_of(&peer),
                &format!("restored a backup ({n} servers)"),
            );
            reply(StatusCode::OK, json!({ "servers": n, "restart": true }))
        }
        Err(e) => match format!("{e:#}").as_str() {
            code @ ("wrong_passphrase" | "not_a_backup" | "bad_backup") => {
                error(StatusCode::BAD_REQUEST, code)
            }
            "not_empty" => error(StatusCode::CONFLICT, "not_empty"),
            _ => internal(e),
        },
    }
}

// ---- private networks ----

/// Turns a refusal from the network code into a response: the code is the text before a
/// colon (`overlaps_route:frankfurt:10.77.3.0/24` keeps its detail for the browser).
fn net_error(e: anyhow::Error) -> Response {
    let text = format!("{e:#}");
    let code = text.split(':').next().unwrap_or_default();
    match code {
        "bad_name" | "bad_cidr" | "not_private" | "too_small" | "overlaps_route"
        | "overlaps_network" | "bad_input" | "same_server" | "bad_port" | "bad_mtu"
        | "ipv4_only" => error(StatusCode::BAD_REQUEST, &text),
        "name_taken" | "in_use" | "agent_uses" | "pool_full" | "busy" | "old_agent_mtu"
        | "ipip_taken" | "mtu_unknown" => error(StatusCode::CONFLICT, &text),
        "no_such_network" | "no_such_link" | "no_such_server" => {
            error(StatusCode::NOT_FOUND, &text)
        }
        _ => internal(e),
    }
}

async fn networks_list(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = authenticate(&state, &headers, false) {
        return r;
    }
    match (
        state.hub.networks.networks(),
        state.hub.networks.links(None),
    ) {
        (Ok(networks), Ok(links)) => {
            // Each link with what its two ends say about each other (whether pings across
            // it are answered): `alive_a` from server `a`, `alive_b` from `b`.
            let links: Vec<Value> = links
                .into_iter()
                .map(|l| {
                    let [a, b] = state.hub.link_alive(&l);
                    let mut v = json!(l);
                    v["alive_a"] = json!(a);
                    v["alive_b"] = json!(b);
                    v
                })
                .collect();
            reply(
                StatusCode::OK,
                json!({ "networks": networks, "links": links }),
            )
        }
        (Err(e), _) | (_, Err(e)) => internal(e),
    }
}

#[derive(Deserialize)]
struct NetworkBody {
    name: String,
    cidr: String,
    /// `gre` (left out), `ipip`, `fou` or `vxlan`.
    #[serde(default)]
    kind: Option<String>,
    /// VXLAN's or FOU's UDP port; left out or 0: 4789 for VXLAN, 5555 for FOU.
    #[serde(default)]
    port: Option<u16>,
    /// Its links run between the servers' IPv6 addresses.
    #[serde(default)]
    ipv6: bool,
}

async fn network_create(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Json(body): Json<NetworkBody>,
) -> Response {
    let me = match authenticate(&state, &headers, true) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let routes = state.hub.routes();
    let named: Vec<(String, Vec<String>)> = state
        .hub
        .snapshot()
        .map(|list| {
            list.into_iter()
                .filter_map(|s| Some((s.name, routes.get(&s.id)?.clone())))
                .collect()
        })
        .unwrap_or_default();
    let Some(kind) = LinkKind::parse(body.kind.as_deref().unwrap_or("gre")) else {
        return error(StatusCode::BAD_REQUEST, "bad_kind");
    };
    match state.hub.networks.create_network_with(
        &body.name,
        &body.cidr,
        kind,
        body.port.unwrap_or(0),
        body.ipv6,
        &named,
    ) {
        Ok(n) => {
            let how = match n.kind {
                LinkKind::Gre => "GRE".to_owned(),
                LinkKind::Vxlan => format!("VXLAN, UDP {}", n.port),
                LinkKind::Ipip => "IPIP".to_owned(),
                LinkKind::Fou => format!("FOU, UDP {}", n.port),
                LinkKind::Obfs => format!("NeoObfs, UDP {}+", n.port),
                LinkKind::Faketcp => format!("FakeTCP, TCP {}+", n.port),
                LinkKind::Awg => format!("AmneziaWG, UDP {}+", n.port),
            };
            audit(
                &state,
                &format!("session {}", me.id),
                &ip_of(&peer),
                &format!("made network {} ({}, {how})", n.name, n.cidr),
            );
            reply(StatusCode::OK, json!(n))
        }
        Err(e) => net_error(e),
    }
}

/// A network or a link to delete.
#[derive(Deserialize)]
struct NetDeleteBody {
    id: String,
    /// A network: its links go too (without it, a network with links is `in_use`).
    #[serde(default)]
    links: bool,
    /// Delete a link that an offline server's agent reaches the panel through.
    #[serde(default)]
    force: bool,
}

/// Deleting is done in the panel at once; `later` lists the servers that remove the
/// interfaces when they can (offline, or no answer yet).
async fn network_delete(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Json(body): Json<NetDeleteBody>,
) -> Response {
    let me = match authenticate(&state, &headers, true) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let done = if body.links {
        crate::netops::delete_network(&state.hub, &body.id, body.force).await
    } else {
        match state.hub.networks.delete_network(&body.id) {
            Ok(true) => Ok(Vec::new()),
            Ok(false) => Err(anyhow::anyhow!("no_such_network")),
            Err(e) => Err(e),
        }
    };
    match done {
        Ok(later) => {
            audit(
                &state,
                &format!("session {}", me.id),
                &ip_of(&peer),
                if body.links {
                    "deleted a network and its links"
                } else {
                    "deleted a network"
                },
            );
            reply(StatusCode::OK, json!({ "later": later }))
        }
        Err(e) => net_error(e),
    }
}

#[derive(Deserialize)]
struct LinksBody {
    /// The network's id. Empty: the first network of `kind` (GRE when left out), else a new
    /// one, as *Add server* over GRE does (the benchmark's "make a GRE link" asks this way).
    #[serde(default)]
    network: String,
    #[serde(default)]
    kind: Option<String>,
    servers: Vec<String>,
    /// Hub and spoke: this server is linked to each of the others (a full mesh without it).
    hub: Option<String>,
    /// Between the servers' IPv6 addresses (true) or IPv4 ones (false); left out: as the
    /// network's links are.
    #[serde(default)]
    ipv6: Option<bool>,
}

async fn links_create(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Json(body): Json<LinksBody>,
) -> Response {
    let me = match authenticate(&state, &headers, true) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let network = if body.network.trim().is_empty() {
        let Ok(kind) = asked_kind(body.kind.as_deref()) else {
            return error(StatusCode::BAD_REQUEST, "bad_input");
        };
        match state
            .hub
            .network_for_join(None, kind.unwrap_or(LinkKind::Gre))
        {
            Ok(id) => id,
            Err(e) => return net_error(e),
        }
    } else {
        body.network.trim().to_owned()
    };
    match crate::netops::create_links_as(&state.hub, &network, body.servers, body.hub, body.ipv6) {
        Ok(op) => {
            audit(
                &state,
                &format!("session {}", me.id),
                &ip_of(&peer),
                "made network links",
            );
            reply(StatusCode::ACCEPTED, json!({ "op": op }))
        }
        Err(e) => net_error(e),
    }
}

async fn link_delete(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Json(body): Json<NetDeleteBody>,
) -> Response {
    let me = match authenticate(&state, &headers, true) {
        Ok(s) => s,
        Err(r) => return r,
    };
    match crate::netops::delete_link(&state.hub, &body.id, body.force).await {
        Ok(later) => {
            audit(
                &state,
                &format!("session {}", me.id),
                &ip_of(&peer),
                if body.force {
                    "deleted a network link (forced)"
                } else {
                    "deleted a network link"
                },
            );
            reply(StatusCode::OK, json!({ "later": later }))
        }
        Err(e) => net_error(e),
    }
}

/// A link's MTU: `measure` the path between its servers again, or `mtu` (0: the default).
#[derive(Deserialize)]
struct MtuBody {
    id: String,
    #[serde(default)]
    mtu: Option<u32>,
    #[serde(default)]
    measure: bool,
}

async fn link_mtu(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Json(body): Json<MtuBody>,
) -> Response {
    use crate::netops::MtuChoice;
    let me = match authenticate(&state, &headers, true) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let choice = match (body.measure, body.mtu) {
        (true, _) => MtuChoice::Measure,
        (false, None | Some(0)) => MtuChoice::Default,
        (false, Some(m)) => MtuChoice::Set(m),
    };
    match crate::netops::set_link_mtu(&state.hub, &body.id, choice).await {
        Ok(set) => {
            audit(
                &state,
                &format!("session {}", me.id),
                &ip_of(&peer),
                &format!(
                    "set a network link's MTU to {} ({})",
                    set.mtu,
                    if set.how.is_empty() {
                        "default"
                    } else {
                        &set.how
                    }
                ),
            );
            reply(StatusCode::OK, json!(set))
        }
        Err(e) => net_error(e),
    }
}

#[derive(Deserialize)]
struct AddressBody {
    id: String,
    addr: String,
    /// The IPv6 address for links over IPv6 (else the address of IPv4 links).
    #[serde(default)]
    v6: bool,
}

/// A link to move between its servers' IPv4 and IPv6 addresses.
#[derive(Deserialize)]
struct FamilyBody {
    id: String,
    ipv6: bool,
}

async fn link_family(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Json(body): Json<FamilyBody>,
) -> Response {
    let me = match authenticate(&state, &headers, true) {
        Ok(s) => s,
        Err(r) => return r,
    };
    match crate::netops::set_link_family(&state.hub, &body.id, body.ipv6) {
        Ok(op) => {
            audit(
                &state,
                &format!("session {}", me.id),
                &ip_of(&peer),
                &format!(
                    "moved a network link to {}",
                    if body.ipv6 { "IPv6" } else { "IPv4" }
                ),
            );
            reply(StatusCode::ACCEPTED, json!({ "op": op }))
        }
        Err(e) => net_error(e),
    }
}

/// The address other servers reach a server at (private networks need both ends' addresses).
async fn server_address(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Json(body): Json<AddressBody>,
) -> Response {
    let me = match authenticate(&state, &headers, true) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let set = if body.v6 {
        state.hub.set_addr6(&body.id, &body.addr)
    } else {
        state.hub.set_addr(&body.id, &body.addr)
    };
    match set {
        Ok(()) => {
            audit(
                &state,
                &format!("session {}", me.id),
                &ip_of(&peer),
                &format!(
                    "set the {}address of server {}",
                    if body.v6 { "IPv6 " } else { "" },
                    body.id
                ),
            );
            // Links that were waiting for this address can be made now.
            let hub = state.hub.clone();
            tokio::spawn(async move {
                if let Ok(links) = hub.networks.links(None) {
                    for l in links.iter().filter(|l| l.a == body.id || l.b == body.id) {
                        let _ = hub.net_sync(&l.a).await;
                        let _ = hub.net_sync(&l.b).await;
                    }
                }
            });
            reply(StatusCode::OK, json!({}))
        }
        Err(e) => net_error(e),
    }
}

// ---- updating ----

fn update_error(e: anyhow::Error) -> Response {
    let text = format!("{e:#}");
    let code = text.split(':').next().unwrap_or_default();
    match code {
        "not_configured" | "no_update" | "no_systemd" => error(StatusCode::CONFLICT, code),
        "major_needs_confirm" => error(StatusCode::CONFLICT, code),
        "busy" => error(StatusCode::CONFLICT, "busy"),
        _ => internal(e),
    }
}

async fn update_status(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = authenticate(&state, &headers, false) {
        return r;
    }
    reply(StatusCode::OK, state.hub.update_status())
}

async fn update_check(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = authenticate(&state, &headers, true) {
        return r;
    }
    // A failed look is part of the status (the browser shows it), not an error page.
    match state.hub.check_update().await {
        Ok(()) => {}
        Err(e) if format!("{e:#}") == "not_configured" => return update_error(e),
        Err(_) => {}
    }
    reply(StatusCode::OK, state.hub.update_status())
}

#[derive(Deserialize)]
struct UpdateOptions {
    channel: Option<String>,
    auto: Option<bool>,
}

async fn update_settings(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<UpdateOptions>,
) -> Response {
    if let Err(r) = authenticate(&state, &headers, true) {
        return r;
    }
    let channel = match body.channel.as_deref() {
        None => None,
        Some(c) => match crate::update::Channel::parse(c) {
            Some(c) => Some(c),
            None => return error(StatusCode::BAD_REQUEST, "bad_input"),
        },
    };
    match state.hub.set_update_options(channel, body.auto) {
        Ok(()) => reply(StatusCode::OK, state.hub.update_status()),
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
struct ApplyBody {
    #[serde(default)]
    confirm_major: bool,
}

async fn update_apply(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Json(body): Json<ApplyBody>,
) -> Response {
    let me = match authenticate(&state, &headers, true) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let target = state
        .hub
        .update_status()
        .get("latest")
        .and_then(|l| l.get("version"))
        .and_then(|v| v.as_str())
        .unwrap_or("?")
        .to_owned();
    match crate::updater::start(&state.hub, body.confirm_major) {
        Ok(op) => {
            audit(
                &state,
                &format!("session {}", me.id),
                &ip_of(&peer),
                &format!("updated the panel to {target}"),
            );
            reply(StatusCode::ACCEPTED, json!({ "op": op }))
        }
        Err(e) => update_error(e),
    }
}

#[derive(Deserialize)]
struct ServersBody {
    #[serde(default)]
    restart_tunnels: bool,
}

/// Updates the servers whose agent is older than the panel, one at a time.
async fn update_servers(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Json(body): Json<ServersBody>,
) -> Response {
    let me = match authenticate(&state, &headers, true) {
        Ok(s) => s,
        Err(r) => return r,
    };
    match crate::updater::start_servers(&state.hub, body.restart_tunnels) {
        Ok(op) => {
            audit(
                &state,
                &format!("session {}", me.id),
                &ip_of(&peer),
                "updated the other servers",
            );
            reply(StatusCode::ACCEPTED, json!({ "op": op }))
        }
        Err(e) => update_error(e),
    }
}

// ---- Telegram ----

#[derive(Deserialize)]
struct TelegramBody {
    enabled: Option<bool>,
    /// A new bot token. A different one is another bot: the chats of the old one go.
    token: Option<String>,
    #[serde(default)]
    remove_token: bool,
    lang: Option<String>,
    servers: Option<bool>,
    tunnels: Option<bool>,
    server_grace: Option<u32>,
    tunnel_grace: Option<u32>,
    digest_hours: Option<u32>,
    api_base: Option<String>,
    proxy: Option<String>,
    connect_via: Option<String>,
}

async fn telegram_get(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = authenticate(&state, &headers, false) {
        return r;
    }
    let s = crate::telegram::Settings::load(&state.db);
    reply(StatusCode::OK, state.hub.telegram.view(&s, &state.db))
}

async fn telegram_set(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Json(body): Json<TelegramBody>,
) -> Response {
    let me = match authenticate(&state, &headers, true) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let old = crate::telegram::Settings::load(&state.db);
    let mut s = old.clone();
    if body.remove_token {
        s.token.clear();
        s.chats.clear();
        s.enabled = false;
    }
    if let Some(token) = body
        .token
        .map(|t| t.trim().to_owned())
        .filter(|t| !t.is_empty())
    {
        if token != s.token {
            // Another bot: the chats connected to the old one are not its chats. A bot
            // that was just given is turned on (nothing is sent before a chat is connected).
            s.chats.clear();
            s.enabled = true;
        }
        s.token = token;
    }
    if let Some(v) = body.enabled {
        s.enabled = v;
    }
    if let Some(v) = body.lang {
        s.lang = v;
    }
    if let Some(v) = body.servers {
        s.servers = v;
    }
    if let Some(v) = body.tunnels {
        s.tunnels = v;
    }
    if let Some(v) = body.server_grace {
        s.server_grace = v;
    }
    if let Some(v) = body.tunnel_grace {
        s.tunnel_grace = v;
    }
    if let Some(v) = body.digest_hours {
        s.digest_hours = v;
    }
    if let Some(v) = body.api_base {
        s.api_base = v.trim().to_owned();
    }
    if let Some(v) = body.proxy {
        // The page shows the proxy without its password: sending that back keeps it.
        if v != crate::telegram::mask_proxy(&old.proxy) || old.proxy.is_empty() {
            s.proxy = v.trim().to_owned();
        }
    }
    if let Some(v) = body.connect_via {
        s.connect_via = v.trim().to_owned();
    }
    if let Err(code) = crate::telegram::check_new(&s) {
        return error(StatusCode::BAD_REQUEST, code);
    }
    if s.digest_hours != old.digest_hours {
        crate::telegram::reset_digest(&state.db);
    }
    if let Err(e) = s.save(&state.db) {
        return internal(e);
    }
    audit(
        &state,
        &format!("session {}", me.id),
        &ip_of(&peer),
        if s.enabled {
            "changed the Telegram settings (on)"
        } else {
            "changed the Telegram settings (off)"
        },
    );
    reply(StatusCode::OK, state.hub.telegram.view(&s, &state.db))
}

/// A new code for connecting a chat: the chat sends `/start CODE` to the bot.
async fn telegram_pair(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = authenticate(&state, &headers, true) {
        return r;
    }
    let s = crate::telegram::Settings::load(&state.db);
    if s.token.is_empty() {
        return error(StatusCode::BAD_REQUEST, "no_token");
    }
    match state.hub.telegram.new_pair() {
        Ok(_) => reply(StatusCode::OK, state.hub.telegram.view(&s, &state.db)),
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
struct ChatBody {
    id: i64,
}

async fn telegram_remove_chat(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Json(body): Json<ChatBody>,
) -> Response {
    let me = match authenticate(&state, &headers, true) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let mut s = crate::telegram::Settings::load(&state.db);
    s.chats.retain(|c| c.id != body.id);
    if let Err(e) = s.save(&state.db) {
        return internal(e);
    }
    audit(
        &state,
        &format!("session {}", me.id),
        &ip_of(&peer),
        "disconnected a Telegram chat",
    );
    reply(StatusCode::OK, state.hub.telegram.view(&s, &state.db))
}

/// Is the token good and Telegram reachable; a message goes to every connected chat.
async fn telegram_test(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = authenticate(&state, &headers, true) {
        return r;
    }
    match crate::telegram::check(&state.hub).await {
        Ok(bot) => reply(StatusCode::OK, json!({ "ok": true, "bot": bot })),
        // A refusal by Telegram or the network is the answer, not a server error.
        Err(why) => reply(StatusCode::OK, json!({ "ok": false, "error": why })),
    }
}

// ---- usage ----

#[derive(Deserialize)]
struct UsageQuery {
    /// `server`, `server-tunnels` or `tunnel`.
    of: String,
    id: String,
    from: i64,
    to: i64,
    /// `quarter` (15 minutes) or `day`.
    step: Option<String>,
}

/// A subject's usage over a time, in buckets (`crate::usage`).
async fn usage_series(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<UsageQuery>,
) -> Response {
    if let Err(r) = authenticate(&state, &headers, false) {
        return r;
    }
    let daily = match q.step.as_deref() {
        None | Some("quarter") => false,
        Some("day") => true,
        Some(_) => return error(StatusCode::BAD_REQUEST, "bad_input"),
    };
    let Some(of) = crate::usage::Of::parse(&q.of, &q.id) else {
        return error(StatusCode::BAD_REQUEST, "bad_input");
    };
    // At most a year of quarters, or 20 years of days.
    let span = q.to.saturating_sub(q.from);
    let most = if daily {
        20 * 366 * 86_400
    } else {
        366 * 86_400
    };
    if span <= 0 || span > most {
        return error(StatusCode::BAD_REQUEST, "bad_input");
    }
    let usage = &state.hub.usage;
    let totals = match usage.totals(&of, &[]) {
        Ok(t) => t,
        Err(e) => return internal(e),
    };
    match usage.series(&of, q.from, q.to, daily) {
        Ok(rows) => reply(
            StatusCode::OK,
            json!({
                "since": totals.since,
                "all": totals.all,
                "settings": usage.settings(),
                "rows": rows.into_iter().map(|(ts, r)| json!([ts, r])).collect::<Vec<_>>(),
            }),
        ),
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
struct SummaryQuery {
    /// Unix seconds, comma separated (today, this week, this month as the browser counts
    /// them in the panel's calendar).
    marks: Option<String>,
}

/// Every server's and tunnel's totals.
async fn usage_summary(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<SummaryQuery>,
) -> Response {
    if let Err(r) = authenticate(&state, &headers, false) {
        return r;
    }
    let marks: Option<Vec<i64>> = q
        .marks
        .as_deref()
        .filter(|m| !m.is_empty())
        .map_or(Some(Vec::new()), |m| {
            m.split(',').map(|v| v.trim().parse().ok()).collect()
        });
    let Some(marks) = marks.filter(|m| m.len() <= 8) else {
        return error(StatusCode::BAD_REQUEST, "bad_input");
    };
    match state.hub.usage.summary(&marks) {
        Ok(s) => reply(StatusCode::OK, json!(s)),
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
struct UsageResetBody {
    server: Option<String>,
    tunnel: Option<String>,
    /// With `server`: its tunnels too.
    #[serde(default)]
    tunnels: bool,
}

/// Starts counting a server or a tunnel again from now.
async fn usage_reset(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Json(body): Json<UsageResetBody>,
) -> Response {
    let me = match authenticate(&state, &headers, true) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let usage = &state.hub.usage;
    let (result, what) = match (&body.server, &body.tunnel) {
        (Some(id), None) if !id.is_empty() => (
            usage.reset_server(id, body.tunnels),
            if body.tunnels {
                format!("reset the usage of server {id} and its tunnels")
            } else {
                format!("reset the usage of server {id}")
            },
        ),
        (None, Some(name)) if !name.is_empty() => (
            usage.reset_tunnel(name),
            format!("reset the usage of tunnel {name}"),
        ),
        _ => return error(StatusCode::BAD_REQUEST, "bad_input"),
    };
    match result {
        Ok(()) => {
            audit(&state, &format!("session {}", me.id), &ip_of(&peer), &what);
            reply(StatusCode::OK, json!({}))
        }
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
struct QuotaBody {
    server: String,
    /// Bytes; 0 removes the quota.
    limit: u64,
    #[serde(default)]
    count: String,
    #[serde(default)]
    reset_day: u32,
    #[serde(default)]
    warn: u32,
}

/// Sets or removes a server's monthly quota.
async fn usage_quota(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Json(body): Json<QuotaBody>,
) -> Response {
    let me = match authenticate(&state, &headers, true) {
        Ok(s) => s,
        Err(r) => return r,
    };
    if body.server.is_empty() || !state.hub.has_server(&body.server) {
        return error(StatusCode::NOT_FOUND, "no_such_server");
    }
    let quota = crate::usage::Quota {
        limit: body.limit,
        count: body.count,
        reset_day: body.reset_day,
        warn: body.warn,
    };
    let set = (body.limit > 0).then_some(&quota);
    if set.is_some_and(|q| !q.valid()) {
        return error(StatusCode::BAD_REQUEST, "bad_input");
    }
    let usage = &state.hub.usage;
    match usage.set_quota(&body.server, set) {
        Ok(()) => {
            let what = match set {
                Some(q) => format!(
                    "set the quota of server {} to {} bytes",
                    body.server, q.limit
                ),
                None => format!("removed the quota of server {}", body.server),
            };
            audit(&state, &format!("session {}", me.id), &ip_of(&peer), &what);
            match usage.quota(&body.server) {
                Ok(q) => reply(StatusCode::OK, json!({ "quota": q })),
                Err(e) => internal(e),
            }
        }
        Err(e) => internal(e),
    }
}

async fn usage_settings_get(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = authenticate(&state, &headers, false) {
        return r;
    }
    reply(StatusCode::OK, json!(state.hub.usage.settings()))
}

/// The calendar and time zone usage is shown in.
async fn usage_settings_set(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Json(body): Json<crate::usage::Settings>,
) -> Response {
    let me = match authenticate(&state, &headers, true) {
        Ok(s) => s,
        Err(r) => return r,
    };
    if !body.valid() {
        return error(StatusCode::BAD_REQUEST, "bad_input");
    }
    match state.hub.usage.set_settings(body) {
        Ok(()) => {
            audit(
                &state,
                &format!("session {}", me.id),
                &ip_of(&peer),
                &format!(
                    "set usage to the {} calendar at UTC{}{}:{:02}",
                    body.calendar.name(),
                    if body.offset < 0 { "-" } else { "+" },
                    body.offset.abs() / 60,
                    body.offset.abs() % 60
                ),
            );
            reply(StatusCode::OK, json!(body))
        }
        Err(e) => internal(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_side_that_cannot_be_read_says_which_server_and_why() {
        let code = |why: &str| spec_error("fra", why).1;
        assert_eq!(code("that server is not connected"), "offline:fra");
        assert_eq!(code("the agent did not answer in time"), "spec_slow:fra");
        assert_eq!(code("no_such_tunnel"), "spec_missing:fra");
        assert_eq!(
            code("failed to read config file /etc/kariz/a.toml: No such file or directory (os error 2)"),
            "spec_missing:fra"
        );
        assert_eq!(
            code("invalid config file /etc/kariz/a.toml: unknown field `mtu`"),
            "spec_failed:fra:invalid config file /etc/kariz/a.toml: unknown field `mtu`"
        );
    }
}
