use crate::engine::Engine;
use crate::health::check_egress_via_socks;
use crate::util::random_hex;
use axum::{
    extract::{ConnectInfo, Query, State},
    http::{header, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use tokio::sync::watch;

#[derive(Clone)]
pub struct ApiState {
    pub engine: Arc<Engine>,
    pub sessions: Arc<Mutex<HashMap<String, f64>>>,
}

pub fn build_router(engine: Arc<Engine>) -> Router {
    let st = ApiState {
        engine,
        sessions: Arc::new(Mutex::new(HashMap::new())),
    };
    let api_routes = Router::new()
        .route("/api/summary", get(h_summary))
        .route("/api/gateway_status", get(h_summary))
        .route("/api/check", get(h_check).post(h_check))
        .route("/api/nodes", get(h_nodes))
        .route("/api/refresh_nodes", post(h_refresh_nodes))
        .route("/api/connect", post(h_connect))
        .route("/api/disconnect", post(h_disconnect))
        .route("/api/test_node", post(h_test_node))
        .route("/api/test_nodes", post(h_test_nodes))
        .route("/api/test_proxy", post(h_test_proxy))
        .route("/api/toggle_favorite", post(h_toggle_favorite))
        .route("/api/update_routing", post(h_update_routing))
        .route("/api/update_settings", post(h_update_settings))
        .route("/api/update_credentials", post(h_update_credentials))
        .route("/api/logout", post(h_logout))
        .route("/api/logs", get(h_logs))
        .route("/api/logs/clear", post(h_clear_logs))
        .route("/api/network", get(h_network))
        .route("/api/selfcheck", get(h_selfcheck).post(h_selfcheck))
        .route("/api/doctor", get(h_selfcheck))
        .route("/api/exit_slots", get(h_exit_slots))
        .route("/api/exit_slots/3xui", get(h_exit_slots_3xui))
        .route("/api/update_exit_slots", post(h_update_exit_slots))
        .route("/api/set_slot_country", post(h_set_slot_country))
        .route("/api/set_slot_isp", post(h_set_slot_isp))
        .route("/api/set_slot_ip_type", post(h_set_slot_ip_type))
        .route("/api/switch_exit_slot", post(h_switch_exit_slot))
        .route("/api/add_slot", post(h_add_slot))
        .route("/api/stop_slot", post(h_stop_slot))
        .route("/api/start_slot", post(h_start_slot))
        .route("/api/delete_slot", post(h_delete_slot))
        .route("/api/assign_slot_node", post(h_assign_slot_node))
        .route("/api/add_slot_with_node", post(h_add_slot_with_node));

    let protected = api_routes.route_layer(middleware::from_fn_with_state(st.clone(), auth_mw));

    Router::new()
        .route("/", get(h_index))
        .route("/index.html", get(h_index))
        .route("/favicon.ico", get(h_favicon))
        .route("/api/login", post(h_login))
        .merge(protected)
        .fallback(h_not_found)
        .with_state(st)
}

pub async fn serve_api_on_listener(
    engine: Arc<Engine>,
    listener: TcpListener,
    mut shutdown: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let app = build_router(engine);
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        while !*shutdown.borrow() {
            if shutdown.changed().await.is_err() {
                break;
            }
        }
    })
    .await?;
    Ok(())
}

async fn h_index() -> Html<&'static str> {
    Html(include_str!("../web/index.html"))
}

async fn h_favicon() -> impl IntoResponse {
    StatusCode::NO_CONTENT
}

async fn h_not_found() -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(json!({"ok": false, "error": "not found"})),
    )
        .into_response()
}

fn cookie_token(headers: &axum::http::HeaderMap) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        if let Some((k, v)) = part.trim().split_once('=') {
            if k == "aimili_session" {
                return Some(v.to_string());
            }
        }
    }
    None
}

pub fn is_loopback_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => v4.is_loopback(),
        std::net::IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6
                    .to_ipv4_mapped()
                    .map(|v4| v4.is_loopback())
                    .unwrap_or(false)
        }
    }
}

async fn auth_mw(State(st): State<ApiState>, req: axum::extract::Request, next: Next) -> Response {
    let token_ok = req
        .headers()
        .get("x-aimili-token")
        .and_then(|v| v.to_str().ok())
        .map(|t| crate::util::constant_time_eq(t.as_bytes(), st.engine.cli_token.as_bytes()))
        .unwrap_or(false);
    if token_ok {
        return next.run(req).await;
    }
    let s = st.engine.get_settings().await;
    let client_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip());
    if s.ui.trust_loopback && client_ip.map(is_loopback_ip).unwrap_or(false) {
        return next.run(req).await;
    }
    if let Some(tok) = cookie_token(req.headers()) {
        let now = crate::models::now_ts();
        let valid = {
            let mut sessions = st.sessions.lock().unwrap();
            sessions.retain(|_, exp| *exp > now);
            sessions.get(&tok).map(|exp| *exp > now).unwrap_or(false)
        };
        if valid {
            return next.run(req).await;
        }
    }
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({"ok": false, "error": "需要登录", "auth_required": true})),
    )
        .into_response()
}

fn biz_result(res: anyhow::Result<Value>) -> Response {
    match res {
        Ok(v) => Json(v).into_response(),
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})).into_response(),
    }
}

async fn h_login(State(st): State<ApiState>, Json(body): Json<Value>) -> Response {
    let username = body.get("username").and_then(|v| v.as_str()).unwrap_or("");
    let password = body.get("password").and_then(|v| v.as_str()).unwrap_or("");
    let s = st.engine.get_settings().await;
    if username != s.ui.username || !s.verify_password(password) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"ok": false, "error": "用户名或密码错误"})),
        )
            .into_response();
    }
    let token = random_hex(32);
    let exp = crate::models::now_ts() + s.ui.session_ttl_secs as f64;
    st.sessions.lock().unwrap().insert(token.clone(), exp);
    let cookie = format!(
        "aimili_session={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}",
        s.ui.session_ttl_secs
    );
    let mut headers = axum::http::HeaderMap::new();
    if let Ok(hv) = HeaderValue::from_str(&cookie) {
        headers.insert(header::SET_COOKIE, hv);
    }
    if !s.ui.initial_password_file.is_empty() {
        let _ = std::fs::remove_file(&s.ui.initial_password_file);
    }
    let default_pw_file = st.engine.paths.data_dir.join("initial_admin_password.txt");
    let _ = std::fs::remove_file(default_pw_file);
    (headers, Json(json!({"ok": true}))).into_response()
}

async fn h_logout(State(st): State<ApiState>, headers: axum::http::HeaderMap) -> Response {
    if let Some(tok) = cookie_token(&headers) {
        st.sessions.lock().unwrap().remove(&tok);
    }
    let mut out_headers = axum::http::HeaderMap::new();
    out_headers.insert(
        header::SET_COOKIE,
        HeaderValue::from_static("aimili_session=; Path=/; Max-Age=0"),
    );
    (out_headers, Json(json!({"ok": true}))).into_response()
}

async fn h_update_credentials(State(st): State<ApiState>, Json(body): Json<Value>) -> Response {
    let old_pw = body
        .get("old_password")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let new_pw = body
        .get("password")
        .or_else(|| body.get("new_password"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let new_user = body.get("username").and_then(|v| v.as_str());
    let s = st.engine.get_settings().await;
    if !old_pw.is_empty() && !s.verify_password(old_pw) {
        return Json(json!({"ok": false, "error": "原密码不正确"})).into_response();
    }
    if new_pw.len() < 6 {
        return Json(json!({"ok": false, "error": "新密码长度至少 6 位"})).into_response();
    }
    let res = st
        .engine
        .update_settings(|cfg| {
            cfg.set_credentials(new_user, new_pw);
            cfg.ui.initial_password_file.clear();
        })
        .await;
    match res {
        Ok(_) => {
            let pw_file = st.engine.paths.data_dir.join("initial_admin_password.txt");
            let _ = std::fs::remove_file(pw_file);
            st.sessions.lock().unwrap().clear();
            Json(json!({"ok": true, "message": "账号密码已更新，请重新登录"})).into_response()
        }
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})).into_response(),
    }
}

async fn h_summary(State(st): State<ApiState>) -> Json<Value> {
    Json(st.engine.summary_json().await)
}

async fn h_check() -> Json<Value> {
    Json(json!({"ok": true, "service": "aimili-rs"}))
}

async fn h_nodes(
    State(st): State<ApiState>,
    Query(q): Query<HashMap<String, String>>,
) -> Json<Value> {
    let mut nodes = st.engine.nodes.read().await.clone();
    if let Some(c) = q.get("country").filter(|s| !s.trim().is_empty()) {
        let c_up = c.trim().to_ascii_uppercase();
        nodes.retain(|n| n.country_short.to_uppercase() == c_up || n.country.contains(c));
    }
    if let Some(t) = q.get("ip_type").filter(|s| !s.trim().is_empty()) {
        match t.as_str() {
            "residential" => nodes.retain(|n| n.ip_type == "residential" || n.ip_type == "mobile"),
            "hosting" => nodes.retain(|n| n.ip_type == "hosting"),
            _ => {}
        }
    }
    if let Some(p) = q.get("proto").filter(|s| !s.trim().is_empty()) {
        let is_tcp = p.contains("tcp");
        nodes.retain(|n| {
            if is_tcp {
                n.transport_is_tcp()
            } else {
                !n.transport_is_tcp()
            }
        });
    }
    if let Some(st_f) = q.get("status").filter(|s| !s.trim().is_empty()) {
        if st_f == "available" {
            nodes.retain(|n| n.probe_status == "available");
        }
    }
    let total_filtered = nodes.len();
    let limit = q
        .get("limit")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(500)
        .min(2000);
    nodes.truncate(limit);
    Json(json!({"ok": true, "nodes": nodes, "total": total_filtered}))
}

async fn h_refresh_nodes(State(st): State<ApiState>) -> Response {
    match st.engine.refresh_nodes().await {
        Ok(msg) => Json(json!({"ok": true, "message": msg})).into_response(),
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})).into_response(),
    }
}

async fn h_connect(State(st): State<ApiState>, body: Option<Json<Value>>) -> Response {
    let v = body.map(|b| b.0).unwrap_or_else(|| json!({}));
    let node_id = v
        .get("node_id")
        .or_else(|| v.get("id"))
        .and_then(|x| x.as_str())
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty());
    biz_result(st.engine.connect_main(node_id, false).await)
}

async fn h_disconnect(State(st): State<ApiState>) -> Response {
    biz_result(st.engine.disconnect_main().await)
}

async fn h_test_node(State(st): State<ApiState>, Json(body): Json<Value>) -> Response {
    let id = body
        .get("id")
        .or_else(|| body.get("node_id"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if id.is_empty() {
        return Json(json!({"ok": false, "error": "缺少 node_id"})).into_response();
    }
    let eng = st.engine.clone();
    tokio::spawn(async move {
        let _ = eng.probe_nodes_public(vec![id], 1).await;
    });
    Json(json!({"ok": true, "message": "已开始后台检测该节点"})).into_response()
}

async fn h_test_nodes(State(st): State<ApiState>, body: Option<Json<Value>>) -> Response {
    let v = body.map(|b| b.0).unwrap_or_else(|| json!({}));
    let ids: Vec<String> = v
        .get("ids")
        .and_then(|x| x.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    let limit = v.get("limit").and_then(|x| x.as_u64()).unwrap_or(20) as usize;
    let eng = st.engine.clone();
    tokio::spawn(async move {
        let _ = eng.probe_nodes_public(ids, limit.clamp(1, 200)).await;
    });
    Json(json!({"ok": true, "message": "已开始批量后台检测"})).into_response()
}

async fn h_test_proxy(State(st): State<ApiState>, body: Option<Json<Value>>) -> Response {
    let v = body.map(|b| b.0).unwrap_or_else(|| json!({}));
    let s = st.engine.get_settings().await;
    let port = v
        .get("port")
        .and_then(|x| x.as_u64())
        .map(|p| p as u16)
        .unwrap_or(s.proxy.main_port);
    let eg = check_egress_via_socks(port, s.proxy.auth_pair().as_ref(), 8).await;
    Json(json!({"ok": eg.ok, "exit_ip": eg.exit_ip, "message": eg.message, "port": port}))
        .into_response()
}

async fn h_toggle_favorite(State(st): State<ApiState>, Json(body): Json<Value>) -> Response {
    let id = body
        .get("node_id")
        .or_else(|| body.get("id"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let fav = body
        .get("favorite")
        .or_else(|| body.get("fav"))
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    biz_result(st.engine.toggle_favorite(id, fav).await)
}

async fn h_update_routing(State(st): State<ApiState>, Json(body): Json<Value>) -> Response {
    biz_result(st.engine.update_routing(&body).await)
}

async fn h_update_settings(State(st): State<ApiState>, Json(body): Json<Value>) -> Response {
    biz_result(st.engine.update_general_settings(&body).await)
}

async fn h_logs(
    State(st): State<ApiState>,
    Query(q): Query<HashMap<String, String>>,
) -> Json<Value> {
    let limit = q
        .get("limit")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(200)
        .min(1000);
    Json(json!({"ok": true, "logs": st.engine.recent_logs(limit)}))
}

async fn h_clear_logs(State(st): State<ApiState>) -> Json<Value> {
    st.engine.clear_logs();
    Json(json!({"ok": true, "message": "日志已清空"}))
}

async fn h_network(State(st): State<ApiState>) -> Json<Value> {
    Json(st.engine.outer.info_json().await)
}

async fn h_selfcheck(State(st): State<ApiState>) -> Json<Value> {
    Json(st.engine.selfcheck_json().await)
}

async fn h_exit_slots(State(st): State<ApiState>) -> Json<Value> {
    Json(st.engine.list_slots_json().await)
}

async fn h_exit_slots_3xui(State(st): State<ApiState>) -> Json<Value> {
    Json(st.engine.build_3xui_outbounds().await)
}

async fn h_update_exit_slots(State(st): State<ApiState>, Json(body): Json<Value>) -> Response {
    biz_result(st.engine.update_exit_slots_global(&body).await)
}

fn slot_and_str(body: &Value, field: &str) -> (u32, String) {
    let slot = body
        .get("slot")
        .and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        })
        .unwrap_or(0) as u32;
    let val = if field.is_empty() {
        String::new()
    } else {
        body.get(field)
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    };
    (slot, val)
}

async fn h_set_slot_country(State(st): State<ApiState>, Json(body): Json<Value>) -> Response {
    let (slot, val) = slot_and_str(&body, "country");
    biz_result(st.engine.set_slot_filter_field(slot, "country", &val).await)
}

async fn h_set_slot_isp(State(st): State<ApiState>, Json(body): Json<Value>) -> Response {
    let (slot, val) = slot_and_str(&body, "isp");
    biz_result(st.engine.set_slot_filter_field(slot, "isp", &val).await)
}

async fn h_set_slot_ip_type(State(st): State<ApiState>, Json(body): Json<Value>) -> Response {
    let (slot, val) = slot_and_str(&body, "ip_type");
    biz_result(st.engine.set_slot_filter_field(slot, "ip_type", &val).await)
}

async fn h_switch_exit_slot(State(st): State<ApiState>, Json(body): Json<Value>) -> Response {
    let (slot, _) = slot_and_str(&body, "");
    biz_result(st.engine.switch_exit_slot(slot).await)
}

async fn h_add_slot(State(st): State<ApiState>) -> Response {
    biz_result(st.engine.add_one_slot().await)
}

async fn h_stop_slot(State(st): State<ApiState>, Json(body): Json<Value>) -> Response {
    let (slot, _) = slot_and_str(&body, "");
    biz_result(st.engine.stop_slot(slot).await)
}

async fn h_start_slot(State(st): State<ApiState>, Json(body): Json<Value>) -> Response {
    let (slot, _) = slot_and_str(&body, "");
    biz_result(st.engine.start_slot(slot).await)
}

async fn h_delete_slot(State(st): State<ApiState>, Json(body): Json<Value>) -> Response {
    let (slot, _) = slot_and_str(&body, "");
    biz_result(st.engine.delete_slot(slot).await)
}

async fn h_assign_slot_node(State(st): State<ApiState>, Json(body): Json<Value>) -> Response {
    let (slot, _) = slot_and_str(&body, "");
    let nid = body.get("node_id").and_then(|v| v.as_str()).unwrap_or("");
    biz_result(st.engine.assign_node_to_slot(slot, nid, false).await)
}

async fn h_add_slot_with_node(State(st): State<ApiState>, Json(body): Json<Value>) -> Response {
    let nid = body.get("node_id").and_then(|v| v.as_str()).unwrap_or("");
    biz_result(st.engine.add_slot_with_node(nid).await)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn loopback_check_handles_ipv4_mapped_ipv6() {
        assert!(is_loopback_ip("127.0.0.1".parse().unwrap()));
        assert!(is_loopback_ip("::1".parse().unwrap()));
        assert!(is_loopback_ip("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!is_loopback_ip("::ffff:8.8.8.8".parse().unwrap()));
        assert!(!is_loopback_ip("2001:db8::1".parse().unwrap()));
    }
}
