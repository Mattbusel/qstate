//! Public REST API (`/api/v1`, port 8080 by default) and the coordinator's internal API.
//!
//! Every route is registered through [`Routes`], which records `(method, path)` as it builds the
//! axum router, so [`route_list`] is exactly what is served. A test checks that list against
//! `docs/api/openapi.yaml` in both directions. Responses carry public data only.
//!
//! `/` serves the live dashboard (`web/dashboard/`: `index.html`, `app.js`, `style.css`), embedded
//! at compile time with `include_str!`: no build step, no external assets, a strict
//! Content-Security-Policy (same-origin scripts, styles and connections only). It reads the same
//! public API as every other client and never receives secret material.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Query, State};
use axum::handler::Handler;
use axum::http::{Method, StatusCode, Uri, header};
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{IntoResponse, Json, Response};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio_stream::StreamExt;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::wrappers::errors::BroadcastStreamRecvError;

use crate::config::Capability;
use crate::coordinator::{ApiError, Coordinator, NOTICE, TxSpec};
use crate::evaljobs::{RunReq, scenario_from_lab};
use crate::events::{Event, RING};
use crate::wire::{ErrorBody, RegisterReq};
use crate::workload::{self, StartReq};

/// The OpenAPI 3.1 description served at `/api/v1/openapi.yaml`.
pub const OPENAPI_YAML: &str = include_str!("../../../docs/api/openapi.yaml");

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(ErrorBody { error: self.message })).into_response()
    }
}

type C = State<Arc<Coordinator>>;
type ApiResult<T> = Result<Json<T>, ApiError>;

/// Router builder that records every `(method, path)` it registers.
pub struct Routes<S> {
    router: Router<S>,
    list: Vec<(&'static str, &'static str)>,
}

impl<S: Clone + Send + Sync + 'static> Routes<S> {
    fn new() -> Self {
        Routes { router: Router::new(), list: Vec::new() }
    }
    fn get<H: Handler<T, S>, T: 'static>(mut self, path: &'static str, h: H) -> Self {
        self.list.push(("GET", path));
        self.router = self.router.route(path, axum::routing::get(h));
        self
    }
    fn post<H: Handler<T, S>, T: 'static>(mut self, path: &'static str, h: H) -> Self {
        self.list.push(("POST", path));
        self.router = self.router.route(path, axum::routing::post(h));
        self
    }
    fn put<H: Handler<T, S>, T: 'static>(mut self, path: &'static str, h: H) -> Self {
        self.list.push(("PUT", path));
        self.router = self.router.route(path, axum::routing::put(h));
        self
    }
}

fn public_routes() -> Routes<Arc<Coordinator>> {
    Routes::new()
        .get("/", dashboard_page)
        .get("/dashboard/app.js", dashboard_script)
        .get("/dashboard/style.css", dashboard_style)
        .get("/api/v1/health", health)
        .get("/api/v1/openapi.yaml", openapi)
        .get("/api/v1/config", config_get)
        .put("/api/v1/config", config_put)
        .get("/api/v1/network", network)
        .post("/api/v1/network/reset", network_reset)
        .get("/api/v1/nodes", nodes)
        .get("/api/v1/nodes/{id}", node)
        .post("/api/v1/nodes/{id}/crash", node_crash)
        .post("/api/v1/nodes/{id}/recover", node_recover)
        .post("/api/v1/nodes/{id}/compromise", node_compromise)
        .get("/api/v1/epochs", epochs)
        .post("/api/v1/epochs/refresh", epochs_refresh)
        .post("/api/v1/epochs/rotate", epochs_rotate)
        .get("/api/v1/transactions", transactions)
        .post("/api/v1/transactions", transaction_submit)
        .get("/api/v1/workload", workload_status)
        .post("/api/v1/workload/start", workload_start)
        .post("/api/v1/workload/stop", workload_stop)
        .post("/api/v1/workload/upload", workload_upload)
        .get("/api/v1/ledger", ledger)
        .get("/api/v1/adversary", adversary)
        .post("/api/v1/adversary/reset", adversary_reset)
        .get("/api/v1/metrics", metrics)
        .get("/api/v1/metrics/samples", metrics_samples)
        .get("/api/v1/events", events)
        .post("/api/v1/sim/run", sim_run)
        .post("/api/v1/bench/run", bench_run)
        .get("/api/v1/reports", reports)
        .get("/api/v1/reports/{file}", report_file)
        .post("/api/v1/reports/{file}/cancel", report_cancel)
}

/// Every `(METHOD, path)` the public router serves (path templates as in OpenAPI, `{param}`).
pub fn route_list() -> Vec<(&'static str, &'static str)> {
    public_routes().list
}

/// The public router.
pub fn router(c: Arc<Coordinator>) -> Router {
    let policy = Arc::new(RequestPolicy::from_env());
    public_routes()
        .router
        .fallback(fallback)
        .layer(DefaultBodyLimit::max(32 << 20))
        .layer(axum::middleware::from_fn_with_state(policy, request_guard))
        .with_state(c)
}

/// Host names the public API answers to by default (`QSTATE_ALLOWED_HOSTS` adds more; `*` turns
/// the check off).
pub const DEFAULT_ALLOWED_HOSTS: [&str; 4] = ["localhost", "127.0.0.1", "[::1]", "::1"];

/// Browser-facing protections of the public API (it has no authentication; see the "Lab network"
/// section of docs/THREAT_MODEL.md):
/// * DNS rebinding: the `Host` header must name an allowed host (`localhost`, `127.0.0.1`, `[::1]`
///   and the names in `QSTATE_ALLOWED_HOSTS`, comma separated; `*` allows any);
/// * cross-site requests: a state-changing request (POST, PUT, PATCH, DELETE) is refused if its
///   `Origin` is not the API's own origin, if `Sec-Fetch-Site` says another site, or if it uses a
///   content type a cross-site form or `no-cors` fetch can send without a CORS preflight
///   (`text/plain`, `application/x-www-form-urlencoded`, `multipart/form-data`).
///
/// Non-browser clients (the CLI, scripts, tests) send none of these headers and are unaffected.
#[derive(Debug, Clone)]
pub struct RequestPolicy {
    allowed_hosts: Option<Vec<String>>,
}

impl RequestPolicy {
    /// Default hosts plus `QSTATE_ALLOWED_HOSTS`.
    pub fn from_env() -> Self {
        Self::with_extra(std::env::var("QSTATE_ALLOWED_HOSTS").ok().as_deref())
    }

    /// Default hosts plus `extra` (comma separated; `*` = any host).
    pub fn with_extra(extra: Option<&str>) -> Self {
        let mut hosts: Vec<String> = DEFAULT_ALLOWED_HOSTS.iter().map(|h| h.to_string()).collect();
        for h in extra.unwrap_or("").split(',').map(str::trim).filter(|h| !h.is_empty()) {
            if h == "*" {
                return RequestPolicy { allowed_hosts: None };
            }
            hosts.push(h.to_ascii_lowercase());
        }
        RequestPolicy { allowed_hosts: Some(hosts) }
    }

    /// Is `host` (a `Host` header value, with or without port) allowed?
    pub fn host_allowed(&self, host: &str) -> bool {
        let Some(list) = &self.allowed_hosts else { return true };
        let name = strip_port(host).to_ascii_lowercase();
        list.contains(&name)
    }
}

/// `example:8080` -> `example`, `[::1]:8080` -> `[::1]`, `::1` -> `::1`.
fn strip_port(host: &str) -> &str {
    if host.starts_with('[') {
        return host.find(']').map_or(host, |i| &host[..=i]);
    }
    match host.rsplit_once(':') {
        Some((name, port)) if !name.contains(':') && port.chars().all(|c| c.is_ascii_digit()) => name,
        _ => host,
    }
}

async fn request_guard(
    State(policy): State<Arc<RequestPolicy>>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let h = req.headers();
    let host = h.get(header::HOST).and_then(|v| v.to_str().ok()).map(str::to_string);
    if let Some(host) = &host
        && !policy.host_allowed(host)
    {
        return ApiError {
            status: StatusCode::FORBIDDEN,
            message: format!("host {host:?} is not allowed (QSTATE_ALLOWED_HOSTS adds names)"),
        }
        .into_response();
    }
    let mutating = matches!(*req.method(), Method::POST | Method::PUT | Method::PATCH | Method::DELETE);
    if mutating {
        let refuse = |m: &str| ApiError { status: StatusCode::FORBIDDEN, message: m.to_string() }.into_response();
        if let Some(site) = h.get("sec-fetch-site").and_then(|v| v.to_str().ok())
            && !matches!(site, "same-origin" | "none")
        {
            return refuse("cross-site request refused (state-changing requests must come from this origin)");
        }
        if let Some(origin) = h.get(header::ORIGIN) {
            let o = origin.to_str().unwrap_or("");
            let authority = o.split_once("://").map(|(_, a)| a.trim_end_matches('/')).unwrap_or("");
            let same = host.as_deref().is_some_and(|hh| !authority.is_empty() && authority.eq_ignore_ascii_case(hh));
            if !same {
                return refuse("cross-origin request refused (state-changing requests must come from this origin)");
            }
        }
        if let Some(ct) = h.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()) {
            let mime = ct.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
            if matches!(mime.as_str(), "text/plain" | "application/x-www-form-urlencoded" | "multipart/form-data") {
                return ApiError {
                    status: StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    message: format!(
                        "content type {mime} is refused on state-changing requests (send application/json, or application/x-ndjson for workload uploads)"
                    ),
                }
                .into_response();
            }
        }
    }
    next.run(req).await
}

/// The coordinator's internal router (node registration and health; port 9000, never published).
pub fn internal_router(c: Arc<Coordinator>) -> Router {
    Router::new()
        .route("/internal/v1/register", axum::routing::post(register))
        .route("/internal/v1/health", axum::routing::get(internal_health))
        .with_state(c)
}

async fn fallback(method: Method, uri: Uri) -> ApiError {
    ApiError::not_found(format!("no such route: {method} {}", uri.path()))
}

async fn register(
    State(c): C,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    body: Bytes,
) -> ApiResult<crate::wire::RegisterResp> {
    let req: RegisterReq = serde_json::from_slice(&body).map_err(|e| ApiError::bad(e.to_string()))?;
    let url = match req.advertise {
        Some(a) if !a.is_empty() => a.trim_end_matches('/').to_string(),
        _ => format!("http://{}", SocketAddr::new(peer.ip(), req.listen_port)),
    };
    Ok(Json(c.register(url)))
}

async fn internal_health(State(c): C) -> Json<Value> {
    Json(json!({ "ok": true, "phase": c.status().phase }))
}

fn run_req(body: &Bytes) -> Result<RunReq, ApiError> {
    serde_json::from_value(json_body(body)?).map_err(|e| ApiError::bad(e.to_string()))
}

async fn start_run(c: Arc<Coordinator>, kind: String, req: RunReq) -> Result<Response, ApiError> {
    let base = scenario_from_lab(&c.config());
    let job = tokio::task::spawn_blocking(move || c.eval_jobs().start(&kind, base, &req))
        .await
        .map_err(|e| ApiError::internal(e.to_string()))??;
    let body = json!({
        "job": job,
        "label": crate::adversary::SIMULATED_LABEL,
        "notice": NOTICE,
        "poll": "/api/v1/reports",
    });
    Ok((StatusCode::ACCEPTED, Json(body)).into_response())
}

/// Start the security suite (`qstate-eval security`) on the live network's shape.
async fn sim_run(State(c): C, body: Bytes) -> Result<Response, ApiError> {
    let req = run_req(&body)?;
    match req.kind.as_deref() {
        None | Some("security") => start_run(c, "security".into(), req).await,
        Some(k) => Err(ApiError::bad(format!("sim/run runs the security suite; use bench/run for kind {k:?}"))),
    }
}

/// Start a performance run: `bench` (default), `network`, `tradeoff` or `all`.
async fn bench_run(State(c): C, body: Bytes) -> Result<Response, ApiError> {
    let req = run_req(&body)?;
    let kind = req.kind.clone().unwrap_or_else(|| "bench".into());
    if !["bench", "network", "tradeoff", "all"].contains(&kind.as_str()) {
        return Err(ApiError::bad(format!("kind must be bench, network, tradeoff or all, not {kind:?}")));
    }
    if !req.only.is_empty() && kind != "all" {
        return Err(ApiError::bad("`only` selects security checks; it applies to kind all (and to sim/run)"));
    }
    start_run(c, kind, req).await
}

async fn reports(State(c): C) -> Result<Json<Value>, ApiError> {
    tokio::task::spawn_blocking(move || Json(c.eval_jobs().view())).await.map_err(|e| ApiError::internal(e.to_string()))
}

#[derive(Deserialize)]
struct TableQuery {
    table: Option<String>,
}

async fn report_file(State(c): C, Path(file): Path<String>, Query(q): Query<TableQuery>) -> Result<Response, ApiError> {
    let f = file.clone();
    let (ctype, bytes) = tokio::task::spawn_blocking(move || c.eval_jobs().file(&f, q.table.as_deref()))
        .await
        .map_err(|e| ApiError::internal(e.to_string()))??;
    let disposition = if ctype.starts_with("text/html") {
        "inline".to_string()
    } else {
        format!("attachment; filename=\"{}\"", file.replace('"', ""))
    };
    Ok(([(header::CONTENT_TYPE, ctype.to_string()), (header::CONTENT_DISPOSITION, disposition)], bytes).into_response())
}

/// Stop a running evaluation job (`{file}` = its run id).
async fn report_cancel(State(c): C, Path(file): Path<String>) -> ApiResult<Value> {
    let job = tokio::task::spawn_blocking(move || c.eval_jobs().cancel(&file))
        .await
        .map_err(|e| ApiError::internal(e.to_string()))??;
    Ok(Json(serde_json::to_value(job).unwrap_or(Value::Null)))
}

/// The dashboard page (`web/dashboard/index.html`).
pub const DASHBOARD_HTML: &str = include_str!("../../../web/dashboard/index.html");
/// The dashboard script (`web/dashboard/app.js`): plain JavaScript, no build step.
pub const DASHBOARD_JS: &str = include_str!("../../../web/dashboard/app.js");
/// The dashboard stylesheet (`web/dashboard/style.css`).
pub const DASHBOARD_CSS: &str = include_str!("../../../web/dashboard/style.css");

/// Content-Security-Policy of the dashboard: only same-origin scripts, styles and connections (the
/// REST API and the SSE stream), no inline script or style, no framing. `data:` images cover the
/// empty favicon.
pub const DASHBOARD_CSP: &str = concat!(
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; ",
    "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
);

fn static_asset(content_type: &'static str, body: &'static str) -> Response {
    (
        [
            (header::CONTENT_TYPE, content_type),
            // Assets are compiled into the binary: revalidate so an upgraded binary is picked up.
            (header::CACHE_CONTROL, "no-cache"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::REFERRER_POLICY, "no-referrer"),
            (header::CONTENT_SECURITY_POLICY, DASHBOARD_CSP),
        ],
        body,
    )
        .into_response()
}

async fn dashboard_page() -> Response {
    static_asset("text/html; charset=utf-8", DASHBOARD_HTML)
}

async fn dashboard_script() -> Response {
    static_asset("text/javascript; charset=utf-8", DASHBOARD_JS)
}

async fn dashboard_style() -> Response {
    static_asset("text/css; charset=utf-8", DASHBOARD_CSS)
}

async fn health(State(c): C) -> Json<Value> {
    let s = c.status();
    Json(json!({ "ok": true, "phase": s.phase, "mode": s.mode, "notice": NOTICE }))
}

async fn openapi() -> Response {
    ([(header::CONTENT_TYPE, "application/yaml")], OPENAPI_YAML).into_response()
}

async fn config_get(State(c): C) -> Json<Value> {
    Json(serde_json::to_value(c.config()).unwrap_or(Value::Null))
}

fn json_body(body: &Bytes) -> Result<Value, ApiError> {
    if body.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(json!({}));
    }
    let v: Value = serde_json::from_slice(body).map_err(|e| ApiError::bad(format!("invalid JSON: {e}")))?;
    if !v.is_object() {
        return Err(ApiError::bad("body must be a JSON object"));
    }
    Ok(v)
}

async fn config_put(State(c): C, body: Bytes) -> ApiResult<Value> {
    let cfg = c.update_config(json_body(&body)?).await?;
    Ok(Json(serde_json::to_value(cfg).unwrap_or(Value::Null)))
}

async fn network(State(c): C) -> Json<Value> {
    Json(serde_json::to_value(c.status()).unwrap_or(Value::Null))
}

/// Shorthand keys accepted at the top level of a reset body (moved under `network`).
const NETWORK_SHORTHAND: [&str; 8] = [
    "nodes",
    "threshold",
    "suite",
    "refresh_interval_ms",
    "rotation_every_refreshes",
    "chain_id",
    "sign_fanout",
    "initial_balance",
];

async fn network_reset(State(c): C, body: Bytes) -> ApiResult<Value> {
    let mut v = json_body(&body)?;
    let obj = v.as_object_mut().expect("object");
    let mut net = serde_json::Map::new();
    for k in NETWORK_SHORTHAND {
        if let Some(x) = obj.remove(k) {
            net.insert(k.to_string(), x);
        }
    }
    if !net.is_empty() {
        let entry = obj.entry("network").or_insert_with(|| json!({}));
        if let Some(n) = entry.as_object_mut() {
            n.extend(net);
        }
    }
    let view = c.reset(v).await?;
    Ok(Json(serde_json::to_value(view).unwrap_or(Value::Null)))
}

async fn nodes(State(c): C) -> Json<Value> {
    Json(serde_json::to_value(c.nodes()).unwrap_or(Value::Null))
}

fn node_id(s: &str) -> Result<u8, ApiError> {
    s.parse::<u8>().ok().filter(|&n| n > 0).ok_or_else(|| ApiError::bad(format!("invalid node id {s:?} (1..=255)")))
}

async fn node(State(c): C, Path(id): Path<String>) -> ApiResult<Value> {
    Ok(Json(c.node(node_id(&id)?).await?))
}

async fn node_crash(State(c): C, Path(id): Path<String>) -> ApiResult<Value> {
    Ok(Json(c.crash(node_id(&id)?).await?))
}

async fn node_recover(State(c): C, Path(id): Path<String>) -> ApiResult<Value> {
    Ok(Json(c.recover(node_id(&id)?).await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CompromiseBody {
    #[serde(default)]
    capabilities: Option<Vec<Capability>>,
}

async fn node_compromise(State(c): C, Path(id): Path<String>, body: Bytes) -> ApiResult<Value> {
    let b: CompromiseBody = serde_json::from_value(json_body(&body)?).map_err(|e| ApiError::bad(e.to_string()))?;
    Ok(Json(c.compromise(node_id(&id)?, b.capabilities).await?))
}

#[derive(Deserialize)]
struct LimitQuery {
    limit: Option<usize>,
}

async fn epochs(State(c): C, Query(q): Query<LimitQuery>) -> Json<Value> {
    Json(c.epochs(q.limit.unwrap_or(100)))
}

async fn epochs_refresh(State(c): C) -> ApiResult<Value> {
    Ok(Json(c.refresh("api").await?))
}

async fn epochs_rotate(State(c): C) -> ApiResult<Value> {
    Ok(Json(c.rotate("api").await?))
}

async fn transactions(State(c): C, Query(q): Query<LimitQuery>) -> Json<Value> {
    Json(serde_json::to_value(c.transactions(q.limit.unwrap_or(100))).unwrap_or(Value::Null))
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
enum TxBody {
    Transfer {
        #[serde(default = "one")]
        amount: u64,
    },
    Data {
        #[serde(default)]
        bytes: Option<usize>,
        #[serde(default)]
        hex: Option<String>,
    },
    Replay {
        seq: u64,
    },
}

fn one() -> u64 {
    1
}

async fn transaction_submit(State(c): C, body: Bytes) -> ApiResult<Value> {
    let mut v = json_body(&body)?;
    if v.get("type").is_none() {
        v["type"] = json!("transfer");
    }
    let b: TxBody = serde_json::from_value(v).map_err(|e| ApiError::bad(e.to_string()))?;
    let spec = match b {
        TxBody::Transfer { amount } => TxSpec::Transfer { amount },
        TxBody::Data { bytes, hex } => workload::WorkItem::Data { bytes, hex }.to_spec(0).map_err(ApiError::bad)?,
        TxBody::Replay { seq } => TxSpec::Replay { seq },
    };
    let rec = c.submit_tx(spec).await?;
    Ok(Json(serde_json::to_value(rec).unwrap_or(Value::Null)))
}

async fn workload_status(State(c): C) -> Json<Value> {
    Json(serde_json::to_value(workload::status(&c)).unwrap_or(Value::Null))
}

async fn workload_start(State(c): C, body: Bytes) -> ApiResult<Value> {
    let req: StartReq = serde_json::from_value(json_body(&body)?).map_err(|e| ApiError::bad(e.to_string()))?;
    let s = workload::start(&c, req)?;
    Ok(Json(serde_json::to_value(s).unwrap_or(Value::Null)))
}

async fn workload_stop(State(c): C) -> Json<Value> {
    workload::stop(&c);
    Json(serde_json::to_value(workload::status(&c)).unwrap_or(Value::Null))
}

async fn workload_upload(State(c): C, body: Bytes) -> ApiResult<Value> {
    let text = std::str::from_utf8(&body).map_err(|_| ApiError::bad("upload must be UTF-8 JSON Lines"))?;
    let n = workload::upload(&c, text)?;
    Ok(Json(json!({ "items": n })))
}

async fn ledger(State(c): C) -> ApiResult<Value> {
    Ok(Json(c.ledger_view().await?))
}

async fn adversary(State(c): C, Query(q): Query<LimitQuery>) -> Json<Value> {
    Json(serde_json::to_value(c.adversary_view(q.limit.unwrap_or(100))).unwrap_or(Value::Null))
}

async fn adversary_reset(State(c): C) -> Json<Value> {
    c.adversary_reset();
    Json(serde_json::to_value(c.adversary_view(0)).unwrap_or(Value::Null))
}

async fn metrics(State(c): C) -> Json<Value> {
    Json(c.metrics_view().await)
}

/// Default and largest page of `/api/v1/metrics/samples` (samples per series).
pub const SAMPLES_PAGE_MAX: usize = crate::metrics::MAX_SAMPLES;

#[derive(Deserialize)]
struct SamplesQuery {
    series: Option<String>,
    offset: Option<usize>,
    limit: Option<usize>,
}

async fn metrics_samples(State(c): C, Query(q): Query<SamplesQuery>) -> Result<Response, ApiError> {
    let series = match q.series.as_deref() {
        None | Some("") => None,
        Some(name) => Some(
            serde_json::from_value::<crate::metrics::Series>(Value::String(name.to_string()))
                .map_err(|_| ApiError::bad(format!("unknown series {name:?}")))?,
        ),
    };
    let (offset, limit) = (q.offset.unwrap_or(0), q.limit.unwrap_or(SAMPLES_PAGE_MAX).min(SAMPLES_PAGE_MAX));
    let body = tokio::task::spawn_blocking(move || c.samples_json(series, offset, limit))
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(([(header::CONTENT_TYPE, "application/json")], body).into_response())
}

#[derive(Deserialize)]
struct EventsQuery {
    replay: Option<usize>,
}

fn to_sse(e: &Event) -> SseEvent {
    SseEvent::default()
        .event(e.type_name())
        .id(e.seq.to_string())
        .json_data(e)
        .unwrap_or_else(|_| SseEvent::default().comment("unserializable event"))
}

/// Concurrent `/api/v1/events` subscribers (each holds its replay and a broadcast receiver).
pub const MAX_SSE_SUBSCRIBERS: usize = 64;
/// Most events replayed to one subscriber.
pub const MAX_SSE_REPLAY: usize = 500;

async fn events(State(c): C, Query(q): Query<EventsQuery>) -> Result<Response, ApiError> {
    let permit = c.sse_slots.clone().try_acquire_owned().map_err(|_| {
        ApiError::unavailable(format!("{MAX_SSE_SUBSCRIBERS} event streams are open; close one and retry"))
    })?;
    let rx = c.events.subscribe();
    let replay = c.events.recent(q.replay.unwrap_or(0).min(RING).min(MAX_SSE_REPLAY));
    let last = replay.last().map(|e| e.seq).unwrap_or(0);
    // Serialized one event at a time as the client reads, not all up front.
    let head = tokio_stream::iter(replay).map(|e| Ok::<_, Infallible>(to_sse(&e)));
    let live = BroadcastStream::new(rx).filter_map(move |r| match r {
        Ok(e) if e.seq > last => Some(Ok(to_sse(&e))),
        Ok(_) => None,
        Err(BroadcastStreamRecvError::Lagged(n)) => {
            Some(Ok(SseEvent::default().comment(format!("lagged: {n} events dropped"))))
        }
    });
    // The permit lives as long as the stream (released when the client disconnects).
    let stream = head.chain(live).map(move |item| {
        let _slot = &permit;
        item
    });
    Ok(Sse::new(stream).keep_alive(KeepAlive::default()).into_response())
}
