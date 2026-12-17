//! HTTP handlers for `/api/requests`, `/api/map`, `/api/flows`, and `PATCH`/`DELETE /api/captures/{id}`.

use crate::check::{CheckApiQuery, handle_api_check};
use crate::daemon::ApiState;
use crate::ui_server::flow_steps::{StepInput, extract_trace_id, group_steps};
use crate::ui_server::ws::UiEvent;
use axum::Json;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;
use vein_core::event::{Attribution, Finding, RuleClass, format_endpoint};
use vein_core::rules::{ALL_RULE_META, AuditPack, rule_meta};
use vein_store::{
    FlowCaptureStatus, RequestListQuery, StatusClass, Store, StoreError, UpsertFeatureFlow,
};

#[derive(Deserialize)]
pub(crate) struct RequestsApiQuery {
    capture_id: Option<String>,
    route: Option<String>,
    route_prefix: Option<String>,
    status_class: Option<String>,
    has_findings: Option<bool>,
    include_noise: Option<bool>,
    limit: Option<usize>,
    cursor: Option<String>,
}

pub(crate) async fn handle_list_requests(
    State(state): State<ApiState>,
    Query(q): Query<RequestsApiQuery>,
) -> Response {
    let status_class = match q
        .status_class
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => None,
        Some("2xx") => Some(StatusClass::S2xx),
        Some("3xx") => Some(StatusClass::S3xx),
        Some("4xx") => Some(StatusClass::S4xx),
        Some("5xx") => Some(StatusClass::S5xx),
        Some(other) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("invalid status_class `{other}`") })),
            )
                .into_response();
        }
    };

    let filter = RequestListQuery {
        capture_id: q.capture_id,
        route: q.route,
        route_prefix: q.route_prefix,
        status_class,
        has_findings: q.has_findings,
        include_noise: q.include_noise.unwrap_or(false),
        limit: q.limit,
        cursor: q.cursor,
    };

    let store = Arc::clone(&state.store);
    let res = tokio::task::spawn_blocking(move || store.list_requests_page(&filter)).await;
    match res {
        Ok(Ok(page)) => Json(page).into_response(),
        Ok(Err(StoreError::InvalidCursor)) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid pagination cursor" })),
        )
            .into_response(),
        Ok(Err(_)) | Err(_) => internal_error(),
    }
}

#[derive(Deserialize)]
pub(crate) struct MapQuery {
    capture_id: Option<String>,
}

pub(crate) async fn handle_workspace_map(
    State(state): State<ApiState>,
    Query(q): Query<MapQuery>,
) -> Response {
    let cap_id = q
        .capture_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let store = Arc::clone(&state.store);
    let res =
        tokio::task::spawn_blocking(move || store.build_workspace_map(cap_id.as_deref())).await;
    match res {
        Ok(Ok(map)) => Json(map).into_response(),
        Ok(Err(_)) | Err(_) => internal_error(),
    }
}

pub(crate) async fn handle_list_flows(State(state): State<ApiState>) -> Response {
    let store = Arc::clone(&state.store);
    let res = tokio::task::spawn_blocking(move || store.list_flows(200)).await;
    match res {
        Ok(Ok(records)) => {
            let api_items: Vec<Value> = records.into_iter().map(flow_record_to_json).collect();
            Json(api_items).into_response()
        }
        Ok(Err(_)) | Err(_) => internal_error(),
    }
}

pub(crate) async fn handle_get_flow(
    State(state): State<ApiState>,
    AxumPath(flow_id): AxumPath<String>,
) -> Response {
    let store = Arc::clone(&state.store);
    let id_clone = flow_id.clone();
    let res = tokio::task::spawn_blocking(move || store.get_flow(&id_clone)).await;
    match res {
        Ok(Ok(Some(rec))) => Json(flow_record_to_json(rec)).into_response(),
        Ok(Ok(None)) => not_found(&format!("flow `{flow_id}` not found")),
        Ok(Err(_)) | Err(_) => internal_error(),
    }
}

#[derive(Deserialize)]
pub(crate) struct UpsertFlowBody {
    title: String,
    capture_id: Option<String>,
    steps: Value,
    layout: Option<Value>,
}

pub(crate) async fn handle_upsert_flow(
    State(state): State<ApiState>,
    AxumPath(flow_id): AxumPath<String>,
    Json(body): Json<UpsertFlowBody>,
) -> Response {
    let trimmed_id = flow_id.trim();
    if trimmed_id.is_empty() || trimmed_id.chars().count() > 120 {
        return bad_request("flow id must be 1..=120 characters");
    }
    let title = body.title.trim();
    if title.is_empty() || title.chars().count() > 120 {
        return bad_request("flow title must be 1..=120 characters");
    }
    if !body.steps.is_array() {
        return bad_request("steps must be a JSON array");
    }
    if let Some(layout) = &body.layout
        && !layout.is_object()
        && !layout.is_null()
    {
        return bad_request("layout must be a JSON object or null");
    }

    let steps_json = match serde_json::to_string(&body.steps) {
        Ok(s) => s,
        Err(_) => return bad_request("invalid steps JSON"),
    };
    let layout_json = match body.layout.as_ref().filter(|v| !v.is_null()) {
        Some(v) => match serde_json::to_string(v) {
            Ok(s) => Some(s),
            Err(_) => return bad_request("invalid layout JSON"),
        },
        None => None,
    };

    let input = UpsertFeatureFlow {
        id: trimmed_id.to_owned(),
        title: title.to_owned(),
        capture_id: body.capture_id,
        steps_json,
        layout_json,
        now_ts_ms: Utc::now().timestamp_millis(),
    };

    let store = Arc::clone(&state.store);
    let res = tokio::task::spawn_blocking(move || store.upsert_flow(&input)).await;
    match res {
        Ok(Ok(rec)) => Json(flow_record_to_json(rec)).into_response(),
        Ok(Err(_)) | Err(_) => internal_error(),
    }
}

pub(crate) async fn handle_delete_flow(
    State(state): State<ApiState>,
    AxumPath(flow_id): AxumPath<String>,
) -> Response {
    let store = Arc::clone(&state.store);
    let id_clone = flow_id.clone();
    let res = tokio::task::spawn_blocking(move || store.delete_flow(&id_clone)).await;
    match res {
        Ok(Ok(true)) => Json(json!({ "deleted": true, "id": flow_id })).into_response(),
        Ok(Ok(false)) => not_found(&format!("flow `{flow_id}` not found")),
        Ok(Err(_)) | Err(_) => internal_error(),
    }
}

#[derive(Deserialize)]
pub(crate) struct RenameCaptureBody {
    label: String,
}

pub(crate) async fn handle_rename_capture(
    State(state): State<ApiState>,
    AxumPath(capture_id): AxumPath<String>,
    Json(body): Json<RenameCaptureBody>,
) -> Response {
    let trimmed = body.label.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 80 {
        return bad_request("capture label must be 1..=80 characters");
    }
    let store = Arc::clone(&state.store);
    let id_clone = capture_id.clone();
    let label_owned = trimmed.to_owned();
    let res =
        tokio::task::spawn_blocking(move || store.rename_capture(&id_clone, &label_owned)).await;
    match res {
        Ok(Ok(Some(cap))) => Json(cap).into_response(),
        Ok(Ok(None)) => not_found(&format!("capture `{capture_id}` not found")),
        Ok(Err(_)) | Err(_) => internal_error(),
    }
}

pub(crate) async fn handle_delete_capture(
    State(state): State<ApiState>,
    AxumPath(capture_id): AxumPath<String>,
) -> Response {
    let store = Arc::clone(&state.store);
    let id_clone = capture_id.clone();
    let res = tokio::task::spawn_blocking(move || store.delete_capture(&id_clone)).await;
    match res {
        Ok(Ok(true)) => Json(json!({ "deleted": true, "id": capture_id })).into_response(),
        Ok(Ok(false)) => not_found(&format!("capture `{capture_id}` not found")),
        Ok(Err(StoreError::CapturePinned { .. })) => (
            StatusCode::CONFLICT,
            Json(json!({ "error": "unpin first" })),
        )
            .into_response(),
        Ok(Err(_)) | Err(_) => internal_error(),
    }
}

pub(crate) async fn handle_get_ui_request_detail(state: &ApiState, request_id: &str) -> Response {
    let store = Arc::clone(&state.store);
    let req_id = request_id.to_owned();
    let res = tokio::task::spawn_blocking(move || store.get_ui_request_detail(&req_id)).await;
    match res {
        Ok(Ok(Some(ui))) => {
            let queries_json: Vec<Value> = ui
                .detail
                .queries
                .iter()
                .map(|q| {
                    let mut val = serde_json::to_value(q).unwrap_or(Value::Null);
                    if let Some(obj) = val.as_object_mut()
                        && q.attribution == Attribution::Ambiguous
                    {
                        let candidates: Vec<Value> = ui
                            .query_candidates
                            .get(&q.id)
                            .map(|list| {
                                list.iter()
                                    .map(|c| {
                                        json!({
                                            "request_id": c.request_id,
                                            "normalized_route": c.normalized_route,
                                            "overlap_ms": c.overlap_ms,
                                        })
                                    })
                                    .collect()
                            })
                            .unwrap_or_default();
                        obj.insert("candidates".to_owned(), Value::Array(candidates));
                    }
                    val
                })
                .collect();

            let mut req_val = serde_json::to_value(&ui.detail.request).unwrap_or(Value::Null);
            if let Some(obj) = req_val.as_object_mut() {
                obj.insert(
                    "endpoint".to_owned(),
                    json!(format_endpoint(
                        &ui.detail.request.method,
                        &ui.detail.request.normalized_route
                    )),
                );
            }

            Json(json!({
                "request": req_val,
                "aggregates": ui.detail.aggregates,
                "twin": ui.detail.twin,
                "attribution_mix": ui.attribution_mix,
                "queries": queries_json,
                "redis_events": ui.redis_events,
            }))
            .into_response()
        }
        Ok(Ok(None)) => not_found(&format!("request `{request_id}` not found")),
        Ok(Err(_)) | Err(_) => internal_error(),
    }
}

const FLOW_PAGE_LIMIT: usize = 500;

/// Builds a [`feature_flows`] row synchronously from all of a stopped capture's requests, grouped
/// into steps by [`group_steps`] (the same rule as the UI live reducer).
pub(crate) fn create_flow_from_capture_sync(
    store: &dyn Store,
    capture_id: &str,
    label: &str,
) -> Result<Option<String>, StoreError> {
    let mut inputs: Vec<StepInput> = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let page = store.list_requests_page(&RequestListQuery {
            capture_id: Some(capture_id.to_owned()),
            include_noise: false,
            limit: Some(FLOW_PAGE_LIMIT),
            cursor: cursor.take(),
            ..RequestListQuery::default()
        })?;
        inputs.extend(page.items.into_iter().map(|item| StepInput {
            id: item.id,
            method: item.method,
            normalized_route: item.normalized_route,
            start_ts_ms: item.start_ts_ms,
            end_ts_ms: item.end_ts_ms,
            trace_id: extract_trace_id(item.traceparent.as_deref()),
        }));
        match page.next_cursor {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }

    if inputs.is_empty() {
        return Ok(None);
    }
    let steps = group_steps(&inputs);

    let now_ms = Utc::now().timestamp_millis();
    let flow_id = format!("flow_{capture_id}");
    let title = label.trim().chars().take(120).collect::<String>();
    let title = if title.is_empty() {
        format!("Flow {capture_id}")
    } else {
        title
    };

    let rec = store.upsert_flow(&UpsertFeatureFlow {
        id: flow_id,
        title,
        capture_id: Some(capture_id.to_owned()),
        steps_json: serde_json::to_string(&steps)?,
        layout_json: None,
        now_ts_ms: now_ms,
    })?;
    Ok(Some(rec.id))
}

pub(crate) fn emit_capture_started(state: &ApiState, capture_id: &str, label: &str) {
    state.broadcaster.emit(UiEvent::CaptureStarted {
        ts_ms: Utc::now().timestamp_millis(),
        capture_id: capture_id.to_owned(),
        label: label.to_owned(),
    });
}

pub(crate) fn emit_capture_stopped(
    state: &ApiState,
    capture_id: &str,
    label: &str,
    flow_id: Option<String>,
) {
    state.broadcaster.emit(UiEvent::CaptureStopped {
        ts_ms: Utc::now().timestamp_millis(),
        capture_id: capture_id.to_owned(),
        label: label.to_owned(),
        flow_id,
    });
}

pub(crate) async fn handle_list_rules() -> Response {
    Json(ALL_RULE_META).into_response()
}

pub(crate) async fn handle_check(
    State(state): State<ApiState>,
    Query(q): Query<CheckApiQuery>,
) -> Response {
    handle_api_check(&state, q).await
}

pub(crate) fn parse_rule_class_param(raw: &str) -> Result<RuleClass, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "critical" => Ok(RuleClass::Critical),
        "high" => Ok(RuleClass::High),
        "performance" | "perf" => Ok(RuleClass::Performance),
        other => Err(format!("invalid min_severity `{other}`")),
    }
}

pub(crate) fn finding_matches_pack(rule_id: &str, pack: AuditPack) -> bool {
    rule_meta(rule_id).is_some_and(|meta| meta.pack == pack)
}

pub(crate) fn enrich_finding_json(finding: &Finding) -> Value {
    let mut val = serde_json::to_value(finding).unwrap_or_else(|_| json!({}));
    let meta = rule_meta(&finding.rule_id);
    if let Some(obj) = val.as_object_mut() {
        let pack = meta.map_or("other", |m| m.pack.as_str());
        let standards = meta.map_or(&[][..], |m| m.standards);
        obj.insert("pack".to_owned(), json!(pack));
        obj.insert("standards".to_owned(), json!(standards));
    }
    val
}

pub(crate) fn findings_json_response(findings: &[Finding], raw_pack: Option<&str>) -> Response {
    let requested = match raw_pack.map(str::trim).filter(|s| !s.is_empty()) {
        None => None,
        Some(raw) => match AuditPack::from_cli_str(raw) {
            Some(p) => Some(p),
            None => return bad_request(&format!("invalid audit pack `{raw}`")),
        },
    };
    let items: Vec<Value> = findings
        .iter()
        .filter(|f| requested.is_none_or(|p| finding_matches_pack(&f.rule_id, p)))
        .map(enrich_finding_json)
        .collect();
    Json(items).into_response()
}

fn flow_record_to_json(rec: vein_store::FeatureFlowRecord) -> Value {
    let steps: Value = serde_json::from_str(&rec.steps_json).unwrap_or_else(|_| json!([]));
    let layout: Value = rec
        .layout_json
        .as_deref()
        .and_then(|raw| serde_json::from_str(raw).ok())
        .unwrap_or(Value::Null);
    json!({
        "id": rec.id,
        "title": rec.title,
        "capture_id": rec.capture_id,
        "capture_status": FlowCaptureStatus::as_str(rec.capture_status),
        "steps": steps,
        "layout": layout,
        "created_ts_ms": rec.created_ts_ms,
        "updated_ts_ms": rec.updated_ts_ms,
    })
}

fn bad_request(msg: &str) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response()
}

fn not_found(msg: &str) -> Response {
    (StatusCode::NOT_FOUND, Json(json!({ "error": msg }))).into_response()
}

fn internal_error() -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({ "error": "internal server error" })),
    )
        .into_response()
}
