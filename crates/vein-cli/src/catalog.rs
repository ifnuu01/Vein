//! API Catalog (`GET /api/catalog`) and `vein catalog` CLI command.

use crate::capture::{
    build_cli_client, existing_db_path, parse_api_response, resolve_live_daemon_async,
};
use crate::daemon::ApiState;
use axum::Json;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use clap::ValueEnum;
use reqwest::header::AUTHORIZATION;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;
use vein_core::catalog::{ApiCatalog, build_api_catalog, to_openapi_json};
use vein_core::event::{Finding, HttpEvent};
use vein_store::{RequestListQuery, SqliteStore, Store, StoreError};

const CATALOG_PAGE_LIMIT: usize = 500;
const CATALOG_MAX_PAGES: usize = 20;

/// Output format for `vein catalog --format` and `GET /api/catalog?format=`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CatalogFormatArg {
    Json,
    Openapi,
    Matrix,
}

impl CatalogFormatArg {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Openapi => "openapi",
            Self::Matrix => "matrix",
        }
    }

    fn from_query_str(raw: Option<&str>) -> Result<Self, String> {
        match raw.map(str::trim).filter(|s| !s.is_empty()) {
            None => Ok(Self::Json),
            Some(s) if s.eq_ignore_ascii_case("json") => Ok(Self::Json),
            Some(s) if s.eq_ignore_ascii_case("openapi") => Ok(Self::Openapi),
            Some(s) if s.eq_ignore_ascii_case("matrix") => Ok(Self::Matrix),
            Some(other) => Err(format!(
                "invalid catalog format `{other}`; expected json, openapi, or matrix"
            )),
        }
    }
}

/// Query parameters for `GET /api/catalog`.
#[derive(Debug, Deserialize)]
pub(crate) struct CatalogApiQuery {
    pub capture_id: Option<String>,
    pub format: Option<String>,
}

/// Axum handler for `GET /api/catalog`.
pub(crate) async fn handle_catalog(
    State(state): State<ApiState>,
    Query(q): Query<CatalogApiQuery>,
) -> Response {
    let format = match CatalogFormatArg::from_query_str(q.format.as_deref()) {
        Ok(fmt) => fmt,
        Err(msg) => {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response();
        }
    };

    let capture_id = q
        .capture_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    let store = Arc::clone(&state.store);
    let res = tokio::task::spawn_blocking(move || {
        build_catalog_from_store(&*store, capture_id.as_deref())
    })
    .await;

    match res {
        Ok(Ok(catalog)) => Json(format_catalog_value(&catalog, format)).into_response(),
        Ok(Err(_)) | Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "internal server error" })),
        )
            .into_response(),
    }
}

/// Executes `vein catalog [--capture <id>] [--format json|openapi|matrix]`.
pub async fn run_catalog_command(
    start_dir: &Path,
    capture_id: Option<&str>,
    format: CatalogFormatArg,
) -> Result<String, String> {
    let payload = if let Some(info) = resolve_live_daemon_async(start_dir).await {
        let client = build_cli_client()?;
        let url = format!("http://127.0.0.1:{}/api/catalog", info.ports.ui);
        let mut req = client
            .get(&url)
            .header(AUTHORIZATION, format!("Bearer {}", info.token))
            .query(&[("format", format.as_str())]);
        if let Some(cid) = capture_id.map(str::trim).filter(|s| !s.is_empty()) {
            req = req.query(&[("capture_id", cid)]);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| format!("failed to contact daemon: {e}"))?;
        parse_api_response::<Value>(resp).await?
    } else {
        let dir_owned = start_dir.to_path_buf();
        let cap_owned = capture_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let catalog = tokio::task::spawn_blocking(move || {
            let Some(db_path) = existing_db_path(&dir_owned) else {
                return Ok::<_, String>(build_api_catalog(&[], &[]));
            };
            let store = SqliteStore::open(&db_path).map_err(|e| e.to_string())?;
            build_catalog_from_store(&store, cap_owned.as_deref()).map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| e.to_string())??;
        format_catalog_value(&catalog, format)
    };

    serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())
}

fn format_catalog_value(catalog: &ApiCatalog, format: CatalogFormatArg) -> Value {
    match format {
        CatalogFormatArg::Json => serde_json::to_value(catalog).unwrap_or_else(|_| json!({})),
        CatalogFormatArg::Openapi => to_openapi_json(catalog),
        CatalogFormatArg::Matrix => {
            serde_json::to_value(&catalog.security_matrix).unwrap_or_else(|_| json!([]))
        }
    }
}

fn build_catalog_from_store(
    store: &dyn Store,
    capture_id: Option<&str>,
) -> Result<ApiCatalog, StoreError> {
    let mut requests: Vec<HttpEvent> = Vec::new();
    let mut cursor: Option<String> = None;

    for _ in 0..CATALOG_MAX_PAGES {
        let page = store.list_requests_page(&RequestListQuery {
            capture_id: capture_id.map(ToOwned::to_owned),
            include_noise: false,
            limit: Some(CATALOG_PAGE_LIMIT),
            cursor: cursor.take(),
            ..RequestListQuery::default()
        })?;
        for item in page.items {
            if let Some(ev) = store.get_request(&item.id)? {
                requests.push(ev);
            }
        }
        match page.next_cursor {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }

    let findings: Vec<Finding> = if let Some(cid) = capture_id {
        store.list_findings(Some(cid))?
    } else {
        let mut all = store.list_findings(None)?;
        let capture_ids: BTreeSet<String> = requests
            .iter()
            .filter_map(|r| r.capture_id.clone())
            .collect();
        for cid in capture_ids {
            all.extend(store.list_findings(Some(&cid))?);
        }
        all
    };

    Ok(build_api_catalog(&requests, &findings))
}
