//! Live-recording driver for end-to-end tests (TKT-VEIN-07b-2).
//!
//! In `--hold` mode the seed watches for an active capture whose label starts with `e2e-live`.
//! When one appears (started from the UI), it records this scenario into it in real time through
//! the real sink, so the UI sees events arrive one by one:
//!
//! 1. `GET /api/products` with an N+1 (6 identical SELECTs on one connection);
//! 2. a burst of five different GETs within 100 ms, each on its own connection (one step, 5 lanes);
//! 3. a clean `GET /api/health` with no SQL (settles to 0 findings);
//! 4. `POST /api/orders` with an unguarded `UPDATE` inside a transaction (mass-write, Critical).
//!
//! A label containing `empty` records nothing (empty-capture edge case). Once the capture stops,
//! the rest of the scenario is dropped: the sink files events under whatever capture is active, so
//! a leftover burst would otherwise leak into the next test's capture.

use super::{http, query, tp, wait_until};
use chrono::Utc;
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;
use vein_cli::daemon::DaemonEventSink;
use vein_core::event::{EventSink, TxState};
use vein_store::{SqliteStore, Store};

/// Routes of the five-request burst, in start order.
pub const BURST_ROUTES: [&str; 5] = [
    "/api/cart",
    "/api/me",
    "/api/prices",
    "/api/stock",
    "/api/reviews",
];

pub async fn drive(sink: Arc<DaemonEventSink>, store: Arc<SqliteStore>) {
    let mut done: HashSet<String> = HashSet::new();
    loop {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let Ok(Some(cap)) = store.get_active_capture() else {
            continue;
        };
        if !cap.label.starts_with("e2e-live") || !done.insert(cap.id.clone()) {
            continue;
        }
        if cap.label.contains("empty") {
            continue;
        }
        record_live(sink.as_ref(), store.as_ref(), &cap.id).await;
    }
}

/// The scenario's sink plus the capture it records into; sends stop once that capture ends.
struct Live<'a> {
    sink: &'a DaemonEventSink,
    store: &'a SqliteStore,
    cap: &'a str,
}

impl Live<'_> {
    fn active(&self) -> bool {
        matches!(self.store.get_active_capture(), Ok(Some(c)) if c.id == self.cap)
    }

    /// Returns false (and sends nothing) when the capture has stopped.
    async fn http(&self, ev: vein_core::event::HttpEvent) -> bool {
        if !self.active() {
            return false;
        }
        self.sink
            .record_http(ev)
            .await
            .unwrap_or_else(|e| panic!("live http: {e}"));
        true
    }

    async fn query(&self, ev: vein_core::event::QueryEvent) -> bool {
        if !self.active() {
            return false;
        }
        self.sink
            .record_query(ev)
            .await
            .unwrap_or_else(|e| panic!("live query: {e}"));
        true
    }
}

async fn record_live(sink: &DaemonEventSink, store: &SqliteStore, cap: &str) {
    let live = Live { sink, store, cap };
    let p = cap.chars().rev().take(8).collect::<String>();
    let body = r#"{"items":[]}"#;
    let t = Utc::now().timestamp_millis() + 300;

    // 1. N+1 on one connection.
    let tp1 = tp(101);
    for i in 0..6 {
        let start = t + 10 + i * 8;
        wait_until(start).await;
        let sql = "SELECT id, name, price FROM products WHERE id = $1";
        if !live
            .query(query(
                &format!("{p}_lq_prod_{i}"),
                "c1",
                sql,
                start,
                3,
                1,
                Some(&tp1),
            ))
            .await
        {
            return;
        }
    }
    wait_until(t + 120).await;
    if !live
        .http(http(
            &format!("{p}_l_products"),
            "GET",
            "/api/products",
            200,
            t,
            120,
            Some(&tp1),
            body,
        ))
        .await
    {
        return;
    }

    // 2. Burst of five parallel requests, one connection each.
    let t2 = t + 1_800;
    for (i, route) in BURST_ROUTES.iter().enumerate() {
        let n = u8::try_from(i).unwrap_or(0);
        let start = t2 + i64::from(n) * 20;
        let trace = tp(102 + n);
        let conn = format!("c{}", 2 + i);
        let table = route.trim_start_matches("/api/");
        wait_until(start + 30).await;
        let sql = format!("SELECT id FROM {table} WHERE owner_id = $1");
        if !live
            .query(query(
                &format!("{p}_lq_burst_{i}"),
                &conn,
                &sql,
                start + 5,
                4,
                3,
                Some(&trace),
            ))
            .await
        {
            return;
        }
        if !live
            .http(http(
                &format!("{p}_l_burst_{i}"),
                "GET",
                route,
                200,
                start,
                30,
                Some(&trace),
                body,
            ))
            .await
        {
            return;
        }
    }

    // 3. Clean request without SQL.
    let t3 = t + 3_300;
    wait_until(t3 + 20).await;
    if !live
        .http(http(
            &format!("{p}_l_health"),
            "GET",
            "/api/health",
            200,
            t3,
            20,
            None,
            body,
        ))
        .await
    {
        return;
    }

    // 4. Mass write inside a transaction.
    let t4 = t + 4_800;
    let tp4 = tp(110);
    let mut write = query(
        &format!("{p}_lq_orders"),
        "c7",
        "UPDATE inventory SET reserved_qty = $1",
        t4 + 10,
        9,
        1_800,
        Some(&tp4),
    );
    write.tx_state = TxState::InTransaction;
    wait_until(t4 + 90).await;
    if !live.query(write).await {
        return;
    }
    live.http(http(
        &format!("{p}_l_orders"),
        "POST",
        "/api/orders",
        201,
        t4,
        90,
        Some(&tp4),
        body,
    ))
    .await;
}
