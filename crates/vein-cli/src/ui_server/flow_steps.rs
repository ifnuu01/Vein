//! Feature Flow step grouping, shared with the UI live reducer (`ui/src/lib/recording`).
//!
//! Rule (owner decision 2026-12-10, vectors in `ui/tests/fixtures/flow-step-vectors.json`):
//! requests are sorted by `start_ts_ms` then id. A request joins the running step when it repeats
//! the previous request's `METHOD route` (any gap), or when it starts less than [`STEP_GAP_MS`]
//! after the latest `end_ts_ms` seen in that step. Otherwise it opens a new step. Inside a step
//! there is one lane per `METHOD route`, in first-seen order, counting hits.

use serde::Serialize;

/// Gap from the latest end in a step that opens the next step.
pub(crate) const STEP_GAP_MS: i64 = 1000;

/// The fields of a request that decide its step.
#[derive(Debug, Clone)]
pub(crate) struct StepInput {
    pub id: String,
    pub method: String,
    pub normalized_route: String,
    pub start_ts_ms: i64,
    pub end_ts_ms: i64,
    pub trace_id: Option<String>,
}

/// Extracts the normalized 32-hex W3C trace id from a `traceparent` header.
pub(crate) fn extract_trace_id(traceparent: Option<&str>) -> Option<String> {
    let raw = traceparent?.trim();
    let mut parts = raw.split('-');
    let _version = parts.next()?;
    let trace_id = parts.next()?;
    let parent_id = parts.next()?;
    let flags = parts.next()?;
    if parts.next().is_some()
        || trace_id.len() != 32
        || parent_id.len() != 16
        || flags.len() != 2
        || !trace_id.bytes().all(|b| b.is_ascii_hexdigit())
        || trace_id.bytes().all(|b| b == b'0')
    {
        return None;
    }
    Some(trace_id.to_ascii_lowercase())
}

/// One `METHOD route` inside a step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct FlowLane {
    pub method: String,
    pub normalized_route: String,
    pub endpoint: String,
    pub hit_count: u64,
    pub request_ids: Vec<String>,
}

/// One step of a Feature Flow. `method`, `normalized_route` and `hit_count` repeat the first lane
/// so readers of the older single-lane shape keep working.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct FlowStep {
    pub order: usize,
    pub method: String,
    pub normalized_route: String,
    pub hit_count: u64,
    pub start_ts_ms: i64,
    pub end_ts_ms: i64,
    pub lanes: Vec<FlowLane>,
}

/// Groups requests into ordered steps with parallel lanes.
pub(crate) fn group_steps(requests: &[StepInput]) -> Vec<FlowStep> {
    let mut sorted: Vec<&StepInput> = requests.iter().collect();
    sorted.sort_by(|a, b| {
        a.start_ts_ms
            .cmp(&b.start_ts_ms)
            .then_with(|| a.id.cmp(&b.id))
    });

    let mut steps: Vec<FlowStep> = Vec::new();
    let mut previous_key: Option<(&str, &str)> = None;
    let mut current_trace_id: Option<&str> = None;
    for req in sorted {
        let key = (req.method.as_str(), req.normalized_route.as_str());
        let next_tid = req.trace_id.as_deref();
        let trace_conflicts = current_trace_id != next_tid;
        let joins = if trace_conflicts {
            false
        } else {
            match steps.last() {
                None => false,
                Some(step) => {
                    previous_key == Some(key) || req.start_ts_ms < step.end_ts_ms + STEP_GAP_MS
                }
            }
        };
        if joins && let Some(step) = steps.last_mut() {
            add_to_step(step, req);
        } else {
            steps.push(new_step(steps.len() + 1, req));
            current_trace_id = next_tid;
        }
        previous_key = Some(key);
    }
    for step in &mut steps {
        if let Some(first) = step.lanes.first() {
            step.method.clone_from(&first.method);
            step.normalized_route.clone_from(&first.normalized_route);
            step.hit_count = first.hit_count;
        }
    }
    steps
}

fn new_step(order: usize, req: &StepInput) -> FlowStep {
    let mut step = FlowStep {
        order,
        method: String::new(),
        normalized_route: String::new(),
        hit_count: 0,
        start_ts_ms: req.start_ts_ms,
        end_ts_ms: req.end_ts_ms,
        lanes: Vec::new(),
    };
    add_to_step(&mut step, req);
    step
}

fn add_to_step(step: &mut FlowStep, req: &StepInput) {
    step.end_ts_ms = step.end_ts_ms.max(req.end_ts_ms);
    if let Some(lane) = step
        .lanes
        .iter_mut()
        .find(|l| l.method == req.method && l.normalized_route == req.normalized_route)
    {
        lane.hit_count = lane.hit_count.saturating_add(1);
        lane.request_ids.push(req.id.clone());
        return;
    }
    step.lanes.push(FlowLane {
        method: req.method.clone(),
        normalized_route: req.normalized_route.clone(),
        endpoint: vein_core::event::format_endpoint(&req.method, &req.normalized_route),
        hit_count: 1,
        request_ids: vec![req.id.clone()],
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    const VECTORS: &str = include_str!("../../../../ui/tests/fixtures/flow-step-vectors.json");

    fn render(steps: &[FlowStep]) -> Vec<Vec<String>> {
        steps
            .iter()
            .map(|s| {
                s.lanes
                    .iter()
                    .map(|l| format!("{} {} x{}", l.method, l.normalized_route, l.hit_count))
                    .collect()
            })
            .collect()
    }

    fn text(v: &Value, key: &str) -> String {
        v[key].as_str().map(ToOwned::to_owned).unwrap_or_default()
    }

    #[test]
    fn shared_vectors_match_the_ui_reducer_rule() {
        let doc: Value = serde_json::from_str(VECTORS).expect("vectors parse");
        assert_eq!(doc["gap_ms"].as_i64(), Some(STEP_GAP_MS));
        let cases = doc["cases"].as_array().expect("cases array");
        assert!(cases.len() >= 10);
        for case in cases {
            let inputs: Vec<StepInput> = case["requests"]
                .as_array()
                .expect("requests array")
                .iter()
                .map(|r| StepInput {
                    id: text(r, "id"),
                    method: text(r, "method"),
                    normalized_route: text(r, "route"),
                    start_ts_ms: r["start"].as_i64().unwrap_or_default(),
                    end_ts_ms: r["end"].as_i64().unwrap_or_default(),
                    trace_id: None,
                })
                .collect();
            let expected: Vec<Vec<String>> =
                serde_json::from_value(case["expect"].clone()).expect("expect shape");
            assert_eq!(render(&group_steps(&inputs)), expected, "{}", case["name"]);
        }
    }

    #[test]
    fn steps_are_numbered_and_mirror_their_first_lane() {
        let inputs = vec![
            StepInput {
                id: "r1".into(),
                method: "GET".into(),
                normalized_route: "/a".into(),
                start_ts_ms: 0,
                end_ts_ms: 10,
                trace_id: None,
            },
            StepInput {
                id: "r2".into(),
                method: "GET".into(),
                normalized_route: "/a".into(),
                start_ts_ms: 5,
                end_ts_ms: 30,
                trace_id: None,
            },
            StepInput {
                id: "r3".into(),
                method: "POST".into(),
                normalized_route: "/b".into(),
                start_ts_ms: 5000,
                end_ts_ms: 5100,
                trace_id: None,
            },
        ];
        let steps = group_steps(&inputs);
        assert_eq!(steps.len(), 2);
        assert_eq!((steps[0].order, steps[1].order), (1, 2));
        assert_eq!(steps[0].method, "GET");
        assert_eq!(steps[0].hit_count, 2);
        assert_eq!((steps[0].start_ts_ms, steps[0].end_ts_ms), (0, 30));
        assert_eq!(steps[0].lanes[0].request_ids, vec!["r1", "r2"]);
        assert_eq!(steps[1].lanes[0].endpoint, "POST /b");
    }

    #[test]
    fn distinct_trace_ids_split_steps_even_within_gap_window() {
        let tid_a = extract_trace_id(Some(
            "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-1111111111111111-01",
        ));
        let tid_b = extract_trace_id(Some(
            "00-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-2222222222222222-01",
        ));
        let inputs = vec![
            StepInput {
                id: "r1".into(),
                method: "GET".into(),
                normalized_route: "/api/products".into(),
                start_ts_ms: 1_000,
                end_ts_ms: 1_050,
                trace_id: tid_a.clone(),
            },
            StepInput {
                id: "r2".into(),
                method: "GET".into(),
                normalized_route: "/api/reviews".into(),
                start_ts_ms: 1_080,
                end_ts_ms: 1_100,
                trace_id: tid_a,
            },
            StepInput {
                id: "r3".into(),
                method: "POST".into(),
                normalized_route: "/api/orders".into(),
                start_ts_ms: 1_450,
                end_ts_ms: 1_480,
                trace_id: tid_b,
            },
        ];
        let steps = group_steps(&inputs);
        assert_eq!(steps.len(), 2);
        assert_eq!(steps[0].lanes.len(), 2);
        assert_eq!(steps[1].lanes.len(), 1);
        assert_eq!(steps[1].lanes[0].endpoint, "POST /api/orders");
    }

    #[test]
    fn page_load_without_trace_splits_from_first_browser_click() {
        let tid_click = extract_trace_id(Some(
            "00-cccccccccccccccccccccccccccccccc-3333333333333333-01",
        ));
        let inputs = vec![
            StepInput {
                id: "r_page".into(),
                method: "GET".into(),
                normalized_route: "/".into(),
                start_ts_ms: 1_000,
                end_ts_ms: 1_015,
                trace_id: None,
            },
            StepInput {
                id: "r_click".into(),
                method: "GET".into(),
                normalized_route: "/api/products".into(),
                start_ts_ms: 1_065,
                end_ts_ms: 1_120,
                trace_id: tid_click,
            },
        ];
        let steps = group_steps(&inputs);
        assert_eq!(steps.len(), 2);
        assert_eq!(steps[0].lanes[0].endpoint, "GET /");
        assert_eq!(steps[1].lanes[0].endpoint, "GET /api/products");
    }
}
