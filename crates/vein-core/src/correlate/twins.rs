//! StrictMode twin detection and duplicate-query tracking.

use crate::event::{HttpEvent, QueryEvent};
use crate::view::{TwinMetadata, TwinPair, TwinRole};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// Output of StrictMode twin pairing across eligible requests.
pub(super) struct TwinAnalysis {
    pub pairs: Vec<TwinPair>,
    pub per_request: HashMap<String, TwinMetadata>,
    pub deduplicated_by_request: HashMap<String, BTreeSet<String>>,
    pub all_deduplicated_query_ids: BTreeSet<String>,
}

/// Links identical HTTP requests within `twin_window_ms` as StrictMode twin pairs
/// and marks overlapping query fingerprints on the secondary twin as deduplicated.
pub(super) fn link_strict_mode_twins(
    sorted_requests: &[&HttpEvent],
    attributed_queries: &HashMap<String, Vec<QueryEvent>>,
    twin_window_ms: i64,
) -> TwinAnalysis {
    let mut pairs = Vec::new();
    let mut per_request = HashMap::new();
    let mut matched = vec![false; sorted_requests.len()];
    let mut signatures: Vec<RequestSignature<'_>> = sorted_requests
        .iter()
        .map(|req| RequestSignature::from_event(req))
        .collect();

    // Ensure deterministic signature comparisons (already owned hashes).
    let _ = &mut signatures;

    for i in 0..sorted_requests.len() {
        if matched[i] {
            continue;
        }
        let req_a = sorted_requests[i];
        for j in (i + 1)..sorted_requests.len() {
            if matched[j] {
                continue;
            }
            let req_b = sorted_requests[j];
            let delta = req_b.start_ts_ms.saturating_sub(req_a.start_ts_ms);
            if delta > twin_window_ms {
                break;
            }
            if signatures[i] != signatures[j] {
                continue;
            }

            matched[i] = true;
            matched[j] = true;

            let (primary, secondary) =
                choose_primary_and_secondary(req_a, req_b, attributed_queries);
            let group_id = format!("twin-{}-{}", primary.id, secondary.id);
            let delta_ms = u64::try_from(delta.max(0)).unwrap_or(0);

            per_request.insert(
                primary.id.clone(),
                TwinMetadata {
                    group_id: group_id.clone(),
                    role: TwinRole::Primary,
                    peer_request_id: secondary.id.clone(),
                    delta_ms,
                },
            );
            per_request.insert(
                secondary.id.clone(),
                TwinMetadata {
                    group_id: group_id.clone(),
                    role: TwinRole::Secondary,
                    peer_request_id: primary.id.clone(),
                    delta_ms,
                },
            );
            pairs.push(TwinPair {
                group_id,
                primary_request_id: primary.id.clone(),
                secondary_request_id: secondary.id.clone(),
                delta_ms,
            });
            break;
        }
    }

    let (deduplicated_by_request, all_deduplicated_query_ids) =
        compute_deduplicated_queries(&pairs, attributed_queries);

    TwinAnalysis {
        pairs,
        per_request,
        deduplicated_by_request,
        all_deduplicated_query_ids,
    }
}

fn choose_primary_and_secondary<'a>(
    req_a: &'a HttpEvent,
    req_b: &'a HttpEvent,
    attributed_queries: &HashMap<String, Vec<QueryEvent>>,
) -> (&'a HttpEvent, &'a HttpEvent) {
    let count_a = attributed_queries.get(&req_a.id).map_or(0, Vec::len);
    let count_b = attributed_queries.get(&req_b.id).map_or(0, Vec::len);
    if count_a == 0 && count_b > 0 {
        (req_b, req_a)
    } else {
        (req_a, req_b)
    }
}

fn compute_deduplicated_queries(
    pairs: &[TwinPair],
    attributed_queries: &HashMap<String, Vec<QueryEvent>>,
) -> (HashMap<String, BTreeSet<String>>, BTreeSet<String>) {
    let mut by_req = HashMap::new();
    let mut all_ids = BTreeSet::new();

    for pair in pairs {
        let Some(primary_queries) = attributed_queries.get(&pair.primary_request_id) else {
            continue;
        };
        let Some(secondary_queries) = attributed_queries.get(&pair.secondary_request_id) else {
            continue;
        };

        let mut remaining_counts: BTreeMap<&str, usize> = BTreeMap::new();
        for q in primary_queries {
            *remaining_counts
                .entry(q.sql_fingerprint.as_str())
                .or_insert(0) += 1;
        }

        let mut dedup_set = BTreeSet::new();
        for q in secondary_queries {
            if let Some(count) = remaining_counts.get_mut(q.sql_fingerprint.as_str())
                && *count > 0
            {
                *count -= 1;
                dedup_set.insert(q.id.clone());
                all_ids.insert(q.id.clone());
            }
        }

        if !dedup_set.is_empty() {
            by_req.insert(pair.secondary_request_id.clone(), dedup_set);
        }
    }

    (by_req, all_ids)
}

#[derive(PartialEq, Eq)]
struct RequestSignature<'a> {
    method_upper: String,
    normalized_route: &'a str,
    query_string: Option<&'a str>,
    body_bytes: u64,
    body_sha256: Option<[u8; 32]>,
}

impl<'a> RequestSignature<'a> {
    fn from_event(req: &'a HttpEvent) -> Self {
        let body_len = req
            .request_body
            .as_ref()
            .map_or(0_u64, |b| u64::try_from(b.len()).unwrap_or(u64::MAX));
        let body_bytes = if req.request_meta.body_bytes > 0 {
            req.request_meta.body_bytes
        } else {
            body_len
        };
        let body_sha256 = req
            .request_body
            .as_deref()
            .filter(|b| !b.is_empty())
            .map(|b| Sha256::digest(b.as_bytes()).into());

        Self {
            method_upper: req.method.to_ascii_uppercase(),
            normalized_route: req.normalized_route.as_str(),
            query_string: req.query_string.as_deref(),
            body_bytes,
            body_sha256,
        }
    }
}
