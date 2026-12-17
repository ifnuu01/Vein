export type RuleClass = 'critical' | 'high' | 'performance';
export type AuditPack = 'security' | 'integrity' | 'performance' | 'hygiene' | 'ai_agentic' | 'other';
export type Attribution = 'exact' | 'likely' | 'ambiguous' | 'background';
export type TxState = 'idle' | 'in_transaction' | 'failed';
export type CaptureStatus = 'active' | 'stopped' | 'auto-stopped';
export type RoutePresence = 'both' | 'before_only' | 'after_only';
export type CompareStatus = 'ok' | 'before_empty' | 'after_empty' | 'both_empty';
export type FlowCaptureStatus = 'available' | 'expired' | 'none';
export type MapEdgeKind = 'endpoint_table' | 'table_finding' | 'endpoint_finding';
export type TlsMode = 'auto' | 'require' | 'disable' | 'insecure';

export interface DaemonPorts {
  http: number;
  pg: number;
  ui: number;
  mysql?: number | null;
  redis?: number | null;
}

export interface RedisEvent {
  id: string;
  capture_id: string | null;
  connection_id: string;
  request_id: string | null;
  attribution: Attribution;
  command: string;
  key_redacted: string | null;
  key_pattern: string | null;
  payload_bytes: number;
  has_ttl: boolean;
  has_count: boolean;
  is_hit: boolean | null;
  error_message: string | null;
  start_ts_ms: number;
  end_ts_ms: number;
  duration_ms: number;
}

export interface Capture {
  id: string;
  label: string;
  started_ts_ms: number;
  stopped_ts_ms: number | null;
  status: CaptureStatus;
  timeout_s: number;
  pinned: boolean;
}

/**
 * `GET /api/captures` item: a capture plus its totals (07b-2 C0). `request_count` counts every
 * request recorded in the capture (the set compare counts); `findings_count` counts finding rows.
 */
export interface CaptureListItem extends Capture {
  request_count: number;
  findings_count: number;
}

export interface DaemonStatusResponse {
  version: string;
  pid: number;
  workspace_id: string;
  ports: DaemonPorts;
  started_at: string;
  upstream_app: string | null;
  upstream_postgres: string | null;
  upstream_tls: TlsMode;
  active_capture: Capture | null;
  rolling_buffer_events: number;
  rolling_buffer_live_bytes: number;
  sql_parse_failure_count: number;
}

export interface AttributionMix {
  exact: number;
  likely: number;
  ambiguous: number;
}

export interface EdgeAttributionMix {
  exact: number;
  likely: number;
  ambiguous: number;
  background: number;
}

export interface RuleMetaItem {
  id: string;
  class: RuleClass;
  pack: AuditPack;
  standards: string[];
  default_enabled: boolean;
}

export interface Finding {
  id: string;
  capture_id: string | null;
  rule_id: string;
  class: RuleClass;
  pack?: AuditPack;
  standards?: string[];
  method: string;
  route: string;
  sql_fingerprint: string;
  attribution: Attribution | null;
  summary: string;
  why: string;
  fix_direction: string;
  evidence: Record<string, unknown>;
  occurrences: number;
  first_seen_ts_ms: number;
  last_seen_ts_ms: number;
}

export interface RequestListItem {
  id: string;
  capture_id: string | null;
  method: string;
  path: string;
  normalized_route: string;
  endpoint: string;
  status: number;
  start_ts_ms: number;
  end_ts_ms: number;
  duration_ms: number;
  db_total_ms: number;
  query_count: number;
  rows_read: number;
  rows_written: number;
  findings_count: number;
  highest_severity: RuleClass | null;
  attribution_mix: AttributionMix;
  twin_role: 'primary' | 'secondary' | null;
  is_noise: boolean;
  settled: boolean;
  traceparent?: string | null;
}

export interface RequestsPage {
  items: RequestListItem[];
  next_cursor: string | null;
  background_queries_count: number;
}

export interface FieldSize {
  path: string;
  bytes: number;
}

export interface SqlFacts {
  kind: string;
  tables: string[];
  write_tables: string[];
  has_where: boolean;
  has_limit: boolean;
  has_ctes: boolean;
  insert_columns: string[];
  ddl_kind: string | null;
  where_columns: string[];
}

/** Where a value was redacted; never carries the value itself. */
export interface RedactionHit {
  target: string;
  location: string;
  pattern: string;
}

export interface RedactionReport {
  hits: RedactionHit[];
}

export interface SqlCommenter {
  attributes: Record<string, string>;
}

export interface IngestMeta {
  json_key_paths: string[];
  field_sizes: FieldSize[];
  body_bytes: number;
  scan_truncated: boolean;
  redaction_report: RedactionReport;
  params_hmac: string | null;
  sql_facts: SqlFacts | null;
  sqlcommenter: SqlCommenter | null;
  db_dialect?: string | null;
}

export interface HttpEvent {
  id: string;
  capture_id: string | null;
  method: string;
  path: string;
  normalized_route: string;
  endpoint: string;
  query_string: string | null;
  status: number;
  start_ts_ms: number;
  end_ts_ms: number;
  duration_ms: number;
  request_headers: [string, string][];
  response_headers: [string, string][];
  request_body: string | null;
  response_body: string | null;
  request_meta: IngestMeta;
  response_meta: IngestMeta;
  traceparent: string | null;
}

export interface AttributionCandidate {
  request_id: string;
  normalized_route: string;
  overlap_ms: number;
}

export interface EnrichedQueryEvent {
  id: string;
  capture_id: string | null;
  connection_id: string;
  request_id: string | null;
  attribution: Attribution;
  sql_normalized: string;
  sql_fingerprint: string;
  param_count: number;
  param_types: number[] | null;
  params_redacted: string[];
  command_tag: string | null;
  rows_affected: number | null;
  tx_state: TxState;
  error_message: string | null;
  parse_failed: boolean;
  start_ts_ms: number;
  end_ts_ms: number;
  duration_ms: number;
  traceparent: string | null;
  meta: IngestMeta;
  /** Present only when `attribution === 'ambiguous'`. */
  candidates?: AttributionCandidate[];
}

export interface RequestAggregates {
  http_total_ms: number;
  db_total_ms: number;
  query_count: number;
  rows_read: number;
  rows_written: number;
  final_tx_state: TxState;
}

export interface TwinMetadata {
  group_id: string;
  role: 'primary' | 'secondary';
  peer_request_id: string;
  delta_ms: number;
}

export interface UiRequestDetail {
  request: HttpEvent;
  aggregates: RequestAggregates;
  twin: TwinMetadata | null;
  attribution_mix: AttributionMix;
  queries: EnrichedQueryEvent[];
  redis_events?: RedisEvent[];
}

export interface EndpointMapNode {
  endpoint: string;
  method: string;
  route: string;
  request_count: number;
  total_sql: number;
  finding_count: number;
  highest_severity: RuleClass | null;
  avg_db_ms: number;
}

export interface BackgroundMapNode {
  query_count: number;
  tables: string[];
  finding_count: number;
}

export interface TableMapNode {
  table: string;
  query_count: number;
  rows_read: number;
  rows_written: number;
  finding_count: number;
}

export interface MapFindingNode {
  id: string;
  rule_id: string;
  class: RuleClass;
  endpoint: string;
  sql_fingerprint: string;
  summary: string;
  occurrences: number;
  attribution: Attribution | null;
}

export interface MapEdge {
  from: string;
  to: string;
  kind: MapEdgeKind;
  sql_count?: number;
  attribution_mix?: EdgeAttributionMix;
}

export interface WorkspaceMap {
  endpoints: EndpointMapNode[];
  background: BackgroundMapNode | null;
  tables: TableMapNode[];
  findings: MapFindingNode[];
  edges: MapEdge[];
}

export interface FindingDiffItem {
  rule_id: string;
  class: RuleClass;
  endpoint: string;
  route: string;
  sql_fingerprint: string;
  summary: string;
  occurrences: number;
}

export interface RouteComparison {
  endpoint: string;
  method: string;
  route: string;
  presence: RoutePresence;
  before_requests: number;
  after_requests: number;
  before_queries: number;
  after_queries: number;
  before_avg_queries_per_req: number;
  after_avg_queries_per_req: number;
  delta_avg_queries_per_req: number;
  before_p50_ms: number;
  after_p50_ms: number;
  delta_p50_ms: number;
  before_max_ms: number;
  after_max_ms: number;
  delta_max_ms: number;
  before_p95_db_ms: number;
  after_p95_db_ms: number;
  delta_p95_db_ms: number;
  before_rows_written: number;
  after_rows_written: number;
  delta_rows_written: number;
  findings_resolved: FindingDiffItem[];
  findings_open: FindingDiffItem[];
  findings_untested: FindingDiffItem[];
  findings_new: FindingDiffItem[];
}

export interface CompareTotals {
  before_requests: number;
  after_requests: number;
  before_queries: number;
  after_queries: number;
  before_avg_queries_per_req: number;
  after_avg_queries_per_req: number;
  delta_avg_queries_per_req: number;
  before_p50_ms: number;
  after_p50_ms: number;
  delta_p50_ms: number;
  before_max_ms: number;
  after_max_ms: number;
  delta_max_ms: number;
  before_p95_db_ms: number;
  after_p95_db_ms: number;
  delta_p95_db_ms: number;
  before_rows_written: number;
  after_rows_written: number;
  delta_rows_written: number;
  findings_resolved_count: number;
  findings_open_count: number;
  findings_untested_count: number;
  findings_new_count: number;
}

export interface CaptureCompareSide {
  capture_id: string;
  label: string;
  request_count: number;
  query_count: number;
  finding_count: number;
}

export interface CompareOutput {
  status: CompareStatus;
  message: string | null;
  before: CaptureCompareSide;
  after: CaptureCompareSide;
  endpoint_overlap_ratio: number;
  totals: CompareTotals;
  only_in_before: string[];
  only_in_after: string[];
  routes: RouteComparison[];
  findings_resolved: FindingDiffItem[];
  findings_open: FindingDiffItem[];
  findings_untested: FindingDiffItem[];
  findings_new: FindingDiffItem[];
}

/** One `METHOD route` running inside a step (parallel lane). */
export interface FlowLane {
  method: string;
  normalized_route: string;
  endpoint: string;
  hit_count: number;
  /** Requests of the capture behind this lane; empty for a manual step. */
  request_ids: string[];
}

/**
 * A Feature Flow step. `method`/`normalized_route`/`hit_count` mirror the first lane. Flows saved
 * before 07b-2 have no `lanes` or times, and manual steps have no times: read them through
 * `stepLanes()` in `flow/steps.ts`.
 */
export interface FlowStep {
  order: number;
  method: string;
  normalized_route: string;
  hit_count?: number;
  start_ts_ms?: number;
  end_ts_ms?: number;
  lanes?: FlowLane[];
}

export interface CanvasTextAnnotation {
  id: string;
  x: number;
  y: number;
  text: string;
  fontSize: number;
  fontWeight: number;
  color: string;
  isHeader?: boolean;
}

export interface FlowLayout {
  nodes?: Record<string, { x: number; y: number }>;
  canvas_texts?: CanvasTextAnnotation[];
}

export interface FeatureFlow {
  id: string;
  title: string;
  capture_id: string | null;
  capture_status: FlowCaptureStatus;
  steps: FlowStep[];
  layout: FlowLayout | null;
  created_ts_ms: number;
  updated_ts_ms: number;
}

/** Body of `PUT /api/flows/{id}`. */
export interface FlowWrite {
  title: string;
  capture_id: string | null;
  steps: FlowStep[];
  layout: FlowLayout | null;
}

export interface FeOrigin {
  id: string;
  trace_id: string;
  capture_id: string | null;
  page: string;
  action: string;
  element: string;
  component: string | null;
  call_site: string | null;
  dom_effect: string | null;
  ts_ms: number;
}

export interface ExplainSeqScan {
  relation: string;
  estimated_rows: number;
  total_cost: number;
  filter: string | null;
}

export interface ExplainResponse {
  sql: string;
  total_cost: number;
  seq_scans: ExplainSeqScan[];
  has_seq_scan_warning: boolean;
  recommendation: string | null;
  raw_plan: unknown;
}

export interface CatalogEndpoint {
  method: string;
  route: string;
  count: number;
  statuses: number[];
  avg_duration_ms: number;
  request_keys: string[];
  response_keys: string[];
}

export interface SecurityMatrixRow {
  endpoint: string;
  sensitive_fields: string[];
  redaction_hits: number;
  security_findings: string[];
}

export interface ApiCatalog {
  total_endpoints: number;
  endpoints: CatalogEndpoint[];
  security_matrix: SecurityMatrixRow[];
}

export type UiEvent =
  | {
      type: 'request_completed';
      ts_ms: number;
      capture_id: string | null;
      id: string;
      request_id: string;
      method: string;
      normalized_route: string;
      endpoint: string;
      status: number;
      start_ts_ms: number;
      end_ts_ms: number;
      duration_ms: number;
    }
  | {
      type: 'query_ingested';
      ts_ms: number;
      capture_id: string | null;
      count_unattributed: number;
    }
  | {
      type: 'request_settled';
      ts_ms: number;
      capture_id: string | null;
      request_id: string;
      revision: number;
      query_count: number;
      db_total_ms: number;
      attribution_mix: AttributionMix;
      findings_count: number;
      highest_severity: RuleClass | null;
      finding_ids: string[];
    }
  | {
      type: 'finding_detected';
      ts_ms: number;
      capture_id: string | null;
      finding_id: string;
      rule_id: string;
      class: RuleClass;
      endpoint: string;
      route: string;
      sql_fingerprint: string;
      summary: string;
    }
  | { type: 'capture_started'; ts_ms: number; capture_id: string; label: string }
  | {
      type: 'capture_stopped';
      ts_ms: number;
      capture_id: string;
      label: string;
      flow_id: string | null;
    }
  | { type: 'resync_needed'; dropped: number };
