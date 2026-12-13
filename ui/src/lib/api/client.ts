import type {
  ApiCatalog,
  Capture,
  CaptureListItem,
  ExplainResponse,
  FeatureFlow,
  FeOrigin,
  FlowWrite,
  CompareOutput,
  DaemonStatusResponse,
  Finding,
  RequestsPage,
  RuleMetaItem,
  UiRequestDetail,
  WorkspaceMap
} from './types';

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

export function extractTokenFromUrl(loc: Location): string | null {
  const params = new URLSearchParams(loc.search);
  const token = params.get('token');
  return token && token.trim().length > 0 ? token.trim() : null;
}

export function stripTokenFromUrl(): void {
  if (typeof window === 'undefined') return;
  const url = new URL(window.location.href);
  if (url.searchParams.has('token')) {
    url.searchParams.delete('token');
    const clean = `${url.pathname}${url.search}${url.hash}`;
    window.history.replaceState(null, '', clean || '/');
  }
}

async function assertOk(resp: Response): Promise<void> {
  if (resp.ok) return;
  let msg = resp.statusText || `HTTP ${resp.status}`;
  try {
    const data = (await resp.json()) as { error?: string };
    if (data.error) msg = data.error;
  } catch {
    // Fallback to status text
  }
  const code =
    resp.status === 401
      ? 'unauthorized'
      : resp.status === 409
        ? 'conflict'
        : `http_${resp.status}`;
  throw new ApiError(resp.status, code, msg);
}

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const resp = await fetch(url, {
    credentials: 'same-origin',
    ...init,
    headers: {
      Accept: 'application/json',
      ...(init?.body ? { 'Content-Type': 'application/json' } : {}),
      ...(init?.headers ?? {})
    }
  });

  await assertOk(resp);
  return (await resp.json()) as T;
}

async function requestText(url: string, init?: RequestInit): Promise<string> {
  const resp = await fetch(url, {
    credentials: 'same-origin',
    ...init
  });
  await assertOk(resp);
  return resp.text();
}

export const apiClient = {
  authenticateAndGetStatus(token?: string | null): Promise<DaemonStatusResponse> {
    const query = token ? `?token=${encodeURIComponent(token)}` : '';
    return requestJson<DaemonStatusResponse>(`/api/status${query}`);
  },
  getStatus(): Promise<DaemonStatusResponse> {
    return requestJson<DaemonStatusResponse>('/api/status');
  },
  getRules(): Promise<RuleMetaItem[]> {
    return requestJson<RuleMetaItem[]>('/api/rules');
  },
  getFindings(captureId?: string | null): Promise<Finding[]> {
    const params = new URLSearchParams();
    if (captureId) params.set('capture_id', captureId);
    const qs = params.toString();
    return requestJson<Finding[]>(`/api/findings${qs ? `?${qs}` : ''}`);
  },
  getRequests(opts: {
    captureId?: string | null;
    route?: string;
    cursor?: string | null;
    limit?: number;
  }): Promise<RequestsPage> {
    const params = new URLSearchParams();
    if (opts.captureId) params.set('capture_id', opts.captureId);
    if (opts.route) params.set('route', opts.route);
    if (opts.cursor) params.set('cursor', opts.cursor);
    if (opts.limit) params.set('limit', String(opts.limit));
    const qs = params.toString();
    return requestJson<RequestsPage>(`/api/requests${qs ? `?${qs}` : ''}`);
  },
  getRequestDetail(id: string): Promise<UiRequestDetail> {
    return requestJson<UiRequestDetail>(`/api/requests/${encodeURIComponent(id)}`);
  },
  getMap(captureId?: string | null): Promise<WorkspaceMap> {
    const qs = captureId ? `?capture_id=${encodeURIComponent(captureId)}` : '';
    return requestJson<WorkspaceMap>(`/api/map${qs}`);
  },
  getCaptures(): Promise<CaptureListItem[]> {
    return requestJson<CaptureListItem[]>('/api/captures?limit=50');
  },
  compareCaptures(before: string, after: string): Promise<CompareOutput> {
    const params = new URLSearchParams({ before, after });
    return requestJson<CompareOutput>(`/api/compare?${params.toString()}`);
  },
  startCapture(label: string): Promise<{ capture: Capture; stopped_previous: { capture_id: string; label: string } | null }> {
    return requestJson('/api/captures/start', { method: 'POST', body: JSON.stringify({ label }) });
  },
  /** Stops the active capture; with `createFlow` the daemon also stores a Feature Flow and returns its id. */
  stopCapture(createFlow: boolean): Promise<{ capture: Capture; flow_id: string | null }> {
    return requestJson('/api/captures/stop', {
      method: 'POST',
      body: JSON.stringify({ create_flow: createFlow })
    });
  },
  pinCapture(id: string, pinned: boolean): Promise<Capture> {
    return requestJson(`/api/captures/${encodeURIComponent(id)}/pin`, {
      method: 'POST',
      body: JSON.stringify({ pinned })
    });
  },
  /** Label must be 1..=80 characters (daemon returns 400 otherwise). */
  renameCapture(id: string, label: string): Promise<Capture> {
    return requestJson(`/api/captures/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify({ label })
    });
  },
  /** Throws `ApiError` with `code === 'conflict'` (409, "unpin first") when the capture is pinned. */
  deleteCapture(id: string): Promise<{ deleted: true; id: string }> {
    return requestJson(`/api/captures/${encodeURIComponent(id)}`, { method: 'DELETE' });
  },
  getFlows(): Promise<FeatureFlow[]> {
    return requestJson<FeatureFlow[]>('/api/flows');
  },
  getFlow(id: string): Promise<FeatureFlow> {
    return requestJson<FeatureFlow>(`/api/flows/${encodeURIComponent(id)}`);
  },
  /**
   * Creates or replaces a flow (`PUT` is an upsert: a new manual flow uses a client-made id).
   * Every field is replaced: pass the current `capture_id`, or the flow loses its capture.
   * Title 1..=120 characters; `layout` an object or null.
   */
  saveFlow(id: string, flow: FlowWrite): Promise<FeatureFlow> {
    return requestJson<FeatureFlow>(`/api/flows/${encodeURIComponent(id)}`, {
      method: 'PUT',
      body: JSON.stringify(flow)
    });
  },
  deleteFlow(id: string): Promise<{ deleted: true; id: string }> {
    return requestJson(`/api/flows/${encodeURIComponent(id)}`, { method: 'DELETE' });
  },
  getFeOrigins(captureId?: string | null, traceId?: string | null): Promise<FeOrigin[]> {
    const params = new URLSearchParams();
    if (captureId) params.set('capture_id', captureId);
    if (traceId) params.set('trace_id', traceId);
    const qs = params.toString();
    return requestJson<FeOrigin[]>(`/api/fe-origins${qs ? `?${qs}` : ''}`);
  },
  explainSql(sql: string): Promise<ExplainResponse> {
    return requestJson<ExplainResponse>('/api/explain', {
      method: 'POST',
      body: JSON.stringify({ sql })
    });
  },
  getCatalog(captureId?: string | null): Promise<ApiCatalog> {
    const params = new URLSearchParams({ format: 'json' });
    if (captureId) params.set('capture_id', captureId);
    return requestJson<ApiCatalog>(`/api/catalog?${params.toString()}`);
  },
  getReportMarkdown(capture: string, vs?: string | null): Promise<string> {
    const params = new URLSearchParams({ capture, format: 'markdown' });
    if (vs) params.set('vs', vs);
    return requestText(`/api/report?${params.toString()}`);
  },
  getReportHtml(capture: string, vs?: string | null): Promise<string> {
    const params = new URLSearchParams({ capture, format: 'html' });
    if (vs) params.set('vs', vs);
    return requestText(`/api/report?${params.toString()}`);
  },
  getExportOtlp(captureId: string): Promise<string> {
    const params = new URLSearchParams({ capture_id: captureId });
    return requestText(`/api/export/otlp?${params.toString()}`);
  }
};
