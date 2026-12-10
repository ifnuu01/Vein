import type {
  Capture,
  CompareOutput,
  DaemonStatusResponse,
  Finding,
  RequestsPage,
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

  if (!resp.ok) {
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

  return (await resp.json()) as T;
}

export const apiClient = {
  authenticateAndGetStatus(token?: string | null): Promise<DaemonStatusResponse> {
    const query = token ? `?token=${encodeURIComponent(token)}` : '';
    return requestJson<DaemonStatusResponse>(`/api/status${query}`);
  },
  getStatus(): Promise<DaemonStatusResponse> {
    return requestJson<DaemonStatusResponse>('/api/status');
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
  getCaptures(): Promise<Capture[]> {
    return requestJson<Capture[]>('/api/captures?limit=50');
  },
  compareCaptures(before: string, after: string): Promise<CompareOutput> {
    const params = new URLSearchParams({ before, after });
    return requestJson<CompareOutput>(`/api/compare?${params.toString()}`);
  },
  async getReportMarkdown(capture: string, vs?: string | null): Promise<string> {
    const params = new URLSearchParams({ capture, format: 'markdown' });
    if (vs) params.set('vs', vs);
    const resp = await fetch(`/api/report?${params.toString()}`, {
      credentials: 'same-origin'
    });
    if (!resp.ok) {
      throw new ApiError(resp.status, `http_${resp.status}`, `Report failed (${resp.status})`);
    }
    return resp.text();
  }
};
