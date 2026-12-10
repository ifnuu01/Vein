import type { UiEvent } from './types';

export type LiveState = 'live' | 'reconnecting';

const INITIAL_BACKOFF_MS = 1000;
const MAX_BACKOFF_MS = 10_000;

function isUiEvent(value: unknown): value is UiEvent {
  return (
    typeof value === 'object' &&
    value !== null &&
    'type' in value &&
    typeof (value as { type: unknown }).type === 'string'
  );
}

/**
 * Connects to the daemon's same-origin WebSocket (`/api/ws`) with exponential backoff reconnect.
 * Returns a cleanup function that closes the socket and cancels pending reconnects.
 */
export function connectLive(
  onEvent: (event: UiEvent) => void,
  onState?: (state: LiveState) => void
): () => void {
  if (typeof window === 'undefined') {
    return () => {};
  }

  let disposed = false;
  let socket: WebSocket | null = null;
  let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  let backoffMs = INITIAL_BACKOFF_MS;

  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  const url = `${proto}//${window.location.host}/api/ws`;

  function scheduleReconnect(): void {
    if (disposed || reconnectTimer !== null) return;
    onState?.('reconnecting');
    const delay = backoffMs;
    backoffMs = Math.min(backoffMs * 2, MAX_BACKOFF_MS);
    reconnectTimer = setTimeout(() => {
      reconnectTimer = null;
      connect();
    }, delay);
  }

  function connect(): void {
    if (disposed) return;

    try {
      socket = new WebSocket(url);
    } catch {
      scheduleReconnect();
      return;
    }

    socket.onopen = () => {
      if (disposed) {
        socket?.close();
        return;
      }
      backoffMs = INITIAL_BACKOFF_MS;
      onState?.('live');
    };

    socket.onmessage = (msg: MessageEvent<unknown>) => {
      if (typeof msg.data !== 'string') return;
      try {
        const parsed: unknown = JSON.parse(msg.data);
        if (isUiEvent(parsed)) {
          onEvent(parsed);
        }
      } catch {
        // Ignore malformed frames
      }
    };

    socket.onclose = () => {
      socket = null;
      scheduleReconnect();
    };

    socket.onerror = () => {
      // Browser fires onclose after onerror; ensure socket closes if still open.
      if (socket && socket.readyState === WebSocket.OPEN) {
        socket.close();
      }
    };
  }

  connect();

  return () => {
    disposed = true;
    if (reconnectTimer !== null) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
    if (socket) {
      socket.onopen = null;
      socket.onmessage = null;
      socket.onclose = null;
      socket.onerror = null;
      socket.close();
      socket = null;
    }
  };
}
