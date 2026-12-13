/**
 * Fan-out of the single `/api/ws` connection (owned by `ShellOverlays`) to views that need every
 * event, such as the live recording canvas. After a reconnect the shell emits a synthetic
 * `resync_needed`, because events sent while disconnected are lost.
 */
import type { UiEvent } from '../api/types';

export type LiveListener = (event: UiEvent) => void;

export interface LiveBus {
  emit(event: UiEvent): void;
  subscribe(listener: LiveListener): () => void;
}

export function createLiveBus(): LiveBus {
  const listeners = new Set<LiveListener>();
  return {
    emit(event) {
      for (const l of listeners) l(event);
    },
    subscribe(listener) {
      listeners.add(listener);
      return () => listeners.delete(listener);
    }
  };
}
