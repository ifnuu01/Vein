import { getContext, setContext } from 'svelte';

export interface CanvasCallbacks {
  onToggleExpand?: (nodeId: string) => void;
}

const CANVAS_CB_KEY = Symbol('vein-canvas-callbacks');

export function setCanvasCallbacks(getCallbacks: () => CanvasCallbacks): void {
  setContext(CANVAS_CB_KEY, getCallbacks);
}

export function getCanvasCallbacks(): CanvasCallbacks {
  const getter = getContext<(() => CanvasCallbacks) | undefined>(CANVAS_CB_KEY);
  return getter ? getter() : {};
}
