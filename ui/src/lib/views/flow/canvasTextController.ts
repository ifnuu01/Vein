import type { CanvasTextAnnotation } from '../../api/types';

export function createCanvasTextAnnotation(pt: { x: number; y: number }): CanvasTextAnnotation {
  return {
    id: `txt_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`,
    x: Math.round(pt.x),
    y: Math.round(pt.y),
    text: '',
    fontSize: 13,
    fontWeight: 400,
    color: ''
  };
}

export function commitCanvasTextEdit(
  texts: readonly CanvasTextAnnotation[],
  id: string,
  rawText: string
): { texts: CanvasTextAnnotation[]; removedWithContent: boolean; kept: boolean } {
  const clean = rawText.replace(/\s+$/, '');
  const current = texts.find((t) => t.id === id);

  if (!clean.trim()) {
    const removedWithContent = Boolean(current && current.text.trim().length > 0);
    return {
      texts: texts.filter((t) => t.id !== id),
      removedWithContent,
      kept: false
    };
  }

  return {
    texts: texts.map((t) => {
      if (t.id !== id) return t;
      const changed = t.text !== clean;
      return {
        ...t,
        text: clean,
        ...(changed && t.isHeader ? { isHeader: false } : t.isHeader ? { isHeader: true } : {})
      };
    }),
    removedWithContent: false,
    kept: true
  };
}

export function moveCanvasText(
  texts: readonly CanvasTextAnnotation[],
  id: string,
  x: number,
  y: number
): CanvasTextAnnotation[] {
  return texts.map((t) => (t.id === id ? { ...t, x, y } : t));
}

export function updateCanvasTextStyle(
  texts: readonly CanvasTextAnnotation[],
  id: string,
  updater: (item: CanvasTextAnnotation) => CanvasTextAnnotation
): CanvasTextAnnotation[] {
  return texts.map((t) => (t.id === id ? updater(t) : t));
}

export function removeCanvasText(
  texts: readonly CanvasTextAnnotation[],
  id: string
): CanvasTextAnnotation[] {
  return texts.filter((t) => t.id !== id);
}

export function isTypingTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  const tag = target.tagName;
  return tag === 'INPUT' || tag === 'TEXTAREA' || target.isContentEditable;
}

export interface FlowWindowHandlersContext {
  getAddTextMode: () => boolean;
  setAddTextMode: (next: boolean) => void;
  getEditingTextId: () => string | null;
  getSelectedTextId: () => string | null;
  setSelectedTextId: (next: string | null) => void;
  getSelectedNodeId: () => string | null;
  setSelectedNodeId: (next: string | null) => void;
  canUndoTidy: () => boolean;
  flushActiveEdit: () => void;
  onUndo: () => void;
  onDeleteText: (id: string) => void;
  onToggleAddTextMode: () => void;
}

export function handleFlowPointerDown(e: PointerEvent, ctx: FlowWindowHandlersContext): void {
  const editingTextId = ctx.getEditingTextId();
  if (!editingTextId) return;
  const target = e.target;
  if (target instanceof Element) {
    if (target.closest(`[data-canvas-text-id="${editingTextId}"]`)) return;
    if (target.closest('[data-testid="text-style-toolbar"]')) return;
  }
  ctx.flushActiveEdit();
  if (
    target instanceof Element &&
    !target.closest('[data-testid="canvas-text"]') &&
    !target.closest('[data-testid="text-style-toolbar"]')
  ) {
    ctx.setSelectedTextId(null);
  }
}

export function handleFlowKeyDown(e: KeyboardEvent, ctx: FlowWindowHandlersContext): void {
  if (e.key === 'Escape') {
    if (ctx.getAddTextMode()) {
      ctx.setAddTextMode(false);
      return;
    }
    if (ctx.getEditingTextId()) {
      ctx.flushActiveEdit();
      return;
    }
    if (ctx.getSelectedTextId()) {
      ctx.setSelectedTextId(null);
      return;
    }
    if (ctx.getSelectedNodeId()) {
      ctx.setSelectedNodeId(null);
    }
    return;
  }

  if (isTypingTarget(e.target) || ctx.getEditingTextId() !== null) return;

  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'z') {
    if (ctx.canUndoTidy()) {
      e.preventDefault();
      ctx.onUndo();
    }
    return;
  }

  const selectedTextId = ctx.getSelectedTextId();
  if ((e.key === 'Delete' || e.key === 'Backspace') && selectedTextId) {
    e.preventDefault();
    ctx.onDeleteText(selectedTextId);
    return;
  }

  if (!e.ctrlKey && !e.metaKey && !e.altKey && e.key.toLowerCase() === 't') {
    e.preventDefault();
    ctx.onToggleAddTextMode();
  }
}
