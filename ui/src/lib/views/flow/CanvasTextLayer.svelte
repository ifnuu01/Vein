<script lang="ts">
  import { tick } from 'svelte';
  import type { CanvasTextAnnotation } from '../../api/types';

  interface Props {
    texts: CanvasTextAnnotation[];
    selectedId: string | null;
    editingId: string | null;
    addTextMode: boolean;
    getZoom: () => number;
    onSelect: (id: string) => void;
    onStartEdit: (id: string) => void;
    onCommitEdit: (id: string, nextText: string) => void;
    onMove: (id: string, x: number, y: number, commit: boolean) => void;
  }

  let {
    texts,
    selectedId,
    editingId,
    addTextMode,
    getZoom,
    onSelect,
    onStartEdit,
    onCommitEdit,
    onMove
  }: Props = $props();

  let draftText = $state('');
  let editorEl = $state<HTMLTextAreaElement | null>(null);
  let lastEditingId = $state<string | null>(null);
  let justDragged = false;

  interface DragInfo {
    id: string;
    startClientX: number;
    startClientY: number;
    origX: number;
    origY: number;
    moved: boolean;
  }
  let dragInfo: DragInfo | null = null;

  function resizeEditor(el: HTMLTextAreaElement | null, text: string, fontSize: number): void {
    if (!el) return;
    const lines = (text || el.placeholder || '').split('\n');
    const maxChars = lines.reduce((acc, line) => Math.max(acc, line.length), 10);
    el.style.width = `${Math.max(150, Math.round(maxChars * (fontSize * 0.62) + 24))}px`;
    el.style.height = 'auto';
    if (el.scrollHeight > 0) {
      el.style.height = `${Math.max(fontSize + 10, el.scrollHeight)}px`;
    }
  }

  $effect(() => {
    if (editingId === lastEditingId) return;
    lastEditingId = editingId;
    if (!editingId) return;

    const item = texts.find((t) => t.id === editingId);
    draftText = item?.text ?? '';
    const fs = item?.fontSize ?? 13;

    void tick().then(() => {
      if (!editorEl) return;
      editorEl.focus();
      const len = editorEl.value.length;
      editorEl.setSelectionRange(len, len);
      resizeEditor(editorEl, draftText, fs);
    });
  });

  export function flushActiveEdit(): void {
    if (!editingId) return;
    onCommitEdit(editingId, draftText);
  }

  function startDrag(e: PointerEvent, item: CanvasTextAnnotation): void {
    if (e.button !== 0 || addTextMode || editingId === item.id) return;
    e.stopPropagation();

    dragInfo = {
      id: item.id,
      startClientX: e.clientX,
      startClientY: e.clientY,
      origX: item.x,
      origY: item.y,
      moved: false
    };

    const onPointerMove = (moveEvent: PointerEvent) => {
      if (!dragInfo) return;
      const dx = moveEvent.clientX - dragInfo.startClientX;
      const dy = moveEvent.clientY - dragInfo.startClientY;
      if (!dragInfo.moved && Math.hypot(dx, dy) > 3) {
        dragInfo.moved = true;
      }
      if (dragInfo.moved) {
        const z = getZoom() || 1;
        onMove(
          dragInfo.id,
          Math.round(dragInfo.origX + dx / z),
          Math.round(dragInfo.origY + dy / z),
          false
        );
      }
    };

    const onPointerUp = (upEvent: PointerEvent) => {
      window.removeEventListener('pointermove', onPointerMove);
      window.removeEventListener('pointerup', onPointerUp);
      if (!dragInfo) return;
      const finished = dragInfo;
      dragInfo = null;
      if (finished.moved) {
        justDragged = true;
        setTimeout(() => {
          justDragged = false;
        }, 40);
        const z = getZoom() || 1;
        const dx = upEvent.clientX - finished.startClientX;
        const dy = upEvent.clientY - finished.startClientY;
        onMove(
          finished.id,
          Math.round(finished.origX + dx / z),
          Math.round(finished.origY + dy / z),
          true
        );
      }
    };

    window.addEventListener('pointermove', onPointerMove);
    window.addEventListener('pointerup', onPointerUp);
  }
</script>

{#each texts as item (item.id)}
  {@const isEditing = editingId === item.id}
  {@const isSelected = selectedId === item.id}
  {@const textColor = item.color || 'var(--foreground)'}
  {#if isEditing}
    <div
      data-testid="canvas-text"
      data-canvas-text-id={item.id}
      style:left="{item.x}px"
      style:top="{item.y}px"
      style:font-size="{item.fontSize}px"
      style:font-weight={item.fontWeight}
      style:color={textColor}
      class="nopan nodrag absolute z-20 -mx-1.5 -my-0.5 rounded-[2px] border border-[#EA4B3E]/85 px-1.5 py-0.5 selectable"
    >
      <div class="relative">
        <textarea
          bind:this={editorEl}
          bind:value={draftText}
          rows={1}
          spellcheck={false}
          aria-label="Canvas text editor"
          placeholder="Ketik teks..."
          style:font-size="{item.fontSize}px"
          style:font-weight={item.fontWeight}
          style:color={textColor}
          class="borderless-input block min-w-[150px] resize-none overflow-hidden whitespace-pre border-0 bg-transparent p-0 leading-snug tracking-tight caret-[#EA4B3E] outline-none selectable"
          onpointerdown={(e) => e.stopPropagation()}
          onclick={(e) => e.stopPropagation()}
          onwheel={(e) => e.stopPropagation()}
          oninput={(e) => {
            resizeEditor(e.currentTarget, draftText, item.fontSize);
          }}
          onkeydown={(e) => {
            if (e.key === 'Escape' || ((e.ctrlKey || e.metaKey) && e.key === 'Enter')) {
              e.preventDefault();
              e.stopPropagation();
              onCommitEdit(item.id, draftText);
            }
          }}
        ></textarea>

        <span
          class="pointer-events-none absolute -top-1 -left-1 h-1.5 w-1.5 border border-[#EA4B3E]"
          style="background-color: var(--background);"
        ></span>
        <span
          class="pointer-events-none absolute -top-1 -right-1 h-1.5 w-1.5 border border-[#EA4B3E]"
          style="background-color: var(--background);"
        ></span>
        <span
          class="pointer-events-none absolute -bottom-1 -left-1 h-1.5 w-1.5 border border-[#EA4B3E]"
          style="background-color: var(--background);"
        ></span>
        <span
          class="pointer-events-none absolute -bottom-1 -right-1 h-1.5 w-1.5 border border-[#EA4B3E]"
          style="background-color: var(--background);"
        ></span>
      </div>
    </div>
  {:else}
    <div
      data-testid="canvas-text"
      data-canvas-text-id={item.id}
      role="button"
      tabindex={0}
      style:left="{item.x}px"
      style:top="{item.y}px"
      style:font-size="{item.fontSize}px"
      style:font-weight={item.fontWeight}
      style:color={textColor}
      class="nopan nodrag absolute -mx-1.5 -my-0.5 rounded-[2px] border px-1.5 py-0.5 {addTextMode
        ? 'pointer-events-none'
        : 'pointer-events-auto'} {isSelected
        ? 'z-10 cursor-grab border-[#EA4B3E]/80'
        : 'border-transparent hover:border-[var(--muted-foreground)]/45 cursor-grab'}"
      onpointerdown={(e) => startDrag(e, item)}
      onclick={(e) => {
        if (addTextMode) return;
        e.stopPropagation();
        if (justDragged) return;
        onSelect(item.id);
      }}
      ondblclick={(e) => {
        if (addTextMode) return;
        e.stopPropagation();
        onStartEdit(item.id);
      }}
      onkeydown={(e) => {
        if (e.key === 'Enter' || e.key === 'F2') {
          e.preventDefault();
          e.stopPropagation();
          onStartEdit(item.id);
        }
      }}
    >
      <div class="relative">
        <div class="whitespace-pre leading-snug tracking-tight">
          {item.text}
        </div>

        {#if isSelected}
          <span
            class="pointer-events-none absolute -top-1 -left-1 h-1.5 w-1.5 border border-[#EA4B3E]"
            style="background-color: var(--background);"
          ></span>
          <span
            class="pointer-events-none absolute -top-1 -right-1 h-1.5 w-1.5 border border-[#EA4B3E]"
            style="background-color: var(--background);"
          ></span>
          <span
            class="pointer-events-none absolute -bottom-1 -left-1 h-1.5 w-1.5 border border-[#EA4B3E]"
            style="background-color: var(--background);"
          ></span>
          <span
            class="pointer-events-none absolute -bottom-1 -right-1 h-1.5 w-1.5 border border-[#EA4B3E]"
            style="background-color: var(--background);"
          ></span>
        {/if}
      </div>
    </div>
  {/if}
{/each}
