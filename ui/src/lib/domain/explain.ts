import type { EnrichedQueryEvent } from '../api/types';
import type { CanvasNode } from '../canvas/types';

/** Returns trimmed SQL when it starts with `SELECT` (case-insensitive), otherwise `null`. */
export function isExplainableSelectSql(sql: string | null | undefined): string | null {
  if (!sql) return null;
  const trimmed = sql.trim();
  if (!trimmed) return null;
  return /^select\b/i.test(trimmed) ? trimmed : null;
}

/** Resolves explainable `SELECT` SQL for a selected SQL pattern node or query event. */
export function resolvePatternExplainSql(
  selectedNode: CanvasNode | null | undefined,
  selectedQuery: EnrichedQueryEvent | null | undefined
): string | null {
  const kind = selectedNode?.data.kind as string | undefined;
  const isPattern = kind === 'pattern' || kind === 'sql_pattern';
  if (!isPattern && !selectedQuery) return null;
  const candidate =
    selectedQuery?.sql_normalized ||
    selectedQuery?.sql_fingerprint ||
    selectedNode?.data.label ||
    '';
  return isExplainableSelectSql(candidate);
}
