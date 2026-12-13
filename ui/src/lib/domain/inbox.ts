/**
 * Findings inbox meaning (C2): grouping, ordering and the "Copy for AI" text.
 * Every number comes from the API row; nothing here estimates or rescales a value.
 */
import type { AuditPack, Finding, RuleClass } from '../api/types';
import { formatAttributionLabel } from './attribution';
import { severityMeta, severityRank } from './severity';

export type CoreAuditPack = Exclude<AuditPack, 'other'>;

export const AUDIT_PACK_META: Record<CoreAuditPack, { label: string }> = {
  security: { label: 'Security' },
  integrity: { label: 'Integrity' },
  performance: { label: 'PG & ORM' },
  hygiene: { label: 'Hygiene' },
  ai_agentic: { label: 'AI Agentic' }
};

export const CORE_AUDIT_PACKS: readonly CoreAuditPack[] = [
  'security',
  'integrity',
  'performance',
  'hygiene',
  'ai_agentic'
];

const KNOWN_AUDIT_PACKS = new Set<string>([...CORE_AUDIT_PACKS, 'other']);

export interface RouteGroup {
  /** `METHOD route` (K11). */
  endpoint: string;
  method: string;
  route: string;
  highest: RuleClass;
  /** Sum of `occurrences` of the findings in the group. */
  occurrences: number;
  findings: Finding[];
}

export const findingEndpoint = (f: Finding): string =>
  f.method.trim() === '' ? f.route : `${f.method.toUpperCase()} ${f.route}`;

const bySeverityThenOccurrences = (a: Finding, b: Finding): number =>
  severityRank(a.class) - severityRank(b.class) || b.occurrences - a.occurrences;

/**
 * Groups per endpoint. Groups sort by their worst severity, then total occurrences (desc), then
 * endpoint text for a stable order; findings inside a group sort the same way.
 */
export function groupFindingsByRoute(findings: readonly Finding[]): RouteGroup[] {
  const map = new Map<string, Finding[]>();
  for (const f of findings) {
    const key = findingEndpoint(f);
    const list = map.get(key);
    if (list) list.push(f);
    else map.set(key, [f]);
  }
  const groups: RouteGroup[] = [];
  for (const [endpoint, list] of map) {
    const sorted = [...list].sort(bySeverityThenOccurrences);
    const first = sorted[0];
    if (!first) continue;
    groups.push({
      endpoint,
      method: first.method,
      route: first.route,
      highest: first.class,
      occurrences: sorted.reduce((n, f) => n + f.occurrences, 0),
      findings: sorted
    });
  }
  return groups.sort(
    (a, b) =>
      severityRank(a.highest) - severityRank(b.highest) ||
      b.occurrences - a.occurrences ||
      a.endpoint.localeCompare(b.endpoint)
  );
}

/** Counts per severity for the inbox header, straight from the rows. */
export function countBySeverity(findings: readonly Finding[]): Record<RuleClass, number> {
  const out: Record<RuleClass, number> = { critical: 0, high: 0, performance: 0 };
  for (const f of findings) out[f.class] += 1;
  return out;
}

/** Audit pack for a finding, falling back to `'other'` when absent or unrecognized. */
export function findingPack(f: Finding): AuditPack {
  return f.pack && KNOWN_AUDIT_PACKS.has(f.pack) ? f.pack : 'other';
}

/** Counts per audit pack straight from the finding rows. */
export function countByPack(findings: readonly Finding[]): Record<AuditPack, number> {
  const out: Record<AuditPack, number> = {
    security: 0,
    integrity: 0,
    performance: 0,
    hygiene: 0,
    ai_agentic: 0,
    other: 0
  };
  for (const f of findings) out[findingPack(f)] += 1;
  return out;
}

/** Filters findings by audit pack (`'all'` returns all rows). */
export function filterByPack(findings: readonly Finding[], pack: 'all' | AuditPack): Finding[] {
  if (pack === 'all') return [...findings];
  return findings.filter((f) => findingPack(f) === pack);
}

/**
 * Markdown for `Copy for AI`: what, where, why and the fix exactly as the rule wrote them, the SQL
 * pattern, and the raw evidence JSON (already redacted by the daemon). No invented confidence.
 */
export function findingToAiMarkdown(f: Finding): string {
  const lines = [
    `## ${severityMeta(f.class).label}: ${f.rule_id} on \`${findingEndpoint(f)}\``,
    '',
    f.summary,
    '',
    `- Occurrences: ${f.occurrences}`,
    `- Attribution: ${formatAttributionLabel(f.attribution)}`,
    `- Capture: ${f.capture_id ?? 'rolling buffer (no capture)'}`
  ];
  if (f.standards && f.standards.length > 0) {
    lines.push(`- Standards: ${f.standards.join(', ')}`);
  }
  lines.push('', '### Why', f.why, '', '### Recommended fix', f.fix_direction);
  if (f.sql_fingerprint !== '') {
    lines.push('', '### SQL pattern', '```sql', f.sql_fingerprint, '```');
  }
  lines.push('', '### Evidence', '```json', JSON.stringify(f.evidence, null, 2), '```');
  return lines.join('\n');
}
