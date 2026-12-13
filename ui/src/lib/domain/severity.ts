import type { RuleClass } from '../api/types';

export interface SeverityMeta {
  label: string;
  color: string;
  badgeTextClass: string;
  order: number;
}

const SEVERITY_MAP: Record<RuleClass, SeverityMeta> = {
  critical: {
    label: 'Critical',
    color: '#EF4444',
    badgeTextClass: 'text-[#EF4444]',
    order: 0
  },
  high: {
    label: 'High',
    color: '#F59E0B',
    badgeTextClass: 'text-[#F59E0B]',
    order: 1
  },
  performance: {
    label: 'Perf',
    color: 'var(--muted-foreground)',
    badgeTextClass: 'text-[var(--muted-foreground)]',
    order: 2
  }
};

export function severityMeta(klass: RuleClass): SeverityMeta {
  return SEVERITY_MAP[klass];
}

export function severityRank(klass: RuleClass | null | undefined): number {
  return klass ? SEVERITY_MAP[klass].order : 99;
}

export function methodColor(method: string): string {
  switch (method.toUpperCase()) {
    case 'GET':
      return '#10B981';
    case 'POST':
      return '#F59E0B';
    case 'PUT':
    case 'PATCH':
      return '#3B82F6';
    case 'DELETE':
      return '#EF4444';
    default:
      return '#8A93A5';
  }
}

export function formatEndpoint(method: string | undefined, route: string): string {
  const m = (method ?? '').trim().toUpperCase();
  if (!m) return route;
  return route.startsWith(`${m} `) ? route : `${m} ${route}`;
}
