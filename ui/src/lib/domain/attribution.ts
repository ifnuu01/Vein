import type { Attribution, AttributionCandidate, AttributionMix } from '../api/types';

export function formatAttributionLabel(
  attribution: Attribution | null | undefined,
  candidates?: AttributionCandidate[]
): string {
  if (!attribution) return 'unknown';
  if (attribution === 'ambiguous') {
    const count = candidates?.length ?? 0;
    return count > 0
      ? `ambiguous · ${count} ${count === 1 ? 'candidate' : 'candidates'}`
      : 'ambiguous';
  }
  return attribution;
}

export function formatCandidateOverlap(candidate: AttributionCandidate): string {
  return `${candidate.normalized_route} (${candidate.overlap_ms} ms)`;
}

export function formatAttributionMixSummary(mix: AttributionMix): string {
  return `exact ${mix.exact} · likely ${mix.likely} · ambiguous ${mix.ambiguous}`;
}
