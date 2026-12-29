import type { Case, Gap } from "./types.ts";

/** Splits gaps into those linked to a claim or a suspicious event, and all the others. */
export function splitGaps(current: Case): { linked: Gap[]; other: Gap[] } {
  const inClaims = new Set(current.claims.flatMap((c) => c.gaps));
  const suspicious = new Set(current.events.filter((e) => e.score >= current.suspicious_score).map((e) => e.id));
  const isLinked = (g: Gap) => inClaims.has(g.id) || g.evidence.some((id) => suspicious.has(id));
  return { linked: current.gaps.filter(isLinked), other: current.gaps.filter((g) => !isLinked(g)) };
}
