import type { Case, Gap, LogEvent } from "./types.ts";

/** Lines of the actions the engine marked as suspicious, or as unusual. */
export function flaggedEvents(current: Case): LogEvent[] {
  const ids = new Set(current.actions.filter((a) => a.verdict).flatMap((a) => a.events));
  return current.events.filter((e) => ids.has(e.id));
}

/** Splits gaps into those linked to a claim or an unusual event, and all the others. */
export function splitGaps(current: Case): { linked: Gap[]; other: Gap[] } {
  const inClaims = new Set(current.claims.flatMap((c) => c.gaps));
  const flagged = new Set(flaggedEvents(current).map((e) => e.id));
  const isLinked = (g: Gap) => inClaims.has(g.id) || g.evidence.some((id) => flagged.has(id));
  return { linked: current.gaps.filter(isLinked), other: current.gaps.filter((g) => !isLinked(g)) };
}
