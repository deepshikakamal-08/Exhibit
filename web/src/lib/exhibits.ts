import type { Case } from "./types.ts";

/** Numbers every log line that a claim cites, in time order: Exhibit 1, 2, 3... Valid for this run only. */
export function numberExhibits(current: Case): Map<string, number> {
  const cited = new Set(current.claims.flatMap((c) => c.evidence));
  return new Map(current.events.filter((e) => cited.has(e.id)).map((e, i) => [e.id, i + 1]));
}
