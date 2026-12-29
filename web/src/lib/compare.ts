// Display only. Compares two finished results in the browser. The engine never sees an earlier run.
import type { Case, Claim, Stage, Status } from "./types.ts";

export interface Change { stage: Stage; text: string; from: Status | null; to: Status; gone: boolean }

/** The same claim can be worded slightly differently between runs: counts, sizes and the time-only remark change. */
export function claimKey(c: Claim): string {
  return `${c.stage}|${c.text
    .replace(" The address was matched by time only.", "")
    .replace(/ \([^()]*\)\.$/, ".")
    .replace(/\b\d+ (failed login|time|evidence gap)s?\b/g, "# $1")
    .replace(/(# failed login from \S+) for: .*$/, "$1")}`;
}

export function compareRuns(before: Case, after: Case): Change[] {
  const old = new Map(before.claims.map((c) => [claimKey(c), c]));
  const now = new Map(after.claims.map((c) => [claimKey(c), c]));
  const changes: Change[] = [];
  for (const [key, was] of old) {
    const is = now.get(key);
    if (is && is.status !== was.status) {
      changes.push({ stage: is.stage, text: is.text, from: was.status, to: is.status, gone: false });
    } else if (!is && was.status !== "not_proven") {
      // The new logs no longer support this claim at all, so in this run it is not proven
      changes.push({ stage: was.stage, text: was.text, from: was.status, to: "not_proven", gone: true });
    }
  }
  for (const [key, is] of now) {
    if (!old.has(key)) changes.push({ stage: is.stage, text: is.text, from: null, to: is.status, gone: false });
  }
  // What can no longer be proven comes first, new findings last
  const rank = (c: Change) => (c.from === null ? 2 : c.to === "not_proven" ? 0 : 1);
  return changes.sort((a, b) => rank(a) - rank(b));
}

const HEADLINE: Record<Stage, string[]> = {
  entry: ["T1078"], action: ["T1565.001", "T1560", "T1213"], impact: ["T1565.001"],
};

/** The claim shown largest on a card. If the key fact is not supported, the card leads with what is not proven. */
export function headline(claims: Claim[], stage: Stage): Claim | undefined {
  const own = claims.filter((c) => c.stage === stage);
  for (const id of HEADLINE[stage]) {
    const match = own.find((c) => c.attack_ids.includes(id));
    if (match) return match;
  }
  return own.find((c) => c.status === "not_proven") ?? own[0];
}
