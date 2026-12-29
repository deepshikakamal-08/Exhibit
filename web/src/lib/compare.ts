// Display only. Compares two finished results in the browser. The engine never sees an earlier run.
import type { Case, Claim, Stage, Status } from "./types.ts";

/** All that is kept of an earlier run. */
export type EarlierRun = Pick<Case, "created_utc" | "claims">;

export interface Change { stage: Stage; text: string; from: Status | null; to: Status; gone: boolean }

/** The same claim can be worded slightly differently between runs: counts, times and sizes change as lines come and go. */
export function claimKey(c: Claim): string {
  let text = c.text;
  // A claim can move between "review" and the cards when a sign of attack appears or is lost. It is still the same claim
  const stage = c.stage !== "review" ? c.stage : / logged in at |^(The|Where the) login by /.test(text) ? "entry" : "action";
  if (stage !== "entry") {
    // Merged claims list every time, for example "2 times at 15:52:12 and 15:52:19 IST on 29 Dec 2026"
    text = text.replace(/(,? \d+ times?)?,? at \d\d.*$/, "").replace("changed a mark", "changed marks");
  }
  return `${stage}|${text
    .replace(/\b\d+ (failed login|time|evidence gap)s?\b/g, "# $1")
    .replace(/(# failed login from \S+) for: .*$/, "$1")
    .replace(/^# failed login using .* came from the same address/, "# failed login and a later login came from the same address")}`;
}

export function compareRuns(before: EarlierRun, after: EarlierRun): Change[] {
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
  review: [], entry: ["T1110", "T1078"], action: ["T1565.001", "T1560", "T1213"], impact: ["T1565.001"],
};

/** The claim shown largest on a card. If the key fact is not supported, the card leads with what is not proven. */
export function headline(claims: Claim[], stage: Stage): Claim | undefined {
  const own = claims.filter((c) => c.stage === stage);
  for (const id of HEADLINE[stage]) {
    const match = own.find((c) => c.attack_ids.includes(id));
    if (match) return match;
  }
  return (stage === "entry" ? own.find((c) => c.status === "not_proven") : undefined) ?? own[0];
}
