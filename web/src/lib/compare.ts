// Display only. Compares the findings of two finished runs in the browser. The analysis never sees an earlier run.
import type { Case, Claim, Stage, Status } from "./types.ts";

/** All that is kept of an earlier run. */
export type EarlierRun = Pick<Case, "created_utc" | "claims"> & { id?: string };

export interface Change { stage: Stage; text: string; from: Status | null; to: Status; gone: boolean }

/** The same claim can be worded slightly differently between runs: counts, times and sizes change as lines come and go. */
export function claimKey(c: Claim): string {
  let text = c.text;
  if (c.topic === "unusual") {
    // "staff02 changed marks 40 times in 4 minutes on 28 Dec 2026. ...": who, what, which day, and which kind. The numbers may change
    return `unusual|${text.replace(/ \d.*$/, "")}|${/\d\d [A-Z][a-z]{2} \d{4}/.exec(text)?.[0]}|${text.includes("nobody works")}`;
  }
  if (c.topic === "sigma") {
    // The same rule, computer and account. The title of a rule may itself hold numbers or times
    return `sigma|${c.rule?.id}|${text.slice(text.lastIndexOf('" matches')).replace(/ [\d,]+ (program start|line)s?/, "").replace(/ (at|between) \d\d.*$/, "")}`;
  }
  if (c.stage !== "entry") {
    // Merged claims list every time, for example "2 times at 15:52:12 and 15:52:19 IST on 29 Dec 2026"
    text = text.replace(/(,? \d+ times?)?,? (at|between) \d\d.*$/, "").replace("changed a mark", "changed marks");
  }
  return `${c.stage}|${text
    .replace(/\b\d+ (failed login|time|evidence gap|log line)s?\b/g, "# $1")
    .replace(/names \d+ different marks in \d+ of/, "names # different marks in # of")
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

const LEAD: Record<Stage, string[]> = {
  entry: ["guessing", "spraying", "login", "document"], action: ["edit", "download", "view", "tickets", "recovery", "program", "shares"], impact: ["ransom", "edit", "download", "account", "files"],
};

/** The claim shown largest on a card. If the key fact is not supported, the card leads with what is not proven. */
export function headline(claims: Claim[], stage: Stage): Claim | undefined {
  const own = claims.filter((c) => c.stage === stage);
  for (const topic of LEAD[stage]) {
    const match = own.find((c) => c.topic === topic && c.status !== "not_proven");
    if (match) return match;
  }
  return (stage === "entry" ? own.find((c) => c.status === "not_proven") : undefined) ?? own[0];
}

/** Text that looks like an instruction to an AI has a section of its own, whatever the assessment is. */
export const aiText = (c: Case): Claim[] => c.claims.filter((x) => x.topic === "ai_text");

/** Logging that was switched off, cleared or moved. Shown right below the assessment. */
export const loggingOff = (c: Case): Claim[] => c.claims.filter((x) => x.topic === "logging");

/** Matches of public rules are leads. They have a section of their own, so nobody reads them as what happened. */
export const ruleMatches = (c: Case): Claim[] => c.claims.filter((x) => x.topic === "sigma");

/** The cards tell one story. Next to a likely attack, unusual activity by others is shown in its own section. */
export const onCards = (c: Case): Claim[] =>
  c.claims.filter((x) => x.topic !== "ai_text" && x.topic !== "sigma" && x.topic !== "logging" && (c.assessment.verdict !== "attack" || !x.review));
