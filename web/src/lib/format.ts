import type { Assessment, Case, Clock, Gap, Source, Stage, Status } from "./types.ts";

export const STATUS_LABEL: Record<Status, string> = {
  corroborated: "Corroborated", single_source: "Single source", not_proven: "Not proven",
};
export const SOURCE_LABEL: Record<Source | "splunk", string> = {
  auth: "Login log", file: "File log", process: "Program log", network: "Firewall log", other: "Other log", windows: "Windows event file", splunk: "Splunk export",
};
/** Windows events say which log of which computer they are from. */
export const logName = (x: { source: Source; log?: string }) => x.log ?? SOURCE_LABEL[x.source];
/** Names as shown on attack.mitre.org, content v20.2. */
export const ATTACK_NAME: Record<string, string> = {
  T1110: "Brute Force", "T1110.001": "Password Guessing", "T1110.003": "Password Spraying", "T1558.003": "Kerberoasting", T1078: "Valid Accounts", T1213: "Data from Information Repositories",
  T1486: "Data Encrypted for Impact", T1490: "Inhibit System Recovery",
  T1560: "Archive Collected Data", "T1565.001": "Stored Data Manipulation",
};
export const VERDICT_LABEL: Record<Assessment["verdict"], string> = {
  attack: "Likely attack", review: "Unusual, needs review", nothing: "Nothing unusual found", unknown: "Cannot be judged",
};
/** The three cards. Only a likely attack says "got in": nobody else is treated as an intruder. */
export const stages = (verdict: Assessment["verdict"]): { stage: Stage; title: string }[] => [
  { stage: "entry", title: verdict === "attack" ? "How they got in" : "How they signed in" },
  { stage: "action", title: "What they did" },
  { stage: "impact", title: "What was affected" },
];
export const HOW_NOTICED: Record<Gap["kind"], string> = {
  record_number: "The numbers in this log skip",
  silence: "This log goes quiet while others stay busy",
  orphan: "Other logs recorded something this log did not",
};

const formatter = new Intl.DateTimeFormat("en-GB", {
  timeZone: "Asia/Kolkata", day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit", second: "2-digit",
});
const clock = new Intl.DateTimeFormat("en-GB", {
  timeZone: "Asia/Kolkata", hour: "2-digit", minute: "2-digit", second: "2-digit",
});
export const istClock = (ms: number) => clock.format(ms);
const day = new Intl.DateTimeFormat("en-GB", { timeZone: "Asia/Kolkata", day: "2-digit", month: "short" });
export const istDay = (ms: number) => day.format(ms);
export const ist = (utc: string) => `${formatter.format(new Date(utc)).replace(",", "")} IST`;

export const plural = (n: number, word: string) => `${n.toLocaleString("en-IN")} ${word}${n === 1 ? "" : "s"}`;

/** The clock check of a case in one sentence. */
export function clockLine(current: Case): string {
  if (current.kind !== "windows") return clockSentence(current.clocks.find((c) => c.source === "network"));
  const others = current.clocks.filter((c) => c.status !== "reference");
  if (!others.length) return "Only one computer in this file, so there was no second clock to check";
  const checked = others.filter((c) => c.status === "compared").length;
  return `Clocks of ${checked} of ${plural(others.length, others.every((c) => c.host?.startsWith("firewall ")) ? "firewall" : "other computer")} compared with ${current.clocks.find((c) => c.status === "reference")?.host}`;
}

/** The firewall clock in one sentence, from real values only. */
export function clockSentence(clock: Clock | undefined): string {
  if (!clock) return "No firewall log in this case, so there was no second clock to check";
  if (clock.status === "estimated") {
    const off = Math.abs(clock.clock_fix_s);
    return `Firewall clock about ${off} seconds ${clock.clock_fix_s < 0 ? "fast" : "slow"}, estimated by time only`;
  }
  const pairs = `${clock.pairs ?? 0} matching pair${clock.pairs === 1 ? "" : "s"}`;
  if (clock.status !== "corrected") return `Firewall clock not verified: only ${pairs} found`;
  if (clock.clock_fix_s === 0) return `Firewall clock agrees with the login log, from ${pairs}`;
  const size = Math.abs(clock.clock_fix_s);
  return `Firewall clock ${size} second${size === 1 ? "" : "s"} ${clock.clock_fix_s < 0 ? "fast" : "slow"}, from ${pairs}`;
}
