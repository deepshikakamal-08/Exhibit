import type { Clock, Gap, Source, Stage, Status } from "./types.ts";

export const STATUS_LABEL: Record<Status, string> = {
  corroborated: "Corroborated", single_source: "Single source", not_proven: "Not proven",
};
export const SOURCE_LABEL: Record<Source, string> = {
  auth: "Login log", file: "File log", process: "Process log", network: "Firewall log",
};
export const STAGES: { stage: Stage; title: string }[] = [
  { stage: "entry", title: "How they got in" },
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
export const ist = (utc: string) => `${formatter.format(new Date(utc)).replace(",", "")} IST`;

export const plural = (n: number, word: string) => `${n.toLocaleString("en-IN")} ${word}${n === 1 ? "" : "s"}`;

/** The firewall clock in one sentence, from real values only. */
export function clockSentence(clock: Clock | undefined): string {
  if (!clock) return "No firewall log in this case, so there was no second clock to check";
  const pairs = `${clock.pairs ?? 0} matching pair${clock.pairs === 1 ? "" : "s"}`;
  if (clock.status !== "corrected") return `Firewall clock not verified: only ${pairs} found`;
  if (clock.clock_fix_s === 0) return `Firewall clock agrees with the login log, from ${pairs}`;
  const size = Math.abs(clock.clock_fix_s);
  return `Firewall clock ${size} second${size === 1 ? "" : "s"} ${clock.clock_fix_s < 0 ? "fast" : "slow"}, from ${pairs}`;
}
