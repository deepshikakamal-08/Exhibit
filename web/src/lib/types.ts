// The same shapes the engine returns. See engine/models.py

/** "other" and "windows" only come from a Windows event file: a line that is not read, and the file itself. */
export type Source = "auth" | "file" | "process" | "network" | "other" | "windows";
export type Status = "corroborated" | "single_source" | "not_proven";
export type Stage = "entry" | "action" | "impact";

export interface LogEvent {
  id: string; source: Source; host: string | null; user: string | null;
  raw_time: string; time_utc: string; clock_fix_s: number; record_no: number | null;
  action: string | null; object: string | null; src_ip: string | null; dst_ip: string | null;
  port: number | null; pid: number | null; ppid: number | null;
  score: number; reasons: string[]; file: string; line: number; raw: string;
  log?: string; // Windows event files: which log of which computer
}

export interface Gap {
  id: string; source: Source; kind: "record_number" | "silence" | "orphan";
  after_event: string | null; before_event: string | null; missing_count: number; note: string; evidence: string[];
  log?: string;
}

export interface Claim {
  id: string; stage: Stage; text: string; status: Status;
  evidence: string[]; gaps: string[]; attack_ids: string[]; why: string;
  topic: string;   // guessing | login | view | edit | download, for the main facts. unusual: an amount or hour that stands out. ai_text: text that looks like an instruction to an AI
  review: boolean; // about unusual activity that nothing marks as an attack
  rule?: SigmaRule; // topic sigma: the public rule behind it
}

/** What the author of a public detection rule says about it. See engine/windows/sigma */
export interface SigmaRule { title: string; id: string; author: string; level: "medium" | "high" | "critical"; link: string; attack_ids: string[]; innocent: string[] }
export interface SigmaUse { loaded: number; skipped: number; reasons: { text: string; count: number }[]; commit: string; problem: string; unchecked: number; left_out: number }

/** Matches of rules of level medium. Not findings: no proof label, and they change nothing else. See engine/windows/weaker.py */
export interface Weaker { loaded: number; skipped: number; problem: string; unchecked: number; found: number; leads: WeakLead[] }
export interface WeakLead { rule: SigmaRule; host: string; count: number; events: string[]; lines: string[] }

export interface Clock {
  source: Source; status: "reference" | "assumed" | "compared" | "corrected" | "estimated" | "not_verified";
  clock_fix_s: number; pairs: number | null; matches?: number; note: string;
  ahead_s?: number | null; // compared: the difference to the reference. No time was moved
  host?: string; // Windows event files: one clock for each computer
}

export interface CaseFile {
  name: string; source: Source | "unknown" | "splunk"; events: number; size: number; note?: string;
  not_copied?: boolean; left_out?: { text: string; count: number }[]; // Splunk exports: only hashed, and what was not read
  other_events?: number; checked_events?: number; other_kinds?: { log: string; event_id: number; count: number; checked?: boolean }[]; copies?: number; // Windows event files
  bad_lines: { line: number; reason: string; raw: string }[]; // the first 50
  bad_lines_total: number;
  sha256: string; sha256_now: string | null; hash_ok: boolean;
}

/** Lines the engine joined as one action. The board draws these links and no others. */
export interface Action {
  id: string; kind: string | null; user: string | null; time_utc: string;
  result: string | null; events: string[]; gaps: string[]; network_by_time_only: boolean;
  verdict: "guessing" | "attack" | "review" | null;
  text?: string;
}

export type StepName = "read" | "clocks" | "gaps" | "claims";
export type Counts = Partial<Record<StepName, number>>;

export interface LiveLog { name: string; source: Source; found: boolean; lines: number; last_event_utc: string | null }

/** A log that is absent, empty or mostly gone, and what is wrong with it. */
export interface LostLog { source: Source; state: string }

/** Defence Mode: one innocent explanation, and what the logs say about it. `settle` is empty when it is ruled out. */
export interface Explanation {
  name: string; state: "fits" | "weakened" | "ruled_out"; why: string; evidence: string[]; settle: string;
}
export interface Challenge { claim: string; explanations: Explanation[]; not_relevant: string[] }

/** Was it an attack? A judgement, kept apart from the claims. "unknown": a log is lost. */
export interface Assessment { verdict: "attack" | "review" | "nothing" | "unknown"; reasons: string[]; note: string }

/** A work session only ML finds unusual. Not a finding, so it has no proof label. See engine/coordinator.py */
export interface Note {
  id: string; user: string; title: string; text: string; habit: string; evidence: string[];
  numbers: { name: string; value: number; usual: number; often_up_to: number }[];
}
/** What ML adds. The rules alone decide the assessment. "off": rules only, and `text` says why. */
export interface SecondOpinion { state: "agree" | "only_rules" | "worth_a_look" | "quiet" | "off"; text: string; notes: Note[] }

/** One program of a chain, see engine/windows/chains.py. `from`: the steps that started it or wrote its file. */
export interface ChainStep {
  step: number; time_utc: string | null; program: string; user: string | null; event: string | null; from: number[]; link: string;
  did: { text: string; events: string[] }[];
}

export interface Case {
  kind?: "windows"; // absent for exam portal logs
  id: string; created_utc: string; suspicious_score: number; lost_logs: LostLog[];
  files: CaseFile[]; events: LogEvent[]; clocks: Clock[]; gaps: Gap[]; claims: Claim[]; challenges: Challenge[]; actions: Action[]; assessment: Assessment;
  sigma?: SigmaUse; // Windows event files
  weaker?: Weaker; // Windows event files, not in cases stored before it was added
  chains?: { id: string; host: string; steps: ChainStep[]; left_out: number }[]; // Windows event files with Sysmon lines
  ml?: SecondOpinion; // absent in cases stored before ML was added
  // The browser gets the findings and the lines they need. All other lines come in pages. See engine/brief.py
  counts: { events: number; flagged: number; gaps: number; actions: number; sources: Partial<Record<Source, number>> };
  marks: [id: string, source: Source, time: number, line: number, main: 0 | 1][]; // dots for the board, for lines that are not in `events`
  known: { user: string[]; action: string[]; log: string[]; from: string | null; to: string | null };
  saved: boolean; not_saved_because: string;
}

/** Lines of the previous run that are gone. The engine compares the two finished runs, see engine/missing.py */
export interface Missing {
  total: number; // `lines` has at most the first 200
  lines: { source: Source; line: number; raw: string; time_utc: string; action: string | null; gap: string | null }[];
  actions: Action[]; gaps: Gap[]; events: LogEvent[]; // what the board needs to draw them, also when it did not come with the case
}

/** One page of lines, in time order. */
export interface LogPage { events: LogEvent[]; total: number; page: number; pages: number; size: number }

export interface PastCase { id: string; created_utc: string; kind: "windows" | null; names: string[]; verdict: Assessment["verdict"]; lines: number; findings: number }
export interface PastCases { cases: PastCase[]; total: number }

/** One sentence of the report. Only `text` can come from the AI, everything else is the engine's. */
export interface ReportLine {
  id: string; text: string; by: "ai" | "template"; status: Status | Explanation["state"] | null;
  claims: string[]; name: string; why: string; settle: string; evidence: string[]; gaps: string[]; attack_ids: string[];
}
export interface TimelineRow { time: string; text: string; evidence: string[]; missing: number }

/** See engine/report/__init__.py. `offline` says why no AI was used. */
export interface Report {
  case: string; written: string; investigated: string; writer: "ai" | "template"; model: string | null; offline: string;
  asked: number; kept: number; copied: number; rejected: number; no_answer: number;
  reasons: { text: string; count: number }[]; rejections: { text: string; why: string }[];
  sections: Record<"summary" | "findings" | "worth_a_look" | "explanations" | "not_proven", ReportLine[]>;
  timeline: TimelineRow[]; limitations: string[]; files: Pick<CaseFile, "name" | "source" | "events" | "size" | "sha256" | "hash_ok" | "not_copied">[];
}
