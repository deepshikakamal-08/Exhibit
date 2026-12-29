// The same shapes the engine returns. See engine/models.py

export type Source = "auth" | "file" | "process" | "network";
export type Status = "corroborated" | "single_source" | "not_proven";
export type Stage = "entry" | "action" | "impact";

export interface LogEvent {
  id: string; source: Source; host: string | null; user: string | null;
  raw_time: string; time_utc: string; clock_fix_s: number; record_no: number | null;
  action: string | null; object: string | null; src_ip: string | null; dst_ip: string | null;
  port: number | null; pid: number | null; ppid: number | null;
  score: number; reasons: string[]; file: string; line: number; raw: string;
}

export interface Gap {
  id: string; source: Source; kind: "record_number" | "silence" | "orphan";
  after_event: string | null; before_event: string | null; missing_count: number; note: string; evidence: string[];
}

export interface Claim {
  id: string; stage: Stage; text: string; status: Status;
  evidence: string[]; gaps: string[]; attack_ids: string[]; why: string;
  topic: string;   // guessing | login | view | edit | download, for the main facts
  review: boolean; // about unusual activity that nothing marks as an attack
}

export interface Clock {
  source: Source; status: "reference" | "assumed" | "corrected" | "estimated" | "not_verified";
  clock_fix_s: number; pairs: number | null; matches?: number; note: string;
}

export interface CaseFile {
  name: string; source: Source | "unknown"; events: number; size: number; note?: string;
  bad_lines: { line: number; reason: string; raw: string }[];
  sha256: string; sha256_now: string | null; hash_ok: boolean;
}

/** Lines the engine joined as one action. The board draws these links and no others. */
export interface Action {
  id: string; kind: string | null; user: string | null; time_utc: string;
  events: string[]; gaps: string[]; network_by_time_only: boolean;
  verdict: "guessing" | "attack" | "review" | null;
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

export interface Case {
  id: string; created_utc: string; suspicious_score: number; lost_logs: LostLog[];
  files: CaseFile[]; events: LogEvent[]; clocks: Clock[]; gaps: Gap[]; claims: Claim[]; challenges: Challenge[]; actions: Action[]; assessment: Assessment;
}
