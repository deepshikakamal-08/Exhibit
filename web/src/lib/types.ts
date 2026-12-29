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
}

export interface Clock {
  source: Source; status: "reference" | "assumed" | "corrected" | "not_verified";
  clock_fix_s: number; pairs: number | null; note: string;
}

export interface CaseFile {
  name: string; source: Source | "unknown"; events: number; size: number; note?: string;
  bad_lines: { line: number; reason: string; raw: string }[];
  sha256: string; sha256_now: string | null; hash_ok: boolean;
}

export interface Case {
  id: string; created_utc: string; suspicious_score: number;
  files: CaseFile[]; events: LogEvent[]; clocks: Clock[]; gaps: Gap[]; claims: Claim[];
}
