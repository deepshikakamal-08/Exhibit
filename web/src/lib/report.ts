import type { LogEvent, Report, ReportLine } from "./types.ts";

/** Who wrote it, in one sentence. Shown above the report and printed with it. */
export function writtenBy(r: Report): string {
  if (r.writer === "ai") return `Worded by Gemini (${r.model}) from finished findings. Code checked every sentence.`;
  if (r.model) return "Written offline from the template, because every sentence from Gemini was rejected.";
  return `Written offline from the template, without AI. ${r.offline}`;
}

/** What happened to the AI's sentences, or null when no AI answered. */
export function checkResult(r: Report): string | null {
  if (!r.model) return null;
  const missing = r.no_answer ? ` ${r.no_answer} got no answer.` : "";
  const same = r.copied ? ` (${r.copied} word for word as in the template)` : "";
  return `${r.kept} AI sentence${r.kept === 1 ? "" : "s"} kept${same}, ${r.rejected} rejected.${missing}${r.rejected + r.no_answer ? " Template sentences took their place." : ""}`;
}

/** Findings are numbered through the whole report, so an innocent explanation can point at them. */
export function numberFindings(r: Report): Map<string, number> {
  const lines: ReportLine[] = [...r.sections.findings, ...r.sections.not_proven];
  return new Map(lines.flatMap((x) => x.claims).map((id, i) => [id, i + 1]));
}

export function about(line: ReportLine, numbers: Map<string, number>): string {
  const found = line.claims.map((id) => numbers.get(id)).filter((n) => n !== undefined).sort((a, b) => a - b);
  const notes = line.claims.filter((id) => id.startsWith("note-")).map((id) => `ML note ${id.slice(5)}`);
  const findings = found.length ? [`finding${found.length === 1 ? "" : "s"} ${found.join(", ").replace(/, (\d+)$/, " and $1")}`] : [];
  const all = [...findings, ...notes].join(", ");
  return all && `About ${all}`;
}

export const place = (e: LogEvent) => `${e.file}, line ${e.line}`;
