import { plural, SOURCE_LABEL } from "../lib/format.ts";
import type { Case } from "../lib/types.ts";
import { Section } from "./Section.tsx";

export function Files({ current }: { current: Case }) {
  return (
    <Section title="File integrity"
      intro="Each file was hashed on arrival, before reading. The stored copy was hashed again for this report. This cannot show whether a log was changed earlier.">
      <ul className="border-t-2 border-ink">
        {current.files.map((f) => (
          <li key={f.name} className="border-b border-rule py-4">
            <p className="flex flex-wrap items-baseline gap-x-6 gap-y-1">
              <span className="text-lg font-bold [overflow-wrap:anywhere]">{f.name}</span>
              <span className="text-soft">
                {f.source === "unknown" ? "Unknown format, not read" : `${SOURCE_LABEL[f.source]}, ${plural(f.events, "event")}`}
              </span>
              <span className={`font-bold ${f.hash_ok || f.not_copied || !current.saved ? "" : "text-red"}`}>
                {f.not_copied ? "No copy kept, hash taken at import" : !current.saved ? "Not stored" : f.hash_ok ? "✓ Stored copy matches" : "✕ Stored copy has changed"}
              </span>
            </p>
            {f.left_out && f.left_out.length > 0 && (
              <p className="mt-1 text-lg [overflow-wrap:anywhere]">Not read: {f.left_out.map((x) => `${x.count.toLocaleString("en-IN")} (${x.text})`).join(", ")}</p>
            )}
            {f.other_kinds && f.other_kinds.length > 0 && (
              <details className="mt-2">
                <summary className="min-h-11 cursor-pointer py-2 font-bold">
                  {plural(f.other_events ?? 0, "more line")} of other kinds. {(f.checked_events ?? 0).toLocaleString("en-IN")} checked against the Sigma rules only, the rest only counted
                </summary>
                <ul className="grid gap-x-8 lg:grid-cols-2">
                  {f.other_kinds.map((k) => (
                    <li key={`${k.log}|${k.event_id}`} className="[overflow-wrap:anywhere]"><b>{k.count.toLocaleString("en-IN")}</b> × event {k.event_id}, {k.log}{k.checked && ", checked"}</li>
                  ))}
                </ul>
              </details>
            )}
            <p className="mt-1 font-mono [overflow-wrap:anywhere]"><span className="text-soft">SHA-256 </span>{f.sha256}</p>
            {f.bad_lines_total > 0 && (
              <details className="mt-2">
                <summary className="min-h-11 cursor-pointer py-2 font-bold text-red">
                  {plural(f.bad_lines_total, "line")} could not be read
                </summary>
                <ul className="space-y-2">
                  {f.bad_lines.map((b) => (
                    <li key={b.line} className="[overflow-wrap:anywhere]">
                      Line {b.line}, {b.reason}: <code className="font-mono">{b.raw}</code>
                    </li>
                  ))}
                </ul>
                {f.bad_lines_total > f.bad_lines.length && <p className="mt-2 text-soft">Showing the first {f.bad_lines.length}.</p>}
              </details>
            )}
          </li>
        ))}
      </ul>
    </Section>
  );
}
