import type { Ref } from "react";
import { HOW_NOTICED, ist, SOURCE_LABEL } from "../lib/format.ts";
import type { Case, LogEvent, Status } from "../lib/types.ts";
import { Section } from "./Section.tsx";
import { StatusLabel } from "./StatusLabel.tsx";

export interface Selection { title: string; status?: Status; events: string[]; gaps: string[] }

interface Props { selection: Selection | null; events: Map<string, LogEvent>; current: Case; ref: Ref<HTMLElement> }

export function Evidence({ selection, events, current, ref }: Props) {
  if (!selection) return null;
  const lines = selection.events.map((id) => events.get(id)).filter((e) => e !== undefined);
  const gaps = current.gaps.filter((g) => selection.gaps.includes(g.id));
  return (
    <Section ref={ref} title="Evidence">
      <div className="border-2 border-ink bg-white">
        <div className="flex flex-wrap items-center gap-4 border-b-2 border-ink p-5">
          <p className="min-w-0 flex-1 basis-80 text-xl font-bold [overflow-wrap:anywhere]">{selection.title}</p>
          {selection.status && <StatusLabel status={selection.status} />}
        </div>
        {lines.length === 0 && (
          <p className="p-5 text-lg">No log line supports this. That is why it is not proven.</p>
        )}
        <ol>{lines.map((e) => <Line key={e.id} event={e} />)}</ol>
        {gaps.length > 0 && (
          <div className="border-t-2 border-red p-5">
            <h3 className="text-xl font-bold text-red">Linked missing records</h3>
            <ul className="mt-3 space-y-4">
              {gaps.map((g) => (
                <li key={g.id} className="text-lg [overflow-wrap:anywhere]">
                  <span className="font-bold">{SOURCE_LABEL[g.source]}. {HOW_NOTICED[g.kind]}.</span> {g.note}
                </li>
              ))}
            </ul>
          </div>
        )}
      </div>
    </Section>
  );
}

/** One raw log line. React prints every value as text, so markup inside a log stays harmless. */
function Line({ event: e }: { event: LogEvent }) {
  return (
    <li className="border-b border-rule p-5 last:border-b-0">
      <p className="flex flex-wrap gap-x-4 font-bold">
        <span>{SOURCE_LABEL[e.source]}</span>
        <span className="[overflow-wrap:anywhere]">{e.file}, line {e.line}</span>
      </p>
      <pre className="mt-2 bg-paper p-3 font-mono text-base whitespace-pre-wrap [overflow-wrap:anywhere]">{e.raw}</pre>
      <dl className="mt-3 grid gap-x-8 gap-y-2 lg:grid-cols-[16rem_19rem_1fr]">
        <div>
          <dt className="text-soft">Time in the log</dt>
          <dd className="font-mono [overflow-wrap:anywhere]">{e.raw_time}</dd>
        </div>
        <div>
          <dt className="text-soft">Corrected time</dt>
          <dd className="font-mono">
            {ist(e.time_utc)}{e.clock_fix_s !== 0 && ` (${e.clock_fix_s > 0 ? "+" : "−"}${Math.abs(e.clock_fix_s)} s)`}
          </dd>
        </div>
        <div>
          <dt className="text-soft">Suspicion score {e.score}</dt>
          <dd>
            {e.reasons.length === 0 ? "Nothing unusual" : (
              <ul>{e.reasons.map((r) => <li key={r} className="[overflow-wrap:anywhere]">{r}</li>)}</ul>
            )}
          </dd>
        </div>
      </dl>
    </li>
  );
}
