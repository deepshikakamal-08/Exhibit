import type { Ref } from "react";
import { HOW_NOTICED, ist, logName } from "../lib/format.ts";
import type { Case, Gap, LogEvent, Status } from "../lib/types.ts";
import { Section } from "./Section.tsx";
import { StatusLabel } from "./StatusLabel.tsx";

export interface Selection { title: string; status?: Status; why?: string; events: string[]; gaps: string[] }

interface Props {
  selection: Selection | null; events: Map<string, LogEvent>; current: Case; ref: Ref<HTMLElement>;
  exhibits: Map<string, number>; onOpen: (s: Selection) => void; back?: { label: string; go: () => void };
}

export function Evidence({ selection, events, exhibits, current, ref, onOpen, back }: Props) {
  if (!selection) return null;
  const lines = selection.events.map((id) => events.get(id)).filter((e) => e !== undefined);
  const gaps = current.gaps.filter((g) => selection.gaps.includes(g.id));
  return (
    <Section ref={ref} title="Evidence">
      <div className="border-2 border-ink bg-white">
        <div className="flex flex-wrap items-center gap-4 border-b-2 border-ink p-5">
          <p className="min-w-0 flex-1 basis-80 text-xl font-bold [overflow-wrap:anywhere]">{selection.title}</p>
          {selection.status && <StatusLabel status={selection.status} />}
          {back && <button type="button" onClick={back.go} className="min-h-11 border-2 border-ink px-4 text-lg font-bold hover:bg-paper">{back.label}</button>}
        </div>
        {selection.why && <p className="border-b border-rule p-5 text-lg">{selection.why}</p>}
        {lines.length === 0 && selection.status && (
          <p className="p-5 text-lg">No log line supports this. That is why it is not proven.</p>
        )}
        <ol>{lines.map((e) => <Line key={e.id} event={e} exhibit={exhibits.get(e.id)} />)}</ol>
        {gaps.length > 0 && (
          <div className={`p-5 ${selection.status ? "border-t-2 border-red" : ""}`}>
            <h3 className="text-xl font-bold text-red">{selection.status ? "Linked missing records" : "What is missing"}</h3>
            <ul className="mt-3 space-y-4">
              {gaps.map((g) => (
                <li key={g.id} className="text-lg [overflow-wrap:anywhere]">
                  <span className="font-bold">{HOW_NOTICED[g.kind]}.</span> {g.note}
                  <EvidenceLinks gap={g} events={events} onOpen={onOpen} />
                </li>
              ))}
            </ul>
          </div>
        )}
      </div>
    </Section>
  );
}

/** The line ids behind a gap. Each opens the raw line. */
export function EvidenceLinks({ gap, events, onOpen }: { gap: Gap; events: Map<string, LogEvent>; onOpen: Props["onOpen"] }) {
  const ids = gap.evidence.length ? gap.evidence : [gap.after_event, gap.before_event].filter((id) => id !== null);
  const known = ids.filter((id) => events.has(id));
  if (!known.length) return null;
  const shown = known.slice(0, 12);
  return (
    <span className="mt-1 flex flex-wrap items-center gap-x-4">
      <span className="text-base text-soft">{gap.evidence.length ? "Recorded in" : "Lines on either side"}</span>
      {shown.map((id) => (
        <button key={id} type="button" className="min-h-11 font-mono text-base underline underline-offset-4"
          onClick={() => onOpen({ title: `${events.get(id)!.file}, line ${events.get(id)!.line}`, events: [id], gaps: [] })}>
          {id}
        </button>
      ))}
      {known.length > shown.length && <span className="text-base text-soft">and {known.length - shown.length} more</span>}
    </span>
  );
}

/** One raw log line. React prints every value as text, so markup inside a log stays harmless. */
function Line({ event: e, exhibit }: { event: LogEvent; exhibit?: number }) {
  return (
    <li className="border-b border-rule p-5 last:border-b-0">
      <p className="flex flex-wrap gap-x-4 font-bold">
        {exhibit && <span className="bg-ink px-2 text-paper">Exhibit {exhibit}</span>}
        <span className="[overflow-wrap:anywhere]">{logName(e)}</span>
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
