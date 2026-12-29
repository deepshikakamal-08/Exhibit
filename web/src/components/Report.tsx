import type { ReactNode, Ref } from "react";
import { GROUPS } from "../lib/challenge.ts";
import { ATTACK_NAME, plural, SOURCE_LABEL } from "../lib/format.ts";
import { about, checkResult, numberFindings, place, writtenBy } from "../lib/report.ts";
import type { Case, LogEvent, Report as WrittenReport, ReportLine, Status } from "../lib/types.ts";
import type { Selection } from "./Evidence.tsx";
import { StatusLabel } from "./StatusLabel.tsx";

const SHOWN = 4;
const PROOF = new Set<string | null>(["corroborated", "single_source", "not_proven"]);

interface Links { events: Map<string, LogEvent>; onOpen: (s: Selection) => void }
interface Props extends Links { report: WrittenReport | null; error: string; current: Case; ref: Ref<HTMLElement> }

/** The written report. Labels, evidence, times and hashes always come from the engine. Printing shows only this. */
export function Report({ report: r, error, current, events, onOpen, ref }: Props) {
  const links = { events, onOpen };
  return (
    <section ref={ref} tabIndex={-1} aria-label="Report" aria-busy={!r && !error} className="report mt-12 scroll-my-4 border-2 border-ink bg-white p-5 outline-none sm:p-8">
      {!r && !error && <p role="status" className="text-2xl font-bold">Writing the report. This can take up to a minute.</p>}
      {error && <p role="alert" className="text-xl font-bold text-red">{error}</p>}
      {r && <Paper r={r} current={current} {...links} />}
    </section>
  );
}

function Paper({ r, current, ...links }: Links & { r: WrittenReport; current: Case }) {
  const numbers = numberFindings(r);
  const checked = checkResult(r);
  const mixed = r.writer === "ai";
  const windows = current.kind === "windows";
  return (
    <>
      <div className="flex flex-wrap items-start justify-between gap-4 border-b-4 border-ink pb-5">
        <div>
          <h2 className="text-3xl font-extrabold sm:text-4xl">Investigation report</h2>
          <p className="mt-1 text-lg text-soft [overflow-wrap:anywhere]">Exhibit A, case {r.case}. Investigated {r.investigated}. Written {r.written}.</p>
        </div>
        <button type="button" onClick={() => window.print()} className="min-h-14 bg-ink px-6 text-xl font-bold text-paper hover:bg-black print:hidden">Print or save as PDF</button>
      </div>
      <div className="mt-5 border-2 border-ink p-4 text-lg" aria-label="Who wrote this report" role="group">
        <p className="font-bold">{writtenBy(r)}</p>
        {checked && <p className="mt-1">{checked}</p>}
        {r.reasons.length > 0 && (
          <details className="mt-1">
            <summary className="min-h-11 cursor-pointer py-2 font-bold print:hidden">Why sentences were rejected</summary>
            <ul className="space-y-2 print:hidden">
              {r.rejections.map((x, i) => <li key={i} className="[overflow-wrap:anywhere]">“{x.text}” <span className="block text-soft">Rejected: it {x.why}.</span></li>)}
            </ul>
          </details>
        )}
      </div>

      <Part n={1} title="Summary"><ul className="space-y-4">{r.sections.summary.map((x) => <Line key={x.id} line={x} mixed={mixed} />)}</ul></Part>

      <Part n={2} title="Timeline" note={`Always written by fixed rules. Times are corrected where ${windows ? "the clocks of the computers could be compared" : "the firewall clock could be checked"}.`}>
        {r.timeline.length === 0 ? <p className="text-lg">No unusual activity to list.</p> : (
          <ul className="border-t border-rule">
            {r.timeline.map((row, i) => (
              <li key={i} className="grid gap-x-6 gap-y-1 border-b border-rule py-2 text-lg md:grid-cols-[15rem_minmax(0,1fr)] print:grid-cols-[17rem_minmax(0,1fr)]">
                <span className="font-mono text-base">{row.time}</span>
                <span className="[overflow-wrap:anywhere]">
                  {row.text}{row.missing > 0 && <b className="text-red"> {plural(row.missing, "missing record")}.</b>}
                  <Lines title={row.text} ids={row.evidence} {...links} />
                </span>
              </li>
            ))}
          </ul>
        )}
      </Part>

      <Part n={3} title="Findings with evidence">
        {r.sections.findings.length === 0 && <p className="text-lg">These logs support no finding.</p>}
        <Findings lines={r.sections.findings} numbers={numbers} mixed={mixed} {...links} />
        {r.sections.worth_a_look.length > 0 && (
          <div className="mt-5">
            <h4 className="text-xl font-bold">Worth a look, noted by ML</h4>
            <p className="text-base text-soft">Not a finding, so there is no proof label. It does not change the assessment.</p>
            <ul>{r.sections.worth_a_look.map((x, i) => (
              <li key={x.id} className="border-t border-rule py-3 text-lg [overflow-wrap:anywhere]">
                <b>ML note {i + 1}.</b> {x.text} <ByTemplate line={x} mixed={mixed} />
                <Lines title={x.text} ids={x.evidence} {...links} />
              </li>
            ))}</ul>
          </div>
        )}
      </Part>

      <Part n={4} title="Innocent explanations" note="Fixed rules sort these. They never change a proof label.">
        {r.sections.explanations.length === 0 && <p className="text-lg">{windows ? "Not worked out for Windows event files. Normal administration can look exactly the same." : "No finding here needs one."}</p>}
        {GROUPS.map(({ state, title }) => {
          const own = r.sections.explanations.filter((x) => x.status === state);
          return own.length > 0 && (
            <div key={state} className="mt-5 first:mt-0">
              <h4 className="text-xl font-bold">{title}</h4>
              <ul>{own.map((x) => (
                <li key={x.id} className="border-t border-rule py-3 text-lg [overflow-wrap:anywhere]">
                  <b>{x.name}.</b> {x.text} <ByTemplate line={x} mixed={mixed} />
                  <span className="block text-base text-soft">{about(x, numbers)}. {x.why}{x.settle && ` What would settle it: ${x.settle}`}</span>
                  <Lines title={x.name} ids={x.evidence} {...links} />
                </li>
              ))}</ul>
            </div>
          );
        })}
      </Part>

      <Part n={5} title="What cannot be proven"><Findings lines={r.sections.not_proven} numbers={numbers} mixed={mixed} {...links} /></Part>

      <Part n={6} title="Limitations" note="Always written by fixed rules.">
        <ul className="list-disc space-y-1 pl-6 text-lg">
          {r.limitations.map((x) => <li key={x} className="[overflow-wrap:anywhere]">{x}</li>)}
          {mixed && <li>The code compares the words, names, numbers and labels of each AI sentence with its finding. It does not understand meaning, so read the evidence.</li>}
        </ul>
      </Part>

      <Part n={7} title="File hashes" note="SHA-256, taken on arrival and checked again for this report.">
        <ul className="border-t border-rule">
          {r.files.map((f) => (
            <li key={f.name} className="border-b border-rule py-3 text-lg">
              <b className="[overflow-wrap:anywhere]">{f.name}</b> <span className="text-soft">{f.source === "unknown" ? "Unknown format, not read" : `${SOURCE_LABEL[f.source]}, ${plural(f.events, "event")}`}, {plural(f.size, "byte")}. </span>
              <b className={f.hash_ok || f.not_copied ? "" : "text-red"}>{f.not_copied ? "No copy kept, hash taken at import" : f.hash_ok ? "Stored copy matches" : "Stored copy has changed"}</b>
              <span className="block font-mono text-base [overflow-wrap:anywhere]">{f.sha256}</span>
            </li>
          ))}
        </ul>
      </Part>
    </>
  );
}

function Part({ n, title, note, children }: { n: number; title: string; note?: string; children: ReactNode }) {
  return (
    <section aria-label={title} className="mt-9">
      <h3 className="text-2xl font-bold">{n}. {title}</h3>
      {note && <p className="text-base text-soft">{note}</p>}
      <div className="mt-3">{children}</div>
    </section>
  );
}

/** In a report worded by AI, says which sentences are not from the AI. */
const ByTemplate = ({ line, mixed }: { line: ReportLine; mixed: boolean }) =>
  mixed && line.by === "template" ? <span className="border border-ink px-1.5 text-base whitespace-nowrap">Template sentence</span> : null;

const Line = ({ line, mixed }: { line: ReportLine; mixed: boolean }) => (
  <li className="text-xl [overflow-wrap:anywhere]">
    {line.text} <ByTemplate line={line} mixed={mixed} />
    {PROOF.has(line.status) && <span className="mt-1 block"><StatusLabel status={line.status as Status} /></span>}
  </li>
);

function Findings({ lines, numbers, mixed, ...links }: Links & { lines: ReportLine[]; numbers: Map<string, number>; mixed: boolean }) {
  return (
    <ul>
      {lines.map((x) => (
        <li key={x.id} className="grid grid-cols-[2.5rem_minmax(0,1fr)] border-t border-rule py-4 text-lg">
          <b>{numbers.get(x.claims[0])}</b>
          <div className="[overflow-wrap:anywhere]">
            <p className="text-xl font-semibold">{x.text} <ByTemplate line={x} mixed={mixed} /></p>
            <p className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1">
              <StatusLabel status={x.status as Status} />
              {x.gaps.length > 0 && <b className="text-red">{plural(x.gaps.length, "missing record")}</b>}
              {x.attack_ids.map((id) => <span key={id}><b className="font-mono text-base font-semibold">{id}</b> {ATTACK_NAME[id]}</span>)}
            </p>
            {x.why && <p className="mt-1 text-soft">{x.why}</p>}
            <Lines title={x.text} ids={x.evidence} {...links} />
          </div>
        </li>
      ))}
    </ul>
  );
}

/** Links to the log lines. On paper they become a plain list with all of them. */
function Lines({ title, ids, events, onOpen }: Links & { title: string; ids: string[] }) {
  const lines = ids.map((id) => events.get(id)).filter((x) => x !== undefined);
  if (!lines.length) return null;
  const link = "min-h-11 font-mono text-base underline underline-offset-4 hover:decoration-2";
  return (
    <>
      <span className="flex flex-wrap items-center gap-x-5 print:hidden">
        {lines.slice(0, SHOWN).map((e) => (
          <button key={e.id} type="button" className={link} onClick={() => onOpen({ title: place(e), events: [e.id], gaps: [] })}>{place(e)}</button>
        ))}
        {lines.length > SHOWN && (
          <button type="button" className="min-h-11 text-base underline underline-offset-4" onClick={() => onOpen({ title, events: ids, gaps: [] })}>Read all {lines.length} together</button>
        )}
      </span>
      <span className="hidden font-mono text-soft print:block">{lines.map(place).join("; ")}</span>
    </>
  );
}
