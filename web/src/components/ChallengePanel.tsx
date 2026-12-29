import type { Ref } from "react";
import { challengeSummary, GROUPS } from "../lib/challenge.ts";
import type { Challenge, Explanation, LogEvent, Status } from "../lib/types.ts";
import type { Selection } from "./Evidence.tsx";
import { Section } from "./Section.tsx";
import { StatusLabel } from "./StatusLabel.tsx";

const SHOWN = 4;

interface Props {
  text: string; status?: Status; // a note by ML has no status
  challenge: Challenge; events: Map<string, LogEvent>;
  onOpen: (s: Selection) => void; onClose: () => void; ref: Ref<HTMLElement>;
}

/** Defence Mode. Everything here comes from fixed rules in the engine (engine/defence.py). */
export function ChallengePanel({ text, status, challenge, events, onOpen, onClose, ref }: Props) {
  return (
    <Section ref={ref} title="Could there be an innocent explanation?"
      intro="Fixed rules check this, not AI. A challenge never changes the proof label of a finding.">
      <div className="border-2 border-ink bg-white">
        <div className="flex flex-wrap items-center gap-4 border-b-2 border-ink p-5">
          <p className="min-w-0 flex-1 basis-80 text-xl font-bold [overflow-wrap:anywhere]">{text}</p>
          {status && <StatusLabel status={status} />}
          <button type="button" onClick={onClose} className="min-h-11 border-2 border-ink px-4 text-lg font-bold hover:bg-paper">Close</button>
        </div>
        <p className="border-b border-rule p-5 text-2xl leading-tight font-extrabold">{challengeSummary(challenge)}</p>
        {GROUPS.map(({ state, title, none }) => {
          const own = challenge.explanations.filter((e) => e.state === state);
          return (
            <section key={state} aria-label={title} className="border-b-2 border-ink last:border-b-0">
              <h3 className="bg-paper px-5 py-3 text-xl font-bold">{title}</h3>
              {own.length === 0 && <p className="border-t border-rule px-5 py-4 text-lg text-soft">{none}</p>}
              <ul>{own.map((e) => <Row key={e.name} explanation={e} events={events} onOpen={onOpen} />)}</ul>
            </section>
          );
        })}
      </div>
      {challenge.not_relevant.length > 0 && (
        <p className="mt-3 text-base text-soft">Checked, but not relevant to this finding: {challenge.not_relevant.join(", ").toLowerCase()}.</p>
      )}
    </Section>
  );
}

function Row({ explanation: e, events, onOpen }: { explanation: Explanation; events: Map<string, LogEvent>; onOpen: Props["onOpen"] }) {
  const lines = e.evidence.map((id) => events.get(id)).filter((x) => x !== undefined);
  const link = "min-h-11 text-left font-mono text-base underline underline-offset-4 hover:decoration-2";
  const all: Selection = { title: `${e.name}: the lines behind it`, why: e.why, events: e.evidence, gaps: [] };
  return (
    <li className="grid gap-x-8 gap-y-3 border-t border-rule p-5 lg:grid-cols-[13rem_minmax(0,1fr)_minmax(0,22rem)]">
      <p className={`text-xl font-bold ${e.state === "ruled_out" ? "line-through decoration-2" : ""}`}>{e.name}</p>
      <div className="text-lg">
        <p className="[overflow-wrap:anywhere]">{e.why}</p>
        {lines.length > 0 && (
          <div className="mt-1 flex flex-wrap items-center gap-x-5">
            {lines.slice(0, SHOWN).map((x) => (
              <button key={x.id} type="button" className={link}
                onClick={() => onOpen({ title: `${e.name}: ${x.file}, line ${x.line}`, why: e.why, events: [x.id], gaps: [] })}>
                {x.file}, line {x.line}
              </button>
            ))}
            {lines.length > 1 && (
              <button type="button" className="min-h-11 underline underline-offset-4 hover:decoration-2" onClick={() => onOpen(all)}>
                Read {lines.length === 2 ? "both" : `all ${lines.length} together`}
              </button>
            )}
          </div>
        )}
      </div>
      {e.settle && (
        <p className="text-lg [overflow-wrap:anywhere]"><span className="block text-base text-soft">Still open. What would settle it</span>{e.settle}</p>
      )}
    </li>
  );
}
