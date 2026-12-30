import { useState } from "react";
import { ist, plural } from "../lib/format.ts";
import type { Case, ChainStep } from "../lib/types.ts";
import type { Selection } from "./Evidence.tsx";
import { Section, TextButton } from "./Section.tsx";

const FIRST_STEPS = 20;

/** Programs that started each other, or ran a file that another one wrote. The engine made every link, none is worked out here. */
export function Chains({ current, onOpen }: { current: Case; onOpen: (s: Selection) => void }) {
  if (!current.chains?.length) return null;
  return (
    <Section title="Chain of programs" intro="Each step says what started it, from the IDs that Sysmon writes. Installers also start many programs, so a chain alone is no sign of an attack.">
      {current.chains.map((c) => <Chain key={c.id} host={c.host} steps={c.steps} leftOut={c.left_out} onOpen={onOpen} />)}
    </Section>
  );
}

function Chain({ host, steps, leftOut, onOpen }: { host: string; steps: ChainStep[]; leftOut: number; onOpen: (s: Selection) => void }) {
  const [all, setAll] = useState(false);
  return (
    <div className="mb-6 border-2 border-ink bg-white p-5">
      <h3 className="text-xl font-bold [overflow-wrap:anywhere]">{plural(steps.length + leftOut, "program")} on {host}</h3>
      <ol className="mt-3">
        {steps.slice(0, all ? undefined : FIRST_STEPS).map((s) => (
          <li key={s.step} className="grid gap-x-4 border-t border-rule py-3 text-lg sm:grid-cols-[2rem_12rem_minmax(0,1fr)_auto]">
            <span className="font-bold">{s.step}</span>
            <span className="text-soft">{s.time_utc ? ist(s.time_utc) : "Time not in the logs"}</span>
            <div className="[overflow-wrap:anywhere]">
              <b>{s.program}</b>{s.user && <span className="text-soft"> as {s.user}</span>}
              <p className={s.link.startsWith("Link not recorded") ? "text-red" : ""}>{s.link}</p>
              {s.did.length > 0 && <ul className="list-disc pl-5">{s.did.map((d) => <li key={d.text}>{d.text}</li>)}</ul>}
            </div>
            <div>
              {s.event && (
                <button type="button" className="min-h-11 underline decoration-1 underline-offset-4 hover:decoration-2" aria-label={`Show the lines of step ${s.step}`}
                  onClick={() => onOpen({ title: `Step ${s.step}: ${s.program}`, why: s.link, events: [...new Set([s.event!, ...s.did.flatMap((d) => d.events)])], gaps: [] })}>{s.event}</button>
              )}
            </div>
          </li>
        ))}
      </ol>
      {steps.length > FIRST_STEPS && <TextButton onClick={() => setAll(!all)}>{all ? "Show fewer" : `Show ${steps.length - FIRST_STEPS} more steps`}</TextButton>}
      {leftOut > 0 && <p className="mt-3 text-lg">{plural(leftOut, "more program")} in this chain {leftOut === 1 ? "is" : "are"} not listed. No rule marked {leftOut === 1 ? "it" : "them"} and nothing listed here came from {leftOut === 1 ? "it" : "them"}.</p>}
    </div>
  );
}
