import { useState } from "react";
import { HOW_NOTICED, logName, plural } from "../lib/format.ts";
import type { Case, Gap, LogEvent } from "../lib/types.ts";
import { splitGaps } from "../lib/gaps.ts";
import { EvidenceLinks, type Selection } from "./Evidence.tsx";
import { Section, TextButton } from "./Section.tsx";

interface Props { current: Case; events: Map<string, LogEvent>; onOpen: (s: Selection) => void }

/** Gaps at the same place in the same log are shown together: one deleted block is one card. */
function byPlace(gaps: Gap[]): Gap[][] {
  const places = new Map<string, Gap[]>();
  for (const g of gaps) {
    const key = `${g.log}|${g.source}|${g.after_event}|${g.before_event}`;
    places.set(key, [...(places.get(key) ?? []), g]);
  }
  return [...places.values()];
}

export function Gaps({ current, events, onOpen }: Props) {
  const [all, setAll] = useState(false);
  const { linked, other: rest } = splitGaps(current);
  const near = byPlace(linked);
  const other = byPlace(rest);

  const list = (places: Gap[][]) => (
    <ul className="grid items-start gap-4 lg:grid-cols-2">
      {places.map((gaps) => <Place key={gaps[0].id} gaps={gaps} events={events} onOpen={onOpen} />)}
    </ul>
  );
  return (
    <Section title="Missing records" intro="Each missing line was deleted or never logged. The logs alone cannot tell which.">
      {current.gaps.length === 0 && <p className="text-lg">No missing records were noticed. Some deletions leave no trace.</p>}
      {near.length === 0 && other.length > 0 && (
        <p className="text-lg">None are linked to a finding or an unusual event. Some deletions leave no trace.</p>
      )}
      {near.length > 0 && (
        <>
          <h3 className="mb-3 text-xl font-bold text-red">Linked to a finding or an unusual event</h3>
          {list(near)}
        </>
      )}
      {other.length > 0 && (
        <>
          <TextButton onClick={() => setAll(!all)}>{all ? "Hide" : "Show"} {plural(other.length, "other gap")}</TextButton>
          {all && <div className="mt-4">{list(other)}</div>}
          {current.counts.gaps > current.gaps.length && (
            <p className="mt-3 text-lg">Only {current.gaps.length} of {current.counts.gaps.toLocaleString("en-IN")} gaps are sent to this screen, those linked to a finding first.</p>
          )}
        </>
      )}
    </Section>
  );
}

function Place({ gaps, events, onOpen }: { gaps: Gap[]; events: Map<string, LogEvent>; onOpen: Props["onOpen"] }) {
  const { after_event, before_event } = gaps[0];
  const after = after_event ? events.get(after_event) : undefined;
  const before = before_event ? events.get(before_event) : undefined;
  const where = after && before ? `Between lines ${after.line} and ${before.line} of ${after.file}`
    : after ? `After line ${after.line}, the last line of ${after.file}`
    : before ? `Before line ${before.line} of ${before.file}` : gaps[0].log ? "In many places" : "The whole log";
  // A skipped number and a missing partner can be two signs of the same line, so they are not added together
  const total = (numbers: boolean) =>
    gaps.filter((g) => (g.kind === "record_number") === numbers).reduce((n, g) => n + g.missing_count, 0);
  const missing = Math.max(total(true), total(false));
  const neighbours = [after_event, before_event].filter((id) => id !== null);
  return (
    <li className="border border-ink p-5">
      <p className="text-xl font-bold [overflow-wrap:anywhere]">
        {logName(gaps[0])}: {missing ? `${plural(missing, "record")} missing` : "numbers out of order"}
      </p>
      <p className="mt-1 text-lg">{where}. Deleted or never logged.</p>
      <p className="mt-3 text-soft">How it was noticed</p>
      <ul className="list-disc pl-5">
        {[...new Set(gaps.map((g) => HOW_NOTICED[g.kind]))].map((how) => <li key={how}>{how}</li>)}
      </ul>
      <details className="mt-2" open={gaps.length <= 2}>
        <summary className="min-h-11 cursor-pointer py-2 underline underline-offset-4">
          What is missing
        </summary>
        <ul className="space-y-3">
          {gaps.map((g) => (
            <li key={g.id} className="[overflow-wrap:anywhere]">
              {g.note}
              <EvidenceLinks gap={g} events={events} onOpen={onOpen} />
            </li>
          ))}
        </ul>
      </details>
      {neighbours.length > 0 && (
        <button type="button" className="min-h-11 underline underline-offset-4"
          onClick={() => onOpen({ title: `Lines on either side of the gap in the ${gaps[0].log ?? logName(gaps[0]).toLowerCase()}`,
            events: neighbours, gaps: gaps.map((g) => g.id) })}>
          See the lines around it
        </button>
      )}
    </li>
  );
}
