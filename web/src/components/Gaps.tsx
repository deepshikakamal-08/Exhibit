import { useState } from "react";
import { HOW_NOTICED, plural, SOURCE_LABEL } from "../lib/format.ts";
import type { Case, Gap, LogEvent } from "../lib/types.ts";
import type { Selection } from "./Evidence.tsx";
import { Section, TextButton } from "./Section.tsx";

interface Props { current: Case; events: Map<string, LogEvent>; onOpen: (s: Selection) => void }

/** Gaps at the same place in the same log are shown together: one deleted block is one card. */
function byPlace(gaps: Gap[]): Gap[][] {
  const places = new Map<string, Gap[]>();
  for (const g of gaps) {
    const key = `${g.source}|${g.after_event}|${g.before_event}`;
    places.set(key, [...(places.get(key) ?? []), g]);
  }
  return [...places.values()];
}

export function Gaps({ current, events, onOpen }: Props) {
  const [all, setAll] = useState(false);
  // Gaps tied to suspicious activity come first
  const linked = new Set(current.claims.filter((c) => c.evidence.length || c.attack_ids.length || c.stage === "impact")
    .flatMap((c) => c.gaps));
  const near = byPlace(current.gaps.filter((g) => linked.has(g.id)));
  const other = byPlace(current.gaps.filter((g) => !linked.has(g.id)));

  const list = (places: Gap[][]) => (
    <ul className="grid items-start gap-4 lg:grid-cols-2">
      {places.map((gaps) => <Place key={gaps[0].id} gaps={gaps} events={events} onOpen={onOpen} />)}
    </ul>
  );
  return (
    <Section title="Missing records" intro="Each missing line was deleted or never logged. The logs alone cannot tell which.">
      {current.gaps.length === 0 && <p className="text-lg">No missing records were noticed. Some deletions leave no trace.</p>}
      {near.length === 0 && other.length > 0 && (
        <p className="text-lg">None noticed around the suspicious activity. Some deletions leave no trace.</p>
      )}
      {near.length > 0 && (
        <>
          <h3 className="mb-3 text-xl font-bold text-red">Around the suspicious activity</h3>
          {list(near)}
        </>
      )}
      {other.length > 0 && (
        <>
          <TextButton onClick={() => setAll(!all)}>{all ? "Hide" : "Show"} {plural(other.length, "gap")} from other times</TextButton>
          {all && <div className="mt-4">{list(other)}</div>}
        </>
      )}
    </Section>
  );
}

function Place({ gaps, events, onOpen }: { gaps: Gap[]; events: Map<string, LogEvent>; onOpen: Props["onOpen"] }) {
  const { source, after_event, before_event } = gaps[0];
  const after = after_event ? events.get(after_event) : undefined;
  const before = before_event ? events.get(before_event) : undefined;
  const where = after && before ? `Between lines ${after.line} and ${before.line} of ${after.file}`
    : after ? `After line ${after.line}, the last line of ${after.file}`
    : before ? `Before line ${before.line} of ${before.file}` : "The whole log";
  // A skipped number and a missing partner can be two signs of the same line, so they are not added together
  const total = (numbers: boolean) =>
    gaps.filter((g) => (g.kind === "record_number") === numbers).reduce((n, g) => n + g.missing_count, 0);
  const missing = Math.max(total(true), total(false));
  const neighbours = [after_event, before_event].filter((id) => id !== null);
  return (
    <li className="border border-ink p-5">
      <p className="text-xl font-bold">
        {SOURCE_LABEL[source]}: {missing ? `${plural(missing, "record")} missing` : "numbers out of order"}
      </p>
      <p className="mt-1 text-lg">{where}. Deleted or never logged.</p>
      <p className="mt-3 text-soft">How it was noticed</p>
      <ul className="list-disc pl-5">
        {[...new Set(gaps.map((g) => HOW_NOTICED[g.kind]))].map((how) => <li key={how}>{how}</li>)}
      </ul>
      <details className="mt-2">
        <summary className="min-h-11 cursor-pointer py-2 underline underline-offset-4">Details</summary>
        <ul className="space-y-2 text-soft">
          {gaps.map((g) => <li key={g.id} className="[overflow-wrap:anywhere]">{g.note}</li>)}
        </ul>
      </details>
      {neighbours.length > 0 && (
        <button type="button" className="min-h-11 underline underline-offset-4"
          onClick={() => onOpen({ title: `Lines on either side of the gap in the ${SOURCE_LABEL[source].toLowerCase()}`,
            events: neighbours, gaps: gaps.map((g) => g.id) })}>
          See the lines around it
        </button>
      )}
    </li>
  );
}
