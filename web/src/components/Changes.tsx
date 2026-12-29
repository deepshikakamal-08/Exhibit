import { useState } from "react";
import { compareRuns, type EarlierRun } from "../lib/compare.ts";
import { ist, STATUS_LABEL } from "../lib/format.ts";
import type { Case } from "../lib/types.ts";
import { Section, TextButton } from "./Section.tsx";
import { StatusLabel } from "./StatusLabel.tsx";

const SHOWN = 3;

export function Changes({ before, after }: { before: EarlierRun; after: Case }) {
  const [all, setAll] = useState(false);
  const changes = compareRuns(before, after);
  return (
    <Section title="Changed since last run"
      intro={<>Compared with the run at {ist(before.created_utc)}. For display only: the engine analysed these logs
        fresh, and no finding uses an earlier run.</>}>
      {changes.length === 0 && <p className="text-lg">Nothing changed. Both runs reach the same findings.</p>}
      <ul className="border-t-2 border-ink">
        {(all ? changes : changes.slice(0, SHOWN)).map((c, i) => (
          <li key={i} className="grid items-center gap-x-8 gap-y-2 border-b border-rule py-3 lg:grid-cols-[1fr_21rem]">
            <p className="text-lg [overflow-wrap:anywhere]">
              {c.text}{c.gone && <span className="text-soft"> These logs no longer support this.</span>}
            </p>
            <p className="flex flex-wrap items-center gap-3 font-bold">
              <span className="text-soft">{c.from ? STATUS_LABEL[c.from] : "New"}</span>
              <span aria-label="changed to">→</span>
              <StatusLabel status={c.to} was={c.from ?? undefined} />
            </p>
          </li>
        ))}
      </ul>
      {changes.length > SHOWN && (
        <TextButton onClick={() => setAll(!all)}>{all ? "Show fewer" : `Show all ${changes.length} changes`}</TextButton>
      )}
    </Section>
  );
}
