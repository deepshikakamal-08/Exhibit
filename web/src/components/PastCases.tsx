import { useEffect, useState } from "react";
import { pastCases } from "../lib/api.ts";
import { ist, plural, VERDICT_LABEL } from "../lib/format.ts";
import type { PastCases as Listing } from "../lib/types.ts";
import { Section, TextButton } from "./Section.tsx";

const FEW = 5;

/** The cases in the database on this laptop. They are still there after a restart. */
export function PastCases({ busy, onOpen }: { busy: boolean; onOpen: (id: string) => void }) {
  const [listing, setListing] = useState<Listing | null>(null);
  const [problem, setProblem] = useState("");
  const [all, setAll] = useState(false);
  useEffect(() => { pastCases().then(setListing).catch((e: Error) => setProblem(e.message)); }, []);
  if (!problem && !listing) return null;
  return (
    <Section title="Past cases" intro="Saved on this laptop. The original files are hashed again each time a case is opened.">
      {problem && <p role="alert" className="border-2 border-ink bg-white p-5 text-lg font-bold [overflow-wrap:anywhere]">{problem}</p>}
      {listing?.total === 0 && <p className="text-lg">No case has been saved yet.</p>}
      {listing && listing.total > 0 && (
        <ul className="border-t-2 border-ink">
          {listing.cases.slice(0, all ? undefined : FEW).map((x) => (
            <li key={x.id} className="border-b border-rule">
              <button type="button" disabled={busy} onClick={() => onOpen(x.id)}
                className="grid min-h-16 w-full items-center gap-x-6 gap-y-1 px-2 py-3 text-left text-lg hover:bg-white disabled:opacity-50 lg:grid-cols-[15rem_15rem_minmax(0,1fr)_auto]">
                <span className="font-mono">{ist(x.created_utc)}</span>
                <b>{VERDICT_LABEL[x.verdict]}</b>
                <span className="truncate text-soft">{x.names.join(", ")}</span>
                <span>{plural(x.lines, "line")}, {plural(x.findings, "finding")}</span>
              </button>
            </li>
          ))}
        </ul>
      )}
      {listing && listing.cases.length > FEW && <TextButton onClick={() => setAll(!all)}>{all ? "Show fewer" : `Show ${listing.cases.length - FEW} more`}</TextButton>}
      {listing && all && listing.total > listing.cases.length && <p className="text-soft">Only the newest {listing.cases.length} of {listing.total.toLocaleString("en-IN")} are listed.</p>}
    </Section>
  );
}
