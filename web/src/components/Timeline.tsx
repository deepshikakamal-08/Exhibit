import { useMemo, useState } from "react";
import { ist, logName, plural } from "../lib/format.ts";
import { flaggedEvents } from "../lib/gaps.ts";
import type { Case, LogEvent } from "../lib/types.ts";
import type { Selection } from "./Evidence.tsx";
import { Section } from "./Section.tsx";

const ROW = 72; // every row has the same height, so only the visible ones need to exist
const VIEW = 576;
const EXTRA = 5;

function describe(e: LogEvent): string {
  if (e.log) return [e.user, e.action, e.object, e.source === "auth" && e.src_ip && `from ${e.src_ip}`].filter(Boolean).join(" ");
  if (e.source === "network") return `connection from ${e.src_ip}, ${e.object}`;
  return `${e.user}: ${e.source === "auth" ? `${e.action} from ${e.src_ip}` : `${e.action} ${e.object}`}`;
}

export function Timeline({ current, onOpen }: { current: Case; onOpen: (s: Selection) => void }) {
  const [all, setAll] = useState(false);
  const [top, setTop] = useState(0);
  const flagged = useMemo(() => flaggedEvents(current), [current]);
  const name = current.assessment.verdict === "attack" ? "Suspicious" : "Unusual";
  const rows = all ? current.events : flagged;
  const first = Math.max(0, Math.floor(top / ROW) - EXTRA);
  const visible = rows.slice(first, first + Math.ceil(VIEW / ROW) + 2 * EXTRA);

  const tab = (value: boolean, label: string) => (
    <button type="button" aria-pressed={all === value} onClick={() => { setAll(value); setTop(0); }}
      className={`min-h-11 border-2 border-ink px-4 text-base font-bold ${all === value ? "bg-ink text-paper" : ""}`}>
      {label}
    </button>
  );
  return (
    <Section title="Timeline" intro="In corrected time. Choose a line to see it in full.">
      <div className="mb-4 flex">
        {tab(false, `${name} (${flagged.length.toLocaleString("en-IN")})`)}
        <span className="-ml-0.5">{tab(true, `All events (${current.events.length.toLocaleString("en-IN")})`)}</span>
      </div>
      {rows.length === 0 && (
        <p className="text-lg">{all ? "No log lines could be read." : "No event is unusual enough to stand out. That does not show that nothing happened."}</p>
      )}
      {rows.length > 0 && (
        <div key={String(all)} tabIndex={0} role="region" aria-label={plural(rows.length, "event")}
          onScroll={(e) => setTop(e.currentTarget.scrollTop)}
          className="relative overflow-y-auto border-2 border-ink" style={{ height: Math.min(VIEW, rows.length * ROW + 4) }}>
          <ol style={{ height: rows.length * ROW }}>
            {visible.map((e, i) => (
              <li key={e.id} className="absolute inset-x-0 border-b border-rule" style={{ top: (first + i) * ROW, height: ROW }}
                aria-setsize={rows.length} aria-posinset={first + i + 1}>
                <button type="button" onClick={() => onOpen({ title: `${e.file}, line ${e.line}`, events: [e.id], gaps: [] })}
                  className="grid h-full w-full grid-cols-[1fr_auto] content-center gap-x-4 px-4 text-left hover:bg-white lg:grid-cols-[13rem_9rem_1fr_3rem]">
                  <span className="font-mono">{ist(e.time_utc)}</span>
                  <span className="hidden truncate lg:block" title={logName(e)}>{logName(e)}</span>
                  <span className="order-last col-span-2 truncate font-mono lg:order-none lg:col-span-1">{describe(e)}</span>
                  <span className={`text-right font-bold ${e.score >= current.suspicious_score ? "text-red" : "text-soft"}`}
                    aria-label={`Suspicion score ${e.score}`}>{e.score}</span>
                </button>
              </li>
            ))}
          </ol>
        </div>
      )}
    </Section>
  );
}
