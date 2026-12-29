import { useEffect, useState } from "react";
import { liveStatus } from "../lib/api.ts";
import { ist, SOURCE_LABEL } from "../lib/format.ts";
import type { LiveLog } from "../lib/types.ts";

const EVERY_MS = 2000;
const TICKS = 45; // 90 seconds

/** Asks the engine every 2 seconds. Each bar is the number of lines that really arrived between two checks. */
export function LiveLogs() {
  const [logs, setLogs] = useState<LiveLog[] | null>(null);
  const [arrived, setArrived] = useState<Record<string, number[]>>({});
  const [error, setError] = useState("");

  useEffect(() => {
    let last: LiveLog[] | null = null;
    let timer: ReturnType<typeof setTimeout>;
    let stopped = false;
    async function check() {
      try {
        const now = await liveStatus();
        if (stopped) return;
        const before = last;
        last = now;
        setLogs(now);
        setError("");
        if (before) {
          setArrived((old) => Object.fromEntries(now.map((log, i) => {
            const added = log.found && before[i].found ? Math.max(0, log.lines - before[i].lines) : 0;
            return [log.name, [...(old[log.name] ?? []), added].slice(-TICKS)];
          })));
        }
      } catch (problem) {
        if (!stopped) setError(problem instanceof Error ? problem.message : "The live logs could not be read.");
      }
      if (!stopped) timer = setTimeout(check, EVERY_MS);
    }
    check();
    return () => { stopped = true; clearTimeout(timer); };
  }, []);

  return (
    <section aria-label="Live logs" className="border-2 border-ink">
      <h2 className="border-b-2 border-ink px-5 py-3 text-xl font-bold">Exam portal logs, live</h2>
      {error && <p role="alert" className="border-b border-rule p-5 text-lg text-red">{error}</p>}
      {!logs && !error && <p className="p-5 text-lg text-soft">Checking the logs…</p>}
      <ul>
        {logs?.map((log) => <Row key={log.name} log={log} arrived={arrived[log.name] ?? []} />)}
      </ul>
      <p className="border-t border-rule px-5 py-3 text-soft">
        Bars show new lines, checked every 2 seconds. Each time is by that log&apos;s own clock, right or wrong.
      </p>
    </section>
  );
}

function Row({ log, arrived }: { log: LiveLog; arrived: number[] }) {
  const total = arrived.reduce((a, b) => a + b, 0);
  return (
    <li className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-6 gap-y-1 border-b border-rule px-5 py-4 last:border-b-0">
      <p className="text-lg"><b>{SOURCE_LABEL[log.source]}</b> <span className="font-mono text-base text-soft">{log.name}</span></p>
      <p className="text-right text-lg">
        {log.found ? <><b className="text-2xl">{log.lines.toLocaleString("en-IN")}</b> lines</> : "Not available"}
      </p>
      <p className="col-span-2 text-soft sm:col-span-1">{log.last_event_utc ? `Last event ${ist(log.last_event_utc)}` : "No events yet"}</p>
      <div role="img" aria-label={`${total} new lines in the last ${arrived.length * 2} seconds`} className="col-span-2 flex h-7 items-end gap-px sm:col-span-1">
        {Array.from({ length: TICKS }, (_, i) => arrived[i - (TICKS - arrived.length)] ?? 0).map((n, i) => (
          <span key={i} className={`w-[3px] ${n ? "bg-ink" : "bg-rule"}`} style={{ height: n ? Math.min(28, 8 + n * 5) : 2 }} />
        ))}
      </div>
    </li>
  );
}
