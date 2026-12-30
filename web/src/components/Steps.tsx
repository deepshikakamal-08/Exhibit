import type { Counts, StepName } from "../lib/types.ts";

const STEPS: { name: StepName; title: string; what: string; unit: string }[] = [
  { name: "read", title: "Collect", what: "Copy the four logs, hash each file and read every line.", unit: "lines read" },
  { name: "clocks", title: "Correct clocks", what: "Compare the firewall's clock with the login log.", unit: "clock pairs matched" },
  { name: "gaps", title: "Find gaps", what: "Look for records that should exist but do not.", unit: "gaps found" },
  { name: "claims", title: "Prove", what: "Build each conclusion only from lines that support it.", unit: "conclusions built" },
];

/** The four steps. Before a run they explain, during and after a run they show the engine's real counts. */
export function Steps({ counts, compact }: { counts: Counts | null; compact?: boolean }) {
  return (
    <ol aria-label="How it works" className={`grid border-y-2 border-ink ${compact ? "grid-cols-2 lg:grid-cols-4" : "md:grid-cols-2 xl:grid-cols-4"}`}>
      {STEPS.map(({ name, title, what, unit }, i) => (
        <li key={name} className={`flex gap-3 py-4 pr-4 ${compact ? "" : "sm:py-6"}`}>
          <span aria-hidden className={`font-bold ${compact ? "hidden sm:block" : "text-xl"} ${i ? "" : "invisible w-0 -mr-3"}`}>→</span>
          <span>
            <span className={`block font-bold ${compact ? "text-lg" : "text-2xl"}`}>{title}</span>
            {counts === null && <span className="mt-1 block text-lg text-soft">{what}</span>}
            {counts !== null && (
              <span className={`mt-1 block ${compact ? "text-base" : "text-xl"} ${counts[name] === undefined ? "text-soft" : ""}`}>
                {counts[name] === undefined ? "Waiting" : <><b>{counts[name].toLocaleString("en-IN")}</b> {counts[name] === 1 ? unit.replace("s ", " ") : unit}</>}
              </span>
            )}
          </span>
        </li>
      ))}
    </ol>
  );
}
