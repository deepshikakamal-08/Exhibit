import type { Counts } from "../lib/types.ts";
import { LiveLogs } from "./LiveLogs.tsx";
import { PastCases } from "./PastCases.tsx";
import { Steps } from "./Steps.tsx";

export function Start({ busy, counts, onLive, onOpen }: { busy: boolean; counts: Counts; onLive: () => void; onOpen: (id: string) => void }) {
  return (
    <>
      <div className="grid items-center gap-10 py-10 lg:grid-cols-[1.1fr_1fr] lg:gap-16 lg:py-14 2xl:py-24">
        <div>
          <p className="text-4xl leading-[1.08] font-extrabold sm:text-6xl 2xl:text-7xl">What happened, and what cannot be proven.</p>
          <p className="mt-6 max-w-xl text-xl text-soft 2xl:text-2xl">
            Exhibit A rebuilds a break-in from four logs and marks every record that should be there but is not.
          </p>
          <button type="button" disabled={busy} onClick={onLive}
            className="mt-9 min-h-16 bg-ink px-9 text-2xl font-bold text-paper hover:bg-black disabled:opacity-60">
            {busy ? "Investigating…" : "Investigate live logs"}
          </button>
        </div>
        <LiveLogs />
      </div>
      <Steps counts={busy ? counts : null} />
      <PastCases busy={busy} onOpen={onOpen} />
    </>
  );
}
