import { STATUS_LABEL } from "../lib/format.ts";
import type { Status } from "../lib/types.ts";

const LOOK: Record<Status, string> = {
  corroborated: "bg-ink text-paper border-ink",
  single_source: "bg-paper text-ink border-ink",
  not_proven: "bg-paper text-red border-red",
};

/** Two ticks, one tick, or an empty circle with a line: readable without colour. */
function Icon({ status, large }: { status: Status; large?: boolean }) {
  return (
    <svg viewBox="0 0 24 24" className={`shrink-0 ${large ? "size-8" : "size-5"}`} fill="none" stroke="currentColor" strokeWidth="3" aria-hidden>
      {status === "corroborated" && <path d="M1 13l5 5L16 7M12 17l1 1L23 7" />}
      {status === "single_source" && <path d="M4 13l5 5L20 7" />}
      {status === "not_proven" && <><circle cx="12" cy="12" r="9" /><path d="M6 18L18 6" /></>}
    </svg>
  );
}

function Label({ status, large, className = "" }: { status: Status; large?: boolean; className?: string }) {
  return (
    <span className={`inline-flex items-center border-2 font-bold ${large ? "gap-3 border-[3px] px-4 py-2 text-2xl" : "gap-2 px-3 py-1 text-base"} whitespace-nowrap ${LOOK[status]} ${className}`}>
      <Icon status={status} large={large} />{STATUS_LABEL[status]}
    </span>
  );
}

/** Pass `was` when the status changed since the last run: the old label gives way to the new one, once. */
export function StatusLabel({ status, was, large }: { status: Status; was?: Status; large?: boolean }) {
  if (!was || was === status) return <Label status={status} large={large} />;
  return (
    <span className="inline-grid justify-items-start">
      <span className="[grid-area:1/1]" aria-hidden><Label status={was} large={large} className="status-out" /></span>
      <span className="[grid-area:1/1]"><Label status={status} large={large} className="status-in" /></span>
    </span>
  );
}
