import { clockLine, clockSentence } from "../lib/format.ts";
import type { Case } from "../lib/types.ts";

/** Windows event files: one line for each computer. */
function ComputerClocks({ current }: { current: Case }) {
  const checked = current.clocks.every((c) => c.status !== "not_verified");
  return (
    <section aria-label="Clock check" className={`mt-14 border-y-4 py-5 ${checked ? "border-ink" : "border-red"}`}>
      <p className={`text-2xl font-bold sm:text-3xl [overflow-wrap:anywhere] ${checked ? "" : "text-red"}`}>{clockLine(current)}</p>
      <ul className="mt-2 list-disc space-y-1 pl-5 text-lg text-soft">
        {current.clocks.map((c) => <li key={c.host} className="[overflow-wrap:anywhere]">{c.note}</li>)}
      </ul>
    </section>
  );
}

export function ClockStrip({ current }: { current: Case }) {
  if (current.kind === "windows") return <ComputerClocks current={current} />;
  const { clocks } = current;
  const firewall = clocks.find((c) => c.source === "network");
  const verified = firewall?.status === "corrected";
  return (
    <section aria-label="Clock check" className={`mt-14 border-y-4 py-5 ${verified ? "border-ink" : "border-red"}`}>
      <p className={`text-2xl font-bold sm:text-3xl ${verified ? "" : "text-red"}`}>{clockSentence(firewall)}</p>
      <p className="mt-1 text-lg text-soft">
        {firewall?.status === "estimated"
          ? `${firewall.matches} firewall times line up with another log. This is weaker than matching connections, because the login log could not be used.`
          : "Pairs are connections that both the login log and the firewall recorded."}
        {verified && firewall.clock_fix_s !== 0 && " All firewall times above are corrected."}
        {firewall?.status === "not_verified" && " Firewall times are shown as logged and not compared with the other logs."}
      </p>
    </section>
  );
}
