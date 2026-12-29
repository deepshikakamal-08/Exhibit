import type { Challenge, Explanation } from "./types.ts";

export const GROUPS: { state: Explanation["state"]; title: string; none: string }[] = [
  { state: "fits", title: "Still possible", none: "Every explanation has some line that speaks against it." },
  { state: "weakened", title: "Less likely because of the logs", none: "No line makes any of these less likely." },
  { state: "ruled_out", title: "Ruled out by the logs", none: "Nothing. These logs do not rule out any explanation listed here." },
];

/** The answer in one sentence, before the details. */
export function challengeSummary(challenge: Challenge): string {
  const count = (state: Explanation["state"]) => challenge.explanations.filter((e) => e.state === state).length;
  const open = count("fits") + count("weakened");
  if (!open) return "The logs rule out every innocent explanation listed here.";
  const fits = count("fits");
  if (!fits) {
    const out = count("ruled_out");
    return `The logs speak against every innocent explanation listed here. ${out || "None"} ${out > 1 ? "are" : "is"} ruled out, ${open} ${open === 1 ? "is" : "are"} only less likely.`;
  }
  return `${fits} innocent explanation${fits === 1 ? "" : "s"} still fit${fits === 1 ? "s" : ""}. The logs alone cannot settle this.`;
}
