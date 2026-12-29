import type { Case } from "./types.ts";

/** A value with a space needs quotes. */
const quoted = (value: string) => (/[\s]/.test(value) ? `"${value}"` : value);

/** Three searches that fit this case, built from its own values. The user and address come from a finding's own lines if there are any. */
export function examples(current: Case): string[] {
  const cited = new Set(current.claims.flatMap((c) => c.evidence));
  const lines = current.events.filter((e) => cited.has(e.id));
  const usable = (value: string | null | undefined) => (value && !value.includes('"') && value.length < 60 ? value : undefined);
  const user = lines.map((e) => usable(e.user)).find(Boolean) ?? usable(current.known.user[0]);
  const ip = lines.map((e) => usable(e.src_ip)).find(Boolean);
  const day = current.known.to && new Date(Date.parse(current.known.to) + 5.5 * 3600 * 1000).toISOString().slice(0, 10); // the last day, in IST
  const found: string[] = [];
  if (user) found.push(`user=${quoted(user)}`);
  if (ip) found.push(`ip=${ip}`);
  if (day) found.push(`${current.known.action.includes("login_failed") ? "action=login_failed " : ""}from=${day}`);
  return found;
}
