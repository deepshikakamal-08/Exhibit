// Works out what the evidence board shows. No drawing here, so it can be tested.
// Every link comes from case.actions, which is exactly what the engine joined.
import type { Action, Case, Gap, LogEvent, Missing, Source } from "./types.ts";

export const LANES: Source[] = ["auth", "file", "process", "network"];

export const COLUMN = 30; // pixels between two actions in the attack window
export const MAX_COLUMNS = 150; // with more actions than this they are drawn at their true time, as simple dots
export const CUT = 48;    // pixels for the cut in the axis

/** What a dot needs to be drawn and opened. */
export type Dot = Pick<LogEvent, "id" | "source" | "time_utc" | "file" | "line">;
export interface Mark { event: Dot; x: number }
/** `fresh`: which of the lines missing since the last run this ring stands for. */
export interface Ring { key: string; source: Source; x: number; gaps: string[]; label: string; fresh: number[] }
export interface Thread { action: Action; x: number; main: boolean; nodes: { source: Source; missing: boolean }[] }
/** A stretch of the time axis. There are two only when the clock view cuts out the empty time between them. */
export interface Segment { start: number; end: number; x: number; width: number }
export interface Board {
  segments: Segment[]; width: number;
  main: Mark[];      // suspicious, or cited by a claim
  normal: Mark[];
  rings: Ring[];
  threads: Thread[];
  clockShift: number; // pixels between a firewall mark's logged and corrected place
  hasAttack: boolean;
  crowded: boolean;
}

const ms = (e: Dot) => Date.parse(e.time_utc);
const isWholeLog = (g: Gap) => g.kind !== "record_number" && !g.after_event && !g.before_event;

/** The order things were written. Program log lines have it even when several share one second. */
function writtenOrder(events: Map<string, LogEvent>) {
  const line = (a: Action) => a.events.map((id) => events.get(id)!).find((e) => e.source === "process")?.line;
  return (a: Action, b: Action) => {
    const [x, y] = [line(a), line(b)];
    return x !== undefined && y !== undefined ? x - y : Date.parse(a.time_utc) - Date.parse(b.time_utc);
  };
}

/** Pushes neighbours apart just enough to be told apart, keeping their order. */
export function spread(xs: number[], width: number, wanted: number): number[] {
  const gap = Math.min(wanted, width / (xs.length + 1));
  const out: number[] = [];
  for (const x of xs) out.push(Math.max(x, gap / 2, out.length ? out[out.length - 1] + gap : 0));
  for (let i = out.length - 1, limit = width - gap / 2; i >= 0; i--, limit -= gap) out[i] = Math.min(out[i], limit);
  return out;
}

export function buildBoard(current: Case, width: number, whole: boolean, showClock: boolean, missing?: Missing): Board {
  const events = new Map(current.events.map((e) => [e.id, e]));
  const gaps = new Map(current.gaps.map((g) => [g.id, g]));
  const cited = new Set(current.claims.flatMap((c) => c.evidence));
  const isMain = (e: LogEvent) => e.score >= current.suspicious_score || cited.has(e.id);
  const mainActions = current.actions.filter((a) => a.events.some((id) => isMain(events.get(id)!)));
  const mainIds = new Set(mainActions.flatMap((a) => a.events));
  const hasAttack = mainActions.length > 0;

  // The time range: the attack with a little room, or everything
  const others = (current.marks ?? []).map(([id, source, time, line, isMain]) => ({ isMain, dot: {
    id, source, line, time_utc: new Date(time).toISOString(), file: (current.files.find((f) => f.source === source) ?? current.files[0]).name } }));
  const times = whole || !hasAttack ? [...current.events.map(ms), ...others.map((o) => ms(o.dot)), ...(current.known?.to ? [Date.parse(current.known.to)] : [])]
    : [...mainIds].map((id) => ms(events.get(id)!));
  let start = times.reduce((a, b) => Math.min(a, b), Infinity);
  let end = times.reduce((a, b) => Math.max(a, b), -Infinity);
  if (!times.length) start = end = 0;
  const room = Math.max(5000, (end - start) * 0.06);
  start -= room;
  end += room;
  const fix = (current.clocks.find((c) => c.source === "network")?.clock_fix_s ?? 0) * 1000;
  let home: Segment = { start, end, x: 0, width };
  let segments = [home];
  let clockShift = 0;
  if (showClock && Math.abs(fix) > end - start) {
    // Two equal pieces of the axis, the corrected time and the logged time, with the empty time between cut out
    const half = (width - CUT) / 2;
    const at = (s: number, right: boolean): Segment => ({ start: s, end: s + end - start, x: right ? half + CUT : 0, width: half });
    home = at(start, fix > 0);
    const logged = at(start - fix, fix < 0);
    segments = fix < 0 ? [home, logged] : [logged, home];
    clockShift = logged.x - home.x;
  } else if (showClock) {
    home = { start: Math.min(start, start - fix), end: Math.max(end, end - fix), x: 0, width };
    segments = [home];
    clockShift = (-fix / (home.end - home.start)) * width;
  }
  const scale = (t: number) => home.x + ((t - home.start) / (home.end - home.start)) * home.width;
  const inside = (t: number) => t >= home.start && t <= home.end;

  // Each action in the attack window gets its own column, also one with a missing record that is not suspicious itself
  const columns = current.actions.filter((a) => (hasAttack && !whole ? inside(Date.parse(a.time_utc))
    && (a.gaps.length > 0 || a.events.some((id) => mainIds.has(id))) : a.events.some((id) => mainIds.has(id)))).sort(writtenOrder(events));
  const crowded = columns.length > MAX_COLUMNS;
  const places = spread(columns.map((a) => scale(Date.parse(a.time_utc)) - home.x), home.width, whole || crowded ? 0 : COLUMN).map((x) => x + home.x);
  const actionX = new Map(columns.map((a, i) => [a.id, places[i]]));
  const eventX = new Map(columns.flatMap((a, i) => a.events.map((id) => [id, places[i]] as const)));
  const xOf = (e: Dot) => eventX.get(e.id) ?? scale(ms(e));

  const main: Mark[] = [], normal: Mark[] = [];
  for (const e of current.events) {
    if (inside(ms(e))) (mainIds.has(e.id) ? main : normal).push({ event: e, x: xOf(e) });
  }
  for (const { dot, isMain } of others) if (inside(ms(dot))) (isMain ? main : normal).push({ event: dot, x: scale(ms(dot)) });

  const rings: Ring[] = [], threads: Thread[] = [];
  const placeOf = (g: Gap) => `${g.source}|${g.after_event}|${g.before_event}`;
  const ringAt = new Map<string, Ring>();
  for (const a of current.actions) {
    const t = Date.parse(a.time_utc);
    const x = actionX.get(a.id) ?? scale(t);
    if (!inside(t)) continue;
    const present = new Set(a.events.map((id) => events.get(id)!.source));
    const missing = new Set<Source>();
    for (const g of a.gaps.map((id) => gaps.get(id)!)) {
      if (isWholeLog(g)) continue; // the lane itself says that the log is absent
      missing.add(g.source);
      const ring = { key: `${a.id}|${g.source}`, source: g.source, x, gaps: [g.id], label: "", fresh: [] };
      rings.push(ring);
      ringAt.set(placeOf(g), ring);
    }
    const nodes = LANES.filter((s) => present.has(s) || missing.has(s)).map((source) => ({ source, missing: missing.has(source) }));
    const isMainAction = a.events.some((id) => mainIds.has(id));
    if (nodes.length > 1 && (isMainAction || missing.size > 0 || !whole)) threads.push({ action: a, x, main: isMainAction, nodes });
  }
  // A skipped number is the same missing record when it sits in the same place. Otherwise it gets its own ring
  for (const g of current.gaps) {
    if (g.kind !== "record_number" || !LANES.includes(g.source)) continue;
    const known = ringAt.get(placeOf(g));
    if (known) {
      known.gaps.push(g.id);
      continue;
    }
    const sides = [g.after_event, g.before_event].map((id) => (id ? events.get(id) : undefined)).filter((e) => e !== undefined);
    if (sides.length === 2 && sides.every((e) => inside(ms(e)))) {
      rings.push({ key: g.id, source: g.source, x: (xOf(sides[0]) + xOf(sides[1])) / 2, gaps: [g.id], label: "", fresh: [] });
    }
  }
  // Lines that are gone since the last run. One that left no gap in these logs gets a ring at its own time
  missing?.lines.forEach((m, i) => {
    const ring = rings.find((r) => (m.action ? r.key === `${m.action}|${m.source}` : m.gap !== null && r.gaps.includes(m.gap)));
    if (ring) ring.fresh.push(i);
    else if (LANES.includes(m.source) && inside(Date.parse(m.time_utc))) {
      rings.push({ key: `gone-${i}`, source: m.source, x: scale(Date.parse(m.time_utc)), gaps: m.gap ? [m.gap] : [], label: "", fresh: [i] });
    }
  });
  rings.sort((a, b) => a.fresh.length - b.fresh.length); // new ones are drawn last, so nothing covers them
  labelRings(rings);
  return { segments, width, main, normal, rings, threads, clockShift, hasAttack, crowded };
}

/** One "Missing" label per ring, or one with a count where rings stand close together. */
function labelRings(rings: Ring[]) {
  for (const lane of LANES) {
    const row = rings.filter((r) => r.source === lane).sort((a, b) => a.x - b.x);
    for (let i = 0; i < row.length;) {
      let j = i + 1;
      while (j < row.length && row[j].x - row[j - 1].x < 90) j++;
      row[Math.floor((i + j - 1) / 2)].label = j - i === 1 ? "Missing" : `Missing (${j - i})`;
      i = j;
    }
  }
}

/** Adds the lines, actions and gaps that the missing lines need, for those that did not come with the case. */
export function withMissing(current: Case, missing: Missing): Case {
  const add = <T extends { id: string }>(old: T[], extra: T[]) => {
    const known = new Set(old.map((x) => x.id));
    return [...old, ...extra.filter((x) => !known.has(x.id))];
  };
  const events = add(current.events, missing.events);
  const ids = new Set(events.map((e) => e.id));
  return { ...current, events, actions: add(current.actions, missing.actions), gaps: add(current.gaps, missing.gaps),
    marks: current.marks.filter((m) => !ids.has(m[0])) };
}

/** The attack window hides a missing line from another time. The board then starts with all records. */
export function outsideWindow(current: Case, missing: Missing): boolean {
  const board = buildBoard(current, 1000, false, false, missing);
  return board.hasAttack && missing.lines.some((_, i) => !board.rings.some((r) => r.fresh.includes(i)));
}

const S = 1000, M = 60 * S, H = 60 * M;
const NICE = [1, 2, 5, 10, 15, 30].map((n) => n * S).concat([1, 2, 5, 10, 15, 30].map((n) => n * M), [1, 2, 3, 6, 12, 24, 48].map((n) => n * H), [4, 7, 14, 30, 60, 120, 365].map((n) => n * 24 * H));

/** Round clock times in IST, with room for each label. */
export function axisTicks(start: number, end: number, width: number, room = 130): { t: number; x: number }[] {
  const step = NICE.find((n) => (n / (end - start)) * width >= room) ?? NICE[NICE.length - 1];
  const zone = 5.5 * H;
  const ticks = [];
  for (let t = Math.ceil((start + zone) / step) * step - zone; t <= end; t += step) ticks.push({ t, x: ((t - start) / (end - start)) * width });
  return ticks;
}
