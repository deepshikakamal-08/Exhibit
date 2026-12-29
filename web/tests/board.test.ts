import assert from "node:assert/strict";
import { test } from "node:test";
import { axisTicks, buildBoard, COLUMN, outsideWindow, spread, withMissing } from "../src/lib/board.ts";
import { numberExhibits } from "../src/lib/exhibits.ts";
import type { Case, Missing, Source } from "../src/lib/types.ts";

const SOURCES: Source[] = ["auth", "file", "process", "network"];
const T0 = Date.parse("2026-12-29T10:00:00Z");

/** One action per entry, `at` seconds after 10:00:00. `gone` is a log whose line is missing. */
function make(entries: { at: number; score?: number; gone?: Source }[]): Case {
  const events: unknown[] = [], actions: unknown[] = [], gaps: unknown[] = [];
  entries.forEach(({ at, score = 0, gone }, n) => {
    const time_utc = new Date(T0 + at * 1000).toISOString();
    const present = SOURCES.filter((s) => s !== gone);
    for (const source of present) events.push({ id: `${source}-${n}`, source, time_utc, score, line: n + 1, raw: `${source} line ${n}`, record_no: null });
    if (gone) gaps.push({ id: `gap-${n}`, source: gone, kind: "orphan", after_event: `${gone}-${n - 1}`, before_event: `${gone}-${n + 1}` });
    actions.push({ id: `action-${n}`, time_utc, events: present.map((s) => `${s}-${n}`), gaps: gone ? [`gap-${n}`] : [], network_by_time_only: false });
  });
  return { suspicious_score: 40, marks: [], files: [{ name: "x" }], events, actions, gaps, claims: [],
    clocks: [{ source: "network", status: "corrected", clock_fix_s: -420, pairs: 9 }] } as unknown as Case;
}
const attack = [{ at: -9000 }, { at: 0, score: 75 }, { at: 0, score: 45 }, { at: 9, score: 50 }];
const afterDeletion = attack.map((a, i) => (i === 1 ? { ...a, gone: "auth" as Source } : a));

test("every link on the board is an action the engine joined", () => {
  const current = make(afterDeletion);
  const board = buildBoard(current, 1000, false, false);
  assert.equal(board.threads.length, 3);
  for (const t of board.threads) {
    const lanes = t.nodes.filter((n) => !n.missing).map((n) => `${n.source}-${t.action.id.slice(7)}`);
    assert.deepEqual(lanes, t.action.events);
  }
});

test("the default view is the attack window, and actions in one second stay apart", () => {
  const current = make(attack);
  const board = buildBoard(current, 1000, false, false);
  assert.equal(board.main.length, 12);
  assert.equal(board.normal.length, 0); // the normal action hours earlier is outside
  const xs = board.threads.map((t) => t.x);
  assert.ok(xs[1] - xs[0] >= COLUMN);
  assert.equal(buildBoard(current, 1000, true, false).normal.length, 4);
});

test("a missing record is one ring in its own lane, and only a new one is animated", () => {
  const after = make(afterDeletion);
  const { rings } = buildBoard(after, 1000, false, false);
  assert.deepEqual(rings.map((r) => [r.key, r.source, r.label]), [["action-1|auth", "auth", "Missing"]]);
  assert.deepEqual(rings[0].fresh, []); // the engine did not say that it is new
  const known = buildBoard(after, 1000, false, false, gone({ action: "action-1", gap: "gap-1" })).rings;
  assert.deepEqual(known.map((r) => [r.key, r.fresh]), [["action-1|auth", [0]]]);
});

/** What the engine says about one missing line of the login log. */
const gone = (line: Partial<Missing["lines"][number]>, more: Partial<Missing> = {}): Missing => ({ total: 1, actions: [], gaps: [], events: [], ...more,
  lines: [{ source: "auth", line: 1, raw: "x", time_utc: new Date(T0).toISOString(), action: null, gap: null, ...line }] });

test("a missing line that did not come with the case still gets its new ring", () => {
  // The browser has only the attack. The engine sends the ordinary action, its gap and its lines along
  const full = make([{ at: -9000, gone: "auth" }, ...attack.slice(1)]);
  const ordinary = (x: { id: string }) => x.id.endsWith("-0");
  const browser = { ...full, events: full.events.filter((x) => !ordinary(x)), actions: full.actions.filter((x) => !ordinary(x)), gaps: [],
    marks: full.events.filter(ordinary).map((e) => [e.id, e.source, Date.parse(e.time_utc), e.line, 0]) } as Case;
  const missing = gone({ action: "action-0", gap: "gap-0", time_utc: full.actions[0].time_utc },
    { actions: full.actions.filter(ordinary), gaps: full.gaps, events: full.events.filter(ordinary) });
  const current = withMissing(browser, missing);
  assert.equal(current.marks.length, 0); // no dot is drawn twice
  assert.equal(current.events.length, full.events.length);
  assert.ok(outsideWindow(current, missing)); // so the board starts with all records
  const rings = buildBoard(current, 1000, true, false, missing).rings;
  assert.deepEqual(rings.map((r) => [r.key, r.fresh]), [["action-0|auth", [0]]]);
  assert.equal(outsideWindow(make(afterDeletion), gone({ action: "action-1", gap: "gap-1" })), false);
});

test("a missing line that left no gap gets a ring at its own time", () => {
  const { rings } = buildBoard(make(attack), 1000, false, false, gone({}));
  assert.deepEqual(rings.map((r) => [r.key, r.source, r.gaps, r.fresh, r.label]), [["gone-0", "auth", [], [0], "Missing"]]);
});

test("clock view: logged times get their own piece of the axis, as far away as the measured error", () => {
  const board = buildBoard(make(attack), 1000, false, true);
  const [corrected, logged] = board.segments;
  assert.equal(logged.start - corrected.start, 420_000);
  assert.equal(board.clockShift, logged.x - corrected.x);
  for (const m of board.main) assert.ok(m.x <= corrected.width);
});

test("exhibits are numbered in time order and only for cited lines", () => {
  const current = make(attack);
  current.claims = [{ evidence: ["auth-3", "file-1"] }] as unknown as Case["claims"];
  assert.deepEqual([...numberExhibits(current)], [["file-1", 1], ["auth-3", 2]]);
});

test("thousands of actions stay at their true time and inside the board", () => {
  const board = buildBoard(make(Array.from({ length: 2000 }, (_, i) => ({ at: i, score: 45 }))), 1000, false, false);
  assert.equal(board.crowded, true);
  assert.ok(board.main.every((m, i, all) => m.x >= 0 && m.x <= 1000 && (i < 4 || m.x >= all[i - 4].x)));
});

test("spreading keeps the order and stays inside, and an empty case does not break the board", () => {
  const xs = spread([5, 5, 5, 98, 99], 100, 30);
  assert.ok(xs.every((x, i) => x >= 0 && x <= 100 && (!i || x > xs[i - 1])));
  assert.equal(buildBoard(make([]), 500, false, false).hasAttack, false);
  assert.ok(axisTicks(T0, T0 + 60_000, 1000).length > 1);
});

test("dates on the axis never overlap, also when the logs cover a year", () => {
  for (const days of [1, 10, 71, 365]) {
    const ticks = axisTicks(T0 - days * 86_400_000, T0, 1070);
    assert.ok(ticks.length >= 2);
    for (let i = 1; i < ticks.length; i++) assert.ok(ticks[i].x - ticks[i - 1].x >= 130);
  }
});
