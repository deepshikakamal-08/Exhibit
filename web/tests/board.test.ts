import assert from "node:assert/strict";
import { test } from "node:test";
import { axisTicks, buildBoard, COLUMN, newlyMissing, spread } from "../src/lib/board.ts";
import { numberExhibits } from "../src/lib/exhibits.ts";
import type { Case, Source } from "../src/lib/types.ts";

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
  return { suspicious_score: 40, events, actions, gaps, claims: [],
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
  const [before, after] = [make(attack), make(afterDeletion)];
  const { rings } = buildBoard(after, 1000, false, false);
  assert.deepEqual(rings.map((r) => [r.key, r.source, r.label]), [["action-1|auth", "auth", "Missing"]]);
  assert.deepEqual([...newlyMissing(before, after)], ["action-1|auth"]);
  assert.equal(newlyMissing(after, after).size, 0);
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
