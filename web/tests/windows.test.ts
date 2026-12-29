import assert from "node:assert/strict";
import { test } from "node:test";
import { buildBoard } from "../src/lib/board.ts";
import { claimKey, headline, onCards, ruleMatches } from "../src/lib/compare.ts";
import { clockLine, logName } from "../src/lib/format.ts";
import type { Case, Claim, Clock } from "../src/lib/types.ts";

const clock = (host: string, status: Clock["status"]) => ({ source: "network", host, status, clock_fix_s: 0, pairs: 3, note: "" });
const make = (...clocks: object[]) => ({ kind: "windows", clocks }) as unknown as Case;

test("the clock sentence counts only the computers that were really checked", () => {
  assert.equal(clockLine(make(clock("A", "reference"), clock("B", "corrected"), clock("C", "not_verified"))), "Clocks of 1 of 2 other computers checked against A");
  assert.match(clockLine(make(clock("A", "reference"))), /Only one computer/);
});

test("an exam portal case keeps its own clock sentence and log names", () => {
  assert.equal(clockLine({ clocks: [{ source: "network", status: "corrected", clock_fix_s: -420, pairs: 9 }] } as unknown as Case),
    "Firewall clock 420 seconds fast, from 9 matching pairs");
  assert.equal(logName({ source: "auth" }), "Login log");
  assert.equal(logName({ source: "auth", log: "PC-A, Security log" }), "PC-A, Security log");
});

test("a gap beside lines that are not read draws no ring on a lane", () => {
  const line = (id: string, source: string, at: number) => ({ id, source, time_utc: new Date(at * 1000).toISOString(), score: 0, line: at, raw: id });
  const board = buildBoard({ kind: "windows", suspicious_score: 40, claims: [], clocks: [], actions: [],
    events: [line("a", "other", 1), line("b", "other", 2), line("c", "auth", 3), line("d", "auth", 4)],
    gaps: [{ id: "gap-1", source: "other", kind: "record_number", after_event: "a", before_event: "b" },
      { id: "gap-2", source: "auth", kind: "record_number", after_event: "c", before_event: "d" }] } as unknown as Case, 1000, true, false);
  assert.deepEqual(board.rings.map((r) => r.key), ["gap-2"]);
});

test("the cards lead with the started program and the new account", () => {
  const claims = [{ stage: "action", topic: "", status: "corroborated" }, { stage: "action", topic: "program", status: "single_source" },
    { stage: "impact", topic: "account", status: "single_source" }] as Claim[];
  assert.equal(headline(claims, "action"), claims[1]);
  assert.equal(headline(claims, "impact"), claims[2]);
});

const match = (id: string, text: string) => ({ stage: "action", topic: "sigma", review: true, status: "corroborated", text, rule: { id } }) as Claim;

test("a rule match is never on the cards", () => {
  for (const verdict of ["attack", "review"]) {
    const current = { assessment: { verdict }, claims: [match("a", "x"), { stage: "action", topic: "program", review: false } as Claim] } as unknown as Case;
    assert.deepEqual(onCards(current).map((c) => c.topic), ["program"]);
    assert.equal(ruleMatches(current).length, 1);
  }
});

test("a rule match is the same one when only counts and times change", () => {
  const key = (id: string, n: string, end: string) => claimKey(match(id, `The Sigma rule "Task at 00:00" matches ${n} on PC by ada ${end}.`));
  assert.equal(key("a", "1 line", "at 22 Oct 2020 13:59:52 IST"), key("a", "1,200 lines", "between 22 Oct 2020 13:59:52 and 14:00:01 IST"));
  assert.notEqual(key("a", "1 line", "at 22 Oct 2020 13:59:52 IST"), key("b", "1 line", "at 22 Oct 2020 13:59:52 IST"));
});
