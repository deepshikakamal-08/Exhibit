import assert from "node:assert/strict";
import { test } from "node:test";
import { claimKey, compareRuns, headline } from "../src/lib/compare.ts";
import { clockSentence } from "../src/lib/format.ts";
import type { Case, Claim, Clock, Status } from "../src/lib/types.ts";

const claim = (text: string, status: Status, attack_ids: string[] = []): Claim =>
  ({ id: text, stage: "entry", text, status, evidence: [], gaps: [], attack_ids });
const run = (...claims: Claim[]) => ({ claims }) as unknown as Case;

const LOGIN = "staff07 was logged in from 10.0.0.9 at 30 Dec 2026 13:00:00 IST.";

test("a weaker status is reported even when the engine adds the time-only remark", () => {
  const changes = compareRuns(run(claim(LOGIN, "corroborated")),
    run(claim(`${LOGIN} The address was matched by time only.`, "single_source")));
  assert.deepEqual(changes.map((c) => [c.from, c.to, c.gone]), [["corroborated", "single_source", false]]);
});

test("a claim the new logs no longer support becomes not proven", () => {
  const changes = compareRuns(run(claim(LOGIN, "corroborated")), run(claim("How is not shown.", "not_proven")));
  assert.deepEqual(changes.map((c) => [c.from, c.to, c.gone]),
    [["corroborated", "not_proven", true], [null, "not_proven", false]]);
});

test("the same findings give no changes, and counts do not matter", () => {
  assert.equal(compareRuns(run(claim(LOGIN, "corroborated")), run(claim(LOGIN, "corroborated"))).length, 0);
  assert.equal(claimKey(claim("1 failed login from 10.0.0.9 for: staff07.", "corroborated")),
    claimKey(claim("3 failed logins from 10.0.0.9 for: staff01, staff07.", "corroborated")));
});

test("the entry card leads with the login, or with what is not proven", () => {
  const guess = claim("1 failed login from x for: y.", "corroborated", ["T1110.001"]);
  assert.equal(headline([guess, claim(LOGIN, "corroborated", ["T1078"])], "entry")?.text, LOGIN);
  assert.equal(headline([guess, claim("How is not shown.", "not_proven")], "entry")?.text, "How is not shown.");
});

test("the clock sentence uses the measured values", () => {
  const clock = (status: Clock["status"], clock_fix_s: number, pairs: number): Clock =>
    ({ source: "network", status, clock_fix_s, pairs, note: "" });
  assert.equal(clockSentence(clock("corrected", -420, 1248)), "Firewall clock 420 seconds fast, from 1248 matching pairs");
  assert.equal(clockSentence(clock("corrected", 90, 4)), "Firewall clock 90 seconds slow, from 4 matching pairs");
  assert.equal(clockSentence(clock("not_verified", 0, 2)), "Firewall clock not verified: only 2 matching pairs found");
});
