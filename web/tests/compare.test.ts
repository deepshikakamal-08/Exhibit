import assert from "node:assert/strict";
import { test } from "node:test";
import { claimKey, compareRuns, headline, onCards } from "../src/lib/compare.ts";
import { clockSentence, stages } from "../src/lib/format.ts";
import { splitGaps } from "../src/lib/gaps.ts";
import { clear, load, save } from "../src/lib/session.ts";
import type { Case, Claim, Clock, Gap, Stage, Status } from "../src/lib/types.ts";

const claim = (text: string, status: Status, topic = ""): Claim =>
  ({ id: text, stage: "entry", text, status, evidence: [], gaps: [], attack_ids: [], why: "", topic, review: false });
const run = (...claims: Claim[]) => ({ claims }) as unknown as Case;

const LOGIN = "staff07 logged in at 30 Dec 2026 13:00:00 IST.";

test("a weaker status is reported", () => {
  const changes = compareRuns(run(claim(LOGIN, "corroborated")),
    run(claim(LOGIN, "single_source")));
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
  const guess = claim("1 failed login from x for: y.", "corroborated");
  assert.equal(headline([guess, claim(LOGIN, "corroborated", "login")], "entry")?.text, LOGIN);
  assert.equal(headline([guess, claim("How is not shown.", "not_proven")], "entry")?.text, "How is not shown.");
});

test("a merged claim is still the same claim when its times change", () => {
  const act = (text: string) => claimKey({ ...claim(text, "corroborated"), stage: "action" });
  assert.equal(act("staff07 made a zip of all marks at 29 Dec 2026 15:52:12 IST."),
    act("staff07 made a zip of all marks 2 times at 15:52:12 and 15:52:19 IST on 29 Dec 2026."));
  assert.equal(act("staff07 changed a mark at 29 Dec 2026 15:52:12 IST."),
    act("staff07 changed marks 2 times, at 15:52:12 and 15:52:19 IST on 29 Dec 2026."));
  assert.notEqual(act("The changed mark was STU012 Maths, at 29 Dec 2026 15:52:12 IST."),
    act("The changed mark was STU027 Physics, at 29 Dec 2026 15:52:12 IST."));
  // Two logins at different times are two different logins
  assert.notEqual(claimKey(claim(LOGIN, "corroborated")), claimKey(claim(LOGIN.replace("13:00", "13:05"), "corroborated")));
});

test("gaps linked to a claim or an unusual event come first, the rest are kept apart", () => {
  const gap = (id: string, evidence: string[]) => ({ id, evidence }) as unknown as Gap;
  const { linked, other } = splitGaps({
    events: [{ id: "auth-1" }, { id: "auth-2" }], actions: [{ events: ["auth-1"], verdict: "review" }, { events: ["auth-2"], verdict: null }],
    claims: [{ ...claim("x", "not_proven"), gaps: ["g1"] }],
    gaps: [gap("g3", ["auth-2"]), gap("g1", []), gap("g2", ["auth-1"])],
  } as unknown as Case);
  assert.deepEqual([linked.map((g) => g.id), other.map((g) => g.id)], [["g1", "g2"], ["g3"]]);
});

test("the comparison is remembered without the events, and can be cleared", () => {
  const data = new Map<string, string>();
  const store = { getItem: (k: string) => data.get(k) ?? null, setItem: (k: string, v: string) => void data.set(k, v),
    removeItem: (k: string) => void data.delete(k) };
  const previous = { created_utc: "t", claims: [claim(LOGIN, "corroborated")], events: ["big"] } as unknown as Case;
  save(store, { currentId: "abc", previous });
  assert.deepEqual(load(store), { currentId: "abc", previous: { created_utc: "t", claims: previous.claims } });
  clear(store);
  assert.equal(load(store), null);
  store.setItem("exhibit-a", "{broken");
  assert.equal(load(store), null);
});

test("the clock sentence uses the measured values", () => {
  const clock = (status: Clock["status"], clock_fix_s: number, pairs: number): Clock =>
    ({ source: "network", status, clock_fix_s, pairs, note: "" });
  assert.equal(clockSentence(clock("corrected", -420, 1248)), "Firewall clock 420 seconds fast, from 1248 matching pairs");
  assert.equal(clockSentence(clock("corrected", 90, 4)), "Firewall clock 90 seconds slow, from 4 matching pairs");
  assert.equal(clockSentence(clock("not_verified", 0, 2)), "Firewall clock not verified: only 2 matching pairs found");
});

test("the same facts under another assessment are not a change", () => {
  const facts = [claim(LOGIN, "corroborated", "login"), { ...claim("staff07 changed a mark at 29 Dec 2026 16:40:08 IST.", "corroborated", "edit"), stage: "action" as const }];
  assert.deepEqual(compareRuns(run(...facts), run(...facts.map((c) => ({ ...c, review: true })))), []);
});

test("in a review case the cards lead with the login, the change and the impact, and a deleted line lowers the login", () => {
  const review = (stage: Stage, text: string, status: Status, topic = "") => ({ ...claim(text, status, topic), stage, review: true });
  const facts = (login: Status) => [review("entry", "1 failed login from x for: y.", "corroborated"), review("entry", LOGIN, login, "login"),
    review("action", "staff07 opened the marks page 1 time from x.", "corroborated", "view"),
    review("action", "staff07 changed a mark at 30 Dec 2026 13:00:05 IST.", "corroborated", "edit"),
    review("impact", "Stored marks were changed 1 time from x.", "corroborated", "edit")];
  const current = { assessment: { verdict: "review" }, claims: facts("single_source") } as unknown as Case;
  assert.deepEqual(stages("review").map(({ stage }) => headline(onCards(current), stage)?.text),
    [LOGIN, facts("corroborated")[3].text, facts("corroborated")[4].text]);
  assert.equal(stages("review")[0].title, "How they signed in");
  assert.deepEqual(compareRuns(run(...facts("corroborated")), current).map((c) => [c.text, c.from, c.to]), [[LOGIN, "corroborated", "single_source"]]);
});

test("next to a likely attack, unusual activity by others stays off the cards", () => {
  const claims = [claim(LOGIN, "corroborated", "login"), { ...claim("staff02 logged in.", "corroborated", "login"), review: true }];
  const on = (verdict: string) => onCards({ assessment: { verdict }, claims } as unknown as Case).length;
  assert.deepEqual([on("attack"), on("review")], [1, 2]);
});

test("an unusual amount is the same finding when a deleted line changes its numbers", () => {
  const act = (text: string, topic = "") => claimKey({ ...claim(text, "corroborated", topic), stage: "action" });
  const amount = (n: number, day = 28) => act(`staff02 changed marks ${n} times in 4 minutes on ${day} Dec 2026. The busiest hour usually has ${n % 3} on other days.`, "unusual");
  assert.equal(amount(40), amount(39));
  assert.notEqual(amount(40), amount(40, 27));
  assert.notEqual(amount(40), act("staff02 changed marks 2 times at 02:10 IST on 28 Dec 2026, when almost nobody works.", "unusual"));
  assert.equal(act("staff02 changed marks 40 times, between 14:00:00 and 14:04:00 IST on 28 Dec 2026."), act("staff02 changed a mark at 28 Dec 2026 14:00:00 IST."));
  assert.equal(act("The file log names 40 different marks in 40 of these changes."), act("The file log names 39 different marks in 39 of these changes."));
});
