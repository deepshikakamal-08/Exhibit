import assert from "node:assert/strict";
import { test } from "node:test";
import { challengeSummary, GROUPS } from "../src/lib/challenge.ts";
import type { Challenge, Explanation } from "../src/lib/types.ts";

const make = (...states: Explanation["state"][]): Challenge =>
  ({ claim: "claim-1", not_relevant: [], explanations: states.map((state, n) => ({ name: `e${n}`, state, why: "", evidence: [], settle: "" })) });

test("the summary never says more than the rules found", () => {
  assert.equal(challengeSummary(make("fits", "fits", "weakened")), "2 innocent explanations still fit. The logs alone cannot settle this.");
  assert.equal(challengeSummary(make("fits", "ruled_out")), "1 innocent explanation still fits. The logs alone cannot settle this.");
  assert.match(challengeSummary(make("weakened", "weakened", "ruled_out")), /speak against every .* they are not ruled out/);
  assert.match(challengeSummary(make("weakened")), /it is not ruled out/);
  assert.match(challengeSummary(make("ruled_out")), /rule out every/);
});

test("every state has its own group, and an empty group says so", () => {
  assert.deepEqual(GROUPS.map((g) => g.state), ["fits", "weakened", "ruled_out"]);
  assert.match(GROUPS[2].none, /do not rule out any/);
});
