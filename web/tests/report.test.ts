import assert from "node:assert/strict";
import { test } from "node:test";
import { aiText, onCards } from "../src/lib/compare.ts";
import { about, checkResult, numberFindings, writtenBy } from "../src/lib/report.ts";
import type { Case, Report, ReportLine } from "../src/lib/types.ts";

const line = (...claims: string[]) => ({ claims }) as ReportLine;
const make = (more: Partial<Report>): Report => ({
  writer: "template", model: null, offline: "There is no Gemini key in .env.", kept: 0, copied: 0, rejected: 0, no_answer: 0,
  sections: { summary: [], findings: [line("claim-2"), line("claim-3")], explanations: [], not_proven: [line("claim-1")] }, ...more,
} as unknown as Report);

test("the label always says who wrote the report", () => {
  assert.equal(writtenBy(make({})), "Written offline from the template, without AI. There is no Gemini key in .env.");
  assert.match(writtenBy(make({ writer: "ai", model: "gemini-3.8-flash", offline: "" })), /^Worded by Gemini \(gemini-3\.8-flash\)/);
  assert.match(writtenBy(make({ model: "gemini-3.8-flash", offline: "" })), /^Written offline .* every sentence from Gemini was rejected/);
});

test("the number of rejected sentences is always shown when an AI answered", () => {
  assert.equal(checkResult(make({})), null);
  assert.equal(checkResult(make({ model: "m", kept: 20 })), "20 AI sentences kept, 0 rejected.");
  assert.equal(checkResult(make({ model: "m", kept: 20, copied: 12 })), "20 AI sentences kept (12 word for word as in the template), 0 rejected.");
  assert.equal(checkResult(make({ model: "m", kept: 1, rejected: 3, no_answer: 2 })),
    "1 AI sentence kept, 3 rejected. 2 got no answer. Template sentences took their place.");
});

test("explanations point at the numbers of the findings", () => {
  const numbers = numberFindings(make({}));
  assert.equal(about(line("claim-1", "claim-3", "claim-2"), numbers), "About findings 1, 2 and 3");
  assert.equal(about(line("claim-1"), numbers), "About finding 3");
  assert.equal(about(line("note-1"), numbers), "About ML note 1");
  assert.equal(about(line("claim-1", "note-2"), numbers), "About finding 3, ML note 2");
});

test("text aimed at an AI has its own section, in every kind of case", () => {
  for (const verdict of ["attack", "review"]) {
    const c = { assessment: { verdict }, claims: [{ id: "a", topic: "ai_text", review: true }, { id: "b", topic: "login", review: false }] } as unknown as Case;
    assert.deepEqual([aiText(c).map((x) => x.id), onCards(c).map((x) => x.id)], [["a"], ["b"]]);
  }
});
