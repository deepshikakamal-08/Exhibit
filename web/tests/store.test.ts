import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { afterEach, test } from "node:test";
import { getLines, getPage } from "../src/lib/api.ts";
import { buildBoard } from "../src/lib/board.ts";
import { examples } from "../src/lib/search.ts";
import type { Case } from "../src/lib/types.ts";

const real = globalThis.fetch;
afterEach(() => { globalThis.fetch = real; });

const known = { user: ["ada b"], action: ["login_failed"], log: [], from: "2026-12-29T10:00:00.000Z", to: "2026-12-29T20:00:00.000Z" };
const make = (more: object) => ({ suspicious_score: 40, events: [], actions: [], gaps: [], claims: [], clocks: [],
  files: [{ name: "auth.log", source: "auth" }], marks: [], known, ...more }) as unknown as Case;

test("a search is sent as one encoded value, and a wrong search shows the engine's message", async () => {
  let asked = "";
  globalThis.fetch = (async (url: string) => {
    asked = url;
    return new Response(JSON.stringify({ detail: "user= needs a value." }), { status: 400 });
  }) as typeof fetch;
  await assert.rejects(getPage("ab", 'user="x&flagged=true#"', false, 2), /user= needs a value/);
  const sent = new URL(asked, "http://x").searchParams;
  assert.deepEqual([sent.get("search"), sent.getAll("flagged"), sent.get("page")], ['user="x&flagged=true#"', ["false"], "2"]);
});

test("many lines are asked for in parts the engine accepts", async () => {
  const sizes: number[] = [];
  globalThis.fetch = (async (_: string, init: RequestInit) => {
    const ids = JSON.parse(String(init.body));
    sizes.push(ids.length);
    return Response.json({ events: ids.map((id: string) => ({ id })) });
  }) as typeof fetch;
  const ids = Array.from({ length: 2300 }, (_, i) => `auth-${i}`);
  assert.deepEqual((await getLines("ab", ids)).map((e) => e.id), ids);
  assert.deepEqual(sizes, [1000, 1000, 300]);
});

test("example searches use values of this case, with quotes where needed", () => {
  assert.deepEqual(examples(make({})), ['user="ada b"', "action=login_failed from=2026-12-30"]); // 20:00 UTC is the next day in India
  const cited = make({ claims: [{ evidence: ["auth-1"] }], events: [{ id: "auth-1", user: "eve", src_ip: "10.0.0.9" }] });
  assert.deepEqual(examples(cited).slice(0, 2), ["user=eve", "ip=10.0.0.9"]);
});

test("lines that are not in the browser are dots on the board, over the whole time of the case", () => {
  const at = Date.parse("2026-12-29T12:00:00Z");
  const board = buildBoard(make({ marks: [["auth-7", "auth", at, 7, 0], ["auth-8", "auth", at + 5000, 8, 1]] }), 1000, true, false);
  assert.deepEqual(board.normal.map((m) => [m.event.id, m.event.file, m.event.line]), [["auth-7", "auth.log", 7]]);
  assert.deepEqual(board.main.map((m) => m.event.id), ["auth-8"]);
  assert.ok(board.segments[0].end > Date.parse(known.to!));
});

test("the timeline and the list of cases show log text as text", () => {
  for (const name of ["Timeline", "PastCases"]) assert.ok(!readFileSync(`src/components/${name}.tsx`, "utf8").includes("dangerously"));
});
