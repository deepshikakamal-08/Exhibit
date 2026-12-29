"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { Changes } from "../components/Changes.tsx";
import { ClockStrip } from "../components/ClockStrip.tsx";
import { Evidence, type Selection } from "../components/Evidence.tsx";
import { Files } from "../components/Files.tsx";
import { Gaps } from "../components/Gaps.tsx";
import { Header } from "../components/Header.tsx";
import { Timeline } from "../components/Timeline.tsx";
import { Verdict } from "../components/Verdict.tsx";
import { getCase, investigate } from "../lib/api.ts";
import { type EarlierRun, headline } from "../lib/compare.ts";
import { clear, load, save } from "../lib/session.ts";
import type { Case } from "../lib/types.ts";

export default function Page() {
  const [current, setCurrent] = useState<Case | null>(null);
  const [previous, setPrevious] = useState<EarlierRun | null>(null);
  const [restored, setRestored] = useState(false);
  const [selected, setSelected] = useState<Selection | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const evidence = useRef<HTMLElement>(null);

  function show(result: Case, earlier: EarlierRun | null, fromReload: boolean) {
    setPrevious(earlier);
    setCurrent(result);
    setRestored(fromReload);
    const first = headline(result.claims, "entry");
    setSelected(first ? { title: first.text, status: first.status, why: first.why, events: first.evidence, gaps: first.gaps } : null);
  }

  // After a page reload, bring back the last run and what it was compared with
  useEffect(() => {
    const saved = load(sessionStorage);
    if (!saved) return;
    setBusy(true);
    getCase(saved.currentId)
      .then((result) => show(result, saved.previous, true))
      .catch((problem: Error) => setError(`The last run could not be loaded again. ${problem.message}`))
      .finally(() => setBusy(false));
  }, []);

  function startNew() {
    clear(sessionStorage);
    setCurrent(null);
    setPrevious(null);
    setSelected(null);
    setError("");
  }

  async function run(files?: File[]) {
    setBusy(true);
    setError("");
    try {
      const result = await investigate(files);
      show(result, current, false);
      save(sessionStorage, { currentId: result.id, previous: current });
    } catch (problem) {
      setError(problem instanceof Error ? problem.message : "Something went wrong.");
    } finally {
      setBusy(false);
    }
  }

  function open(selection: Selection) {
    setSelected(selection);
    evidence.current?.scrollIntoView({ block: "start" });
    evidence.current?.focus({ preventScroll: true });
  }

  const events = useMemo(() => new Map(current?.events.map((e) => [e.id, e])), [current]);

  return (
    <div className="mx-auto min-h-screen max-w-[1360px] bg-paper px-4 pb-16 sm:px-8 lg:px-12">
      <Header busy={busy} hasCase={!!current} onLive={() => run()} onUpload={run} onStartNew={startNew} />
      <main aria-busy={busy}>
        <div role="status" className="sr-only">{busy ? "Reading the logs" : current ? "Investigation finished" : ""}</div>
        {error && (
          <div role="alert" className="mt-8 border-2 border-red p-5">
            <p className="text-xl font-bold text-red">The investigation did not finish</p>
            <p className="mt-1 text-lg break-words">{error}</p>
            {current && <p className="mt-1 text-soft">The result below is from the earlier run.</p>}
          </div>
        )}
        {!current && !error && (
          <div className="max-w-3xl py-16 sm:py-24">
            <p className="text-3xl leading-tight font-bold sm:text-5xl">
              {busy ? "Reading the logs…" : "What happened, and what cannot be proven."}
            </p>
            <p className="mt-6 text-xl text-soft">
              {busy ? "Hashing each file, checking the clocks and matching the four logs line by line."
                : "Investigate the live logs from the exam portal, or upload up to four log files."}
            </p>
          </div>
        )}
        {current && (
          <div className={`${busy ? "opacity-50" : ""} ${restored ? "still" : ""}`}>
            {previous && <Changes key={current.id} before={previous} after={current} />}
            <Verdict key={`v-${current.id}`} current={current} previous={previous} selected={selected} onOpen={open} />
            <Evidence ref={evidence} selection={selected} events={events} current={current} onOpen={open} />
            <Gaps current={current} events={events} onOpen={open} />
            <Timeline key={`t-${current.id}`} current={current} onOpen={open} />
            <ClockStrip clocks={current.clocks} />
            <Files current={current} />
          </div>
        )}
      </main>
    </div>
  );
}
