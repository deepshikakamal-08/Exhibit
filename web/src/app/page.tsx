"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { ChallengePanel } from "../components/ChallengePanel.tsx";
import { Changes } from "../components/Changes.tsx";
import { ClockStrip } from "../components/ClockStrip.tsx";
import { Evidence, type Selection } from "../components/Evidence.tsx";
import { EvidenceBoard } from "../components/EvidenceBoard.tsx";
import { Files } from "../components/Files.tsx";
import { Gaps } from "../components/Gaps.tsx";
import { Header } from "../components/Header.tsx";
import { Start } from "../components/Start.tsx";
import { Steps } from "../components/Steps.tsx";
import { Timeline } from "../components/Timeline.tsx";
import { AlsoUnusual, Assessment, claimSelection, LostLogs, Verdict } from "../components/Verdict.tsx";
import { getCase, investigate } from "../lib/api.ts";
import { type EarlierRun, headline, onCards } from "../lib/compare.ts";
import { numberExhibits } from "../lib/exhibits.ts";
import { clear, load, save } from "../lib/session.ts";
import type { Case, Counts } from "../lib/types.ts";

/** The same counts the engine reported while it worked. */
const finalCounts = (c: Case): Counts => ({
  read: c.files.reduce((n, f) => n + f.events + f.bad_lines.length, 0),
  clocks: c.clocks.find((x) => x.source === "network")?.pairs ?? 0,
  gaps: c.gaps.length, claims: c.claims.length,
});

export default function Page() {
  const [current, setCurrent] = useState<Case | null>(null);
  const [previous, setPrevious] = useState<EarlierRun | null>(null);
  const [justBefore, setJustBefore] = useState<Case | null>(null); // only to animate what changed, gone after a reload
  const [selected, setSelected] = useState<Selection | null>(null);
  const [counts, setCounts] = useState<Counts>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [opened, setOpened] = useState(0);
  const [challenged, setChallenged] = useState<string | null>(null); // the claim being challenged
  const [asked, setAsked] = useState(0);
  const evidence = useRef<HTMLElement>(null);
  const panel = useRef<HTMLElement>(null);

  function show(result: Case, earlier: EarlierRun | null, before: Case | null) {
    setPrevious(earlier);
    setJustBefore(before);
    setCurrent(result);
    setChallenged(null); // claim ids belong to one run
    const first = headline(onCards(result), "entry");
    setSelected(first ? claimSelection(first) : null);
  }

  // After a page reload, bring back the last run and what it was compared with
  useEffect(() => {
    const saved = load(sessionStorage);
    if (!saved) return;
    setBusy(true);
    getCase(saved.currentId)
      .then((result) => show(result, saved.previous, null))
      .catch((problem: Error) => {
        clear(sessionStorage);
        setError(`The last run could not be loaded again. ${problem.message}`);
      })
      .finally(() => setBusy(false));
  }, []);

  function startNew() {
    clear(sessionStorage);
    setCurrent(null);
    setPrevious(null);
    setJustBefore(null);
    setSelected(null);
    setError("");
  }

  async function run(files?: File[]) {
    setBusy(true);
    setError("");
    setCounts({});
    try {
      const result = await investigate((step, count) => setCounts((old) => ({ ...old, [step]: count })), files);
      show(result, current, current);
      save(sessionStorage, { currentId: result.id, previous: current });
    } catch (problem) {
      setError(problem instanceof Error ? problem.message : "Something went wrong.");
    } finally {
      setBusy(false);
    }
  }

  function open(selection: Selection) {
    setSelected(selection);
    setOpened((n) => n + 1);
  }
  // Scroll only as far as needed, so the board stays in view when the evidence below it fits
  useEffect(() => {
    if (!opened) return;
    evidence.current?.scrollIntoView({ block: "nearest" });
    evidence.current?.focus({ preventScroll: true });
  }, [opened]);

  function challenge(claimId: string) {
    setChallenged(challenged === claimId ? null : claimId);
    setAsked((n) => n + 1);
  }
  useEffect(() => {
    if (!asked) return;
    panel.current?.scrollIntoView({ block: "start" });
    panel.current?.focus({ preventScroll: true });
  }, [asked]);

  const events = useMemo(() => new Map(current?.events.map((e) => [e.id, e])), [current]);
  const exhibits = useMemo(() => (current ? numberExhibits(current) : new Map<string, number>()), [current]);

  const challenges = useMemo(() => new Set(current?.challenges.map((x) => x.claim)), [current]);
  const defence = current?.challenges.find((x) => x.claim === challenged);
  const accused = current?.claims.find((c) => c.id === challenged);
  const ask = { challenges, challenged, onChallenge: challenge };

  return (
    <div className="mx-auto min-h-screen max-w-[1360px] bg-paper px-4 pb-16 sm:px-8 lg:px-12 2xl:max-w-[1780px]">
      <Header busy={busy} hasCase={!!current} onLive={() => run()} onUpload={run} onStartNew={startNew} />
      <main aria-busy={busy}>
        <div role="status" className="sr-only">{busy ? "Investigating" : current ? "Investigation finished" : ""}</div>
        {error && (
          <div role="alert" className="mt-8 border-2 border-red p-5">
            <p className="text-xl font-bold text-red">The investigation did not finish</p>
            <p className="mt-1 text-lg break-words">{error}</p>
            {current && <p className="mt-1 text-soft">The result below is from the earlier run.</p>}
          </div>
        )}
        {!current && <Start busy={busy} counts={counts} onLive={() => run()} />}
        {current && (
          <>
            <div className="mt-6"><Steps compact counts={busy ? counts : finalCounts(current)} /></div>
            <div className={`${busy ? "opacity-50" : ""} ${justBefore ? "" : "still"}`}>
              <LostLogs current={current} />
              <Assessment current={current} />
              <Verdict key={`v-${current.id}`} current={current} previous={previous} events={events} exhibits={exhibits}
                selected={selected} onOpen={open} {...ask} />
              <AlsoUnusual current={current} events={events} exhibits={exhibits} selected={selected} onOpen={open} {...ask} />
              {defence && accused && (
                <ChallengePanel ref={panel} claim={accused} challenge={defence} events={events} onOpen={open} onClose={() => setChallenged(null)} />
              )}
              <EvidenceBoard key={`b-${current.id}`} current={current} before={justBefore} exhibits={exhibits}
                selection={selected} onOpen={open} />
              <Evidence ref={evidence} selection={selected} events={events} exhibits={exhibits} current={current} onOpen={open}
                onBack={defence && (() => setAsked((n) => n + 1))} />
              {previous && <Changes key={current.id} before={previous} after={current} />}
              <Gaps current={current} events={events} onOpen={open} />
              <Timeline key={`t-${current.id}`} current={current} onOpen={open} />
              <ClockStrip clocks={current.clocks} />
              <Files current={current} />
            </div>
          </>
        )}
      </main>
    </div>
  );
}
