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
import { Report } from "../components/Report.tsx";
import { Start } from "../components/Start.tsx";
import { Steps } from "../components/Steps.tsx";
import { Timeline } from "../components/Timeline.tsx";
import { Chains } from "../components/Chains.tsx";
import { AiText, AlsoUnusual, Assessment, claimSelection, LoggingOff, LostLogs, RuleMatches, Verdict, WorthALook } from "../components/Verdict.tsx";
import { getCase, getLines, getMissing, investigate, writeReport } from "../lib/api.ts";
import { withMissing } from "../lib/board.ts";
import { type EarlierRun, headline, onCards } from "../lib/compare.ts";
import { numberExhibits } from "../lib/exhibits.ts";
import { clear, load, save } from "../lib/session.ts";
import type { Case, Counts, LogEvent, Missing, Report as WrittenReport } from "../lib/types.ts";

/** The same counts the engine reported while it worked. */
const finalCounts = (c: Case): Counts => ({
  read: c.files.reduce((n, f) => n + f.events + f.bad_lines_total + (f.other_events ?? 0) + (f.copies ?? 0), 0),
  clocks: c.clocks.filter((x) => x.source === "network").reduce((n, x) => n + (x.pairs ?? 0), 0),
  gaps: c.counts.gaps, claims: c.claims.length,
});

export default function Page() {
  const [current, setCurrent] = useState<Case | null>(null);
  const [previous, setPrevious] = useState<EarlierRun | null>(null);
  const [justRun, setJustRun] = useState(false); // only what changed just now is animated, not after a reload
  const [missing, setMissing] = useState<Missing | null>(null); // lines of the previous run that are gone
  const [notCompared, setNotCompared] = useState("");
  const [selected, setSelected] = useState<Selection | null>(null);
  const [fetched, setFetched] = useState<LogEvent[]>([]); // lines asked for later, beside those that came with the case
  const [counts, setCounts] = useState<Counts>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [opened, setOpened] = useState(0);
  const [challenged, setChallenged] = useState<string | null>(null); // the claim being challenged
  const [asked, setAsked] = useState(0);
  const [report, setReport] = useState<WrittenReport | null>(null);
  const [writing, setWriting] = useState(false);
  const [reportError, setReportError] = useState("");
  const [toReport, setToReport] = useState(0);
  const [cameFrom, setCameFrom] = useState<"report" | "challenge" | null>(null); // where an evidence link was pressed
  const paper = useRef<HTMLElement>(null);
  const evidence = useRef<HTMLElement>(null);
  const panel = useRef<HTMLElement>(null);

  async function show(result: Case, earlier: EarlierRun | null, now: boolean) {
    // Asked after the analysis is finished. If it fails, the result itself is still complete
    let gone: Missing | null = null, problem = "";
    if (earlier?.id) gone = await getMissing(result.id, earlier.id).catch((e: Error) => { problem = e.message; return null; });
    setPrevious(earlier);
    setJustRun(now && !!earlier);
    setMissing(gone);
    setNotCompared(problem);
    setCurrent(gone ? withMissing(result, gone) : result);
    setFetched([]);
    shown.current = result.id;
    setReport(null); // a report belongs to one run
    setReportError("");
    setCameFrom(null);
    setChallenged(null); // claim ids belong to one run
    const first = headline(onCards(result), "entry");
    setSelected(first ? claimSelection(first) : null);
  }

  /** Opens a case from the list. It is not compared with anything. */
  async function openPast(id: string) {
    setBusy(true);
    setError("");
    try {
      await show(await getCase(id), null, false);
      save(sessionStorage, { currentId: id, previous: null });
      scrollTo(0, 0);
    } catch (problem) {
      setError(problem instanceof Error ? problem.message : "The case could not be opened.");
    } finally {
      setBusy(false);
    }
  }

  // After a page reload, bring back the last run and what it was compared with
  useEffect(() => {
    const saved = load(sessionStorage);
    if (!saved) return;
    setBusy(true);
    getCase(saved.currentId)
      .then((result) => show(result, saved.previous, false))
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
    setMissing(null);
    setNotCompared("");
    setSelected(null);
    setReport(null);
    setReportError("");
    setError("");
  }

  async function run(files?: File[]) {
    setBusy(true);
    setError("");
    setCounts({});
    try {
      const result = await investigate((step, count) => setCounts((old) => ({ ...old, [step]: count })), files);
      const before = current?.kind === result.kind ? current : null; // exam portal logs and Windows events have nothing to compare
      await show(result, before, true);
      save(sessionStorage, { currentId: result.id, previous: before });
    } catch (problem) {
      setError(problem instanceof Error ? problem.message : "Something went wrong.");
    } finally {
      setBusy(false);
    }
  }

  async function writeUp() {
    if (!current) return;
    setWriting(true);
    setReport(null);
    setReportError("");
    setToReport((n) => n + 1);
    try {
      const written = await writeReport(current.id);
      await fetchLines([...Object.values(written.sections).flat(), ...written.timeline].flatMap((x) => x.evidence));
      if (shown.current === written.case) setReport(written); // not if another run was started meanwhile
    } catch (problem) {
      setReportError(problem instanceof Error ? problem.message : "The report could not be written.");
    } finally {
      setWriting(false);
      setToReport((n) => n + 1);
    }
  }
  const shown = useRef<string | undefined>(undefined);
  useEffect(() => { shown.current = current?.id; }, [current]);
  useEffect(() => {
    if (!toReport) return;
    paper.current?.scrollIntoView({ block: "start" });
    paper.current?.focus({ preventScroll: true });
  }, [toReport]);

  async function fetchLines(ids: string[]) {
    const missing = [...new Set(ids)].filter((id) => !events.has(id));
    if (!current || !missing.length) return;
    const lines = await getLines(current.id, missing);
    if (shown.current === current.id) setFetched((old) => [...old, ...lines]);
  }
  async function open(asked: Selection, from: typeof cameFrom = null) {
    const id = current?.id;
    let selection = asked;
    await fetchLines(asked.events).catch((problem: Error) => { selection = { ...asked, why: `These lines could not be loaded. ${problem.message}` }; });
    if (shown.current !== id) return;
    setCameFrom(from);
    setSelected(selection);
    setOpened((n) => n + 1);
  }
  const openHere = (selection: Selection) => open(selection);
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

  const events = useMemo(() => new Map([...(current?.events ?? []), ...fetched].map((e) => [e.id, e])), [current, fetched]);
  const exhibits = useMemo(() => (current ? numberExhibits(current) : new Map<string, number>()), [current]);

  const challenges = useMemo(() => new Set(current?.challenges.map((x) => x.claim)), [current]);
  const defence = current?.challenges.find((x) => x.claim === challenged);
  const accused = current?.claims.find((c) => c.id === challenged);
  const noted = current?.ml?.notes.find((n) => n.id === challenged);
  const questioned = accused?.text ?? noted?.title;
  const ask = { challenges, challenged, onChallenge: challenge };

  return (
    <div className="mx-auto min-h-screen max-w-[1360px] bg-paper px-4 pb-16 sm:px-8 lg:px-12 2xl:max-w-[1780px]">
      <Header busy={busy} hasCase={!!current} onLive={() => run()} onUpload={run} onStartNew={startNew}
        onReport={writeUp} writing={writing} />
      <main aria-busy={busy}>
        <div role="status" className="sr-only">{busy ? "Investigating" : current ? "Investigation finished" : ""}</div>
        {error && (
          <div role="alert" className="mt-8 border-2 border-red p-5">
            <p className="text-xl font-bold text-red">The investigation did not finish</p>
            <p className="mt-1 text-lg break-words">{error}</p>
            {current && <p className="mt-1 text-soft">The result below is from the earlier run.</p>}
          </div>
        )}
        {!current && <Start busy={busy} counts={counts} onLive={() => run()} onOpen={openPast} />}
        {current && (
          <>
            <div className={`mt-6 ${report ? "print:hidden" : ""}`}><Steps compact counts={busy ? counts : finalCounts(current)} /></div>
            <div className={`${busy ? "opacity-50" : ""} ${justRun ? "" : "still"} ${report ? "print:hidden" : ""}`}>
              {!current.saved && (
                <div role="alert" className="mt-8 border-4 border-ink bg-white p-5">
                  <p className="text-2xl font-bold">This case was not saved</p>
                  <p className="mt-1 text-lg [overflow-wrap:anywhere]">The database could not be used ({current.not_saved_because}). The analysis below is complete and can be searched, but it is lost when the engine stops or the next case is not saved either.</p>
                </div>
              )}
              <LostLogs current={current} />
              <Assessment current={current} />
              <LoggingOff current={current} events={events} exhibits={exhibits} selected={selected} onOpen={openHere} {...ask} />
              <Verdict key={`v-${current.id}`} current={current} previous={previous} events={events} exhibits={exhibits}
                selected={selected} onOpen={openHere} {...ask} />
              <AlsoUnusual current={current} events={events} exhibits={exhibits} selected={selected} onOpen={openHere} {...ask} />
              <Chains current={current} onOpen={openHere} />
              <RuleMatches key={`r-${current.id}`} current={current} events={events} exhibits={exhibits} selected={selected} onOpen={openHere} {...ask} />
              <WorthALook current={current} onOpen={openHere} {...ask} />
              {defence && questioned && (
                <ChallengePanel ref={panel} text={questioned} status={accused?.status} challenge={defence} events={events} onOpen={(s) => open(s, "challenge")} onClose={() => setChallenged(null)} />
              )}
              <AiText current={current} events={events} exhibits={exhibits} selected={selected} onOpen={openHere} {...ask} />
              {notCompared && <p role="alert" className="mt-8 text-lg [overflow-wrap:anywhere]">The lines of the last run could not be compared with this one. {notCompared}</p>}
              <EvidenceBoard key={`b-${current.id}`} current={current} missing={missing} exhibits={exhibits}
                selection={selected} onOpen={openHere} />
              <Evidence ref={evidence} selection={selected} events={events} exhibits={exhibits} current={current} onOpen={openHere}
                back={cameFrom === "report" && report ? { label: "Back to the report", go: () => setToReport((n) => n + 1) }
                  : cameFrom === "challenge" && defence ? { label: "Back to the challenge", go: () => setAsked((n) => n + 1) } : undefined} />
              {previous && <Changes key={current.id} before={previous} after={current} />}
              <Gaps current={current} events={events} onOpen={openHere} />
              <Timeline key={`t-${current.id}`} current={current} onOpen={openHere} />
              <ClockStrip current={current} />
              <Files current={current} />
            </div>
            {(report || writing || reportError) && (
              <Report ref={paper} report={report} error={reportError} current={current} events={events} onOpen={(s) => open(s, "report")} />
            )}
          </>
        )}
      </main>
    </div>
  );
}
