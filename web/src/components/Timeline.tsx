import { type FormEvent, useEffect, useState } from "react";
import { getPage } from "../lib/api.ts";
import { ist, logName, plural, SOURCE_LABEL } from "../lib/format.ts";
import { examples } from "../lib/search.ts";
import type { Case, LogEvent, LogPage } from "../lib/types.ts";
import type { Selection } from "./Evidence.tsx";
import { Section } from "./Section.tsx";

function describe(e: LogEvent): string {
  if (e.log) return [e.user, e.action, e.object, e.source === "auth" && e.src_ip && `from ${e.src_ip}`].filter(Boolean).join(" ");
  if (e.source === "network") return `connection from ${e.src_ip}, ${e.object}`;
  return `${e.user}: ${e.source === "auth" ? `${e.action} from ${e.src_ip}` : `${e.action} ${e.object}`}`;
}

interface Ask { search: string; flagged: boolean; page: number }

/** All lines of the case, 200 at a time. The engine searches, the screen only shows the answer. */
export function Timeline({ current, onOpen }: { current: Case; onOpen: (s: Selection) => void }) {
  const [ask, setAsk] = useState<Ask>({ search: "", flagged: current.counts.flagged > 0, page: 0 });
  const [typed, setTyped] = useState("");
  const [answer, setAnswer] = useState<LogPage | null>(null);
  const [problem, setProblem] = useState("");
  const [loading, setLoading] = useState(true);
  useEffect(() => {
    let old = false; // a slow answer to an earlier question must not replace a newer one
    setLoading(true);
    getPage(current.id, ask.search, ask.flagged, ask.page)
      .then((page) => { if (!old) { setAnswer(page); setProblem(""); } })
      .catch((e: Error) => { if (!old) { setAnswer(null); setProblem(e.message); } })
      .finally(() => { if (!old) setLoading(false); });
    return () => { old = true; };
  }, [current.id, ask]);

  const run = (search: string) => { setTyped(search); setAsk({ search, flagged: false, page: 0 }); };
  const submit = (e: FormEvent) => { e.preventDefault(); run(typed.trim()); };
  const go = (page: number) => setAsk({ ...ask, page });
  const name = current.assessment.verdict === "attack" ? "Suspicious" : "Unusual";
  const button = "min-h-11 border-2 border-ink px-4 text-base font-bold disabled:opacity-40";
  const tab = (flagged: boolean, label: string) => (
    <button type="button" aria-pressed={ask.flagged === flagged} onClick={() => setAsk({ ...ask, flagged, page: 0 })}
      className={`${button} ${ask.flagged === flagged ? "bg-ink text-paper" : ""}`}>{label}</button>
  );
  const values = (title: string, list: string[]) => list.length > 0 && (
    <p className="[overflow-wrap:anywhere]"><b>{title}</b> <span className="font-mono">{list.join(", ")}</span></p>
  );
  return (
    <Section title="Timeline" intro={`${current.kind === "windows" ? "Each time is as the computer logged it" : "In corrected time"}. Choose a line to see it in full.`}>
      <form onSubmit={submit} role="search" className="mb-4">
        <label htmlFor="search" className="text-lg font-bold">Search the log lines</label>
        <div className="mt-1 flex flex-wrap gap-3">
          <input id="search" value={typed} onChange={(e) => setTyped(e.target.value)} spellCheck={false} autoComplete="off" aria-describedby="search-help"
            placeholder="user=  ip=  log=  action=  from=  to=" className="min-h-12 min-w-0 flex-1 basis-80 border-2 border-ink bg-white px-4 font-mono text-lg" />
          <button type="submit" className="min-h-12 bg-ink px-7 text-lg font-bold text-paper hover:bg-black">Search</button>
          {(ask.search || typed) && <button type="button" onClick={() => run("")} className="min-h-12 border-2 border-ink px-5 text-lg font-bold">Clear</button>}
        </div>
        <div id="search-help" className="mt-2 flex flex-wrap items-center gap-x-5">
          <span className="text-soft">Try</span>
          {examples(current).map((x) => (
            <button key={x} type="button" onClick={() => run(x)} className="min-h-11 max-w-full truncate font-mono text-base underline underline-offset-4">{x}</button>
          ))}
        </div>
        <details>
          <summary className="min-h-11 cursor-pointer py-2 text-soft underline underline-offset-4">Words you can use, and values in this case</summary>
          <div className="space-y-1 pb-2">
            <p>Put several words in one search to narrow it down. A star stands for any text: <span className="font-mono">user=staff*</span>. Times are IST, and <span className="font-mono">to=</span> includes the time it names.</p>
            {values("user=", current.known.user)}
            {values("action=", current.known.action)}
            {values("log=", current.known.log.length ? current.known.log : ["login", "file", "program", "firewall"])}
          </div>
        </details>
      </form>
      <div className="mb-4 flex flex-wrap items-center gap-x-6 gap-y-3">
        <div className="flex">
          {tab(true, `${name} (${current.counts.flagged.toLocaleString("en-IN")})`)}
          <span className="-ml-0.5">{tab(false, `All events (${current.counts.events.toLocaleString("en-IN")})`)}</span>
        </div>
        <p role="status" className="text-lg [overflow-wrap:anywhere]">
          {loading ? "Loading…" : answer && ask.search && <><b>{plural(answer.total, "line")}</b> fit <span className="font-mono">{ask.search}</span></>}
        </p>
      </div>
      {problem && <p role="alert" className="border-2 border-ink bg-white p-5 text-lg font-bold [overflow-wrap:anywhere]">{problem}</p>}
      {answer?.total === 0 && (
        <p className="text-lg">{ask.search ? "No line fits this search." : ask.flagged ? "No event is unusual enough to stand out. That does not show that nothing happened." : "No log lines could be read."}</p>
      )}
      {answer && answer.events.length > 0 && (
        <>
          <div key={`${ask.search}|${ask.flagged}|${answer.page}`} tabIndex={0} role="region" aria-label={plural(answer.events.length, "event")} aria-busy={loading}
            className={`max-h-[576px] overflow-y-auto border-2 border-ink ${loading ? "opacity-50" : ""}`}>
            <ol start={answer.page * answer.size + 1}>
              {answer.events.map((e) => (
                <li key={e.id} className="h-[72px] border-b border-rule last:border-b-0">
                  <button type="button" onClick={() => onOpen({ title: `${e.file}, line ${e.line}`, events: [e.id], gaps: [] })}
                    className="grid h-full w-full grid-cols-[1fr_auto] content-center gap-x-4 px-4 text-left hover:bg-white lg:grid-cols-[13rem_9rem_1fr_3rem]">
                    <span className="font-mono">{ist(e.time_utc)}</span>
                    <span className="hidden truncate lg:block" title={logName(e)}>{e.log ?? SOURCE_LABEL[e.source]}</span>
                    <span className="order-last col-span-2 truncate font-mono lg:order-none lg:col-span-1">{describe(e)}</span>
                    <span className={`text-right font-bold ${e.score >= current.suspicious_score ? "text-red" : "text-soft"}`}
                      aria-label={`Suspicion score ${e.score}`}>{e.score}</span>
                  </button>
                </li>
              ))}
            </ol>
          </div>
          {answer.pages > 1 && (
            <nav aria-label="Pages" className="mt-3 flex flex-wrap items-center gap-3">
              <button type="button" disabled={loading || answer.page === 0} onClick={() => go(0)} className={button}>First</button>
              <button type="button" disabled={loading || answer.page === 0} onClick={() => go(answer.page - 1)} className={button}>Previous</button>
              <span className="px-2 text-lg">Page <b>{(answer.page + 1).toLocaleString("en-IN")}</b> of {answer.pages.toLocaleString("en-IN")}</span>
              <button type="button" disabled={loading || answer.page + 1 >= answer.pages} onClick={() => go(answer.page + 1)} className={button}>Next</button>
              <button type="button" disabled={loading || answer.page + 1 >= answer.pages} onClick={() => go(answer.pages - 1)} className={button}>Last</button>
            </nav>
          )}
        </>
      )}
    </Section>
  );
}
