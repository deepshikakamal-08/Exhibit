import { useState } from "react";
import { aiText, claimKey, type EarlierRun, headline, loggingOff, onCards, ruleMatches } from "../lib/compare.ts";
import { ATTACK_NAME, plural, SOURCE_LABEL, stages, STATUS_LABEL, VERDICT_LABEL } from "../lib/format.ts";
import type { Case, Claim, LogEvent, SigmaRule, Status, Weaker } from "../lib/types.ts";
import type { Selection } from "./Evidence.tsx";
import { Section, TextButton } from "./Section.tsx";
import { StatusLabel } from "./StatusLabel.tsx";

const CHIPS = 4;
const FIRST_MATCHES = 6;

interface Shared {
  events: Map<string, LogEvent>; exhibits: Map<string, number>; selected: Selection | null; onOpen: (s: Selection) => void;
  challenges: Set<string>; challenged: string | null; onChallenge: (claimId: string) => void;
}
interface Props extends Shared { current: Case; previous: EarlierRun | null }

export const claimSelection = (c: Claim): Selection =>
  ({ title: c.text, status: c.status, why: c.why, events: c.evidence, gaps: c.gaps });

/** Said before anything else: a lost log is never a clean result. */
export function LostLogs({ current }: { current: Case }) {
  if (!current.lost_logs.length) return null;
  return (
    <section aria-label="Lost logs" className="mt-8 border-4 border-red bg-white p-5">
      {current.lost_logs.map(({ source, state }) => {
        const start = `The ${SOURCE_LABEL[source].toLowerCase()} ${state}.`;
        return <p key={source} className="text-2xl font-bold text-red">{current.claims.find((c) => c.text.startsWith(start))?.text ?? start}</p>;
      })}
      <p className="mt-2 text-lg">The lines were deleted or never logged. This is not a clean result.</p>
    </section>
  );
}

/** Was it an attack? Kept apart from the cards below, which only say what happened. */
export function Assessment({ current }: { current: Case }) {
  const { verdict, reasons, note } = current.assessment;
  const { ml } = current;
  return (
    <section aria-label="Assessment" className="mt-8 grid items-start gap-x-10 gap-y-4 border-2 border-ink bg-white p-5 lg:grid-cols-[minmax(0,1fr)_minmax(0,2fr)]">
      <div>
        <h2 className="text-lg text-soft">Assessment</h2>
        <p className="text-3xl leading-tight font-extrabold 2xl:text-[2.6rem]">{VERDICT_LABEL[verdict]}</p>
      </div>
      <div className="text-lg">
        <ul className="list-disc space-y-1 pl-5">{reasons.map((r) => <li key={r} className="[overflow-wrap:anywhere]">{r}</li>)}</ul>
        <p className="mt-3 text-soft">{note}</p>
        {ml && (
          <p className="mt-3 border-t border-rule pt-3 [overflow-wrap:anywhere]">
            {ml.text} <span className="text-soft">Rules decide this assessment, never ML.</span>
          </p>
        )}
      </div>
    </section>
  );
}

/** Unusual activity by others in a case that also holds a likely attack. Kept apart, so nobody is mixed up with it. */
export function AlsoUnusual({ current, ...shared }: Shared & { current: Case }) {
  const claims = current.claims.filter((c) => c.review && c.topic !== "ai_text" && c.topic !== "sigma" && c.topic !== "logging");
  if (current.assessment.verdict !== "attack" || !claims.length) return null;
  return (
    <Section title="Also unusual, needs review"
      intro="Not marked as part of the attack. It may be the real user on a new device, or normal work. A person should check.">
      <div className="grid items-start border-2 border-dashed border-ink bg-white lg:grid-cols-2">
        {claims.map((c) => <Finding key={c.id} claim={c} {...shared} />)}
      </div>
    </Section>
  );
}

/** Near the top, because it says how far the logs can be trusted. */
export function LoggingOff({ current, ...shared }: Shared & { current: Case }) {
  const claims = loggingOff(current);
  if (!claims.length) return null;
  return (
    <Section title="Changes to the logging itself" intro="Logs that were switched off, cleared or moved, or commands to do so. No line shows that this is why other lines are missing.">
      <div className="grid items-start border-2 border-ink bg-white lg:grid-cols-2">
        {claims.map((c) => <Finding key={c.id} claim={c} {...shared} />)}
      </div>
    </Section>
  );
}

/** Lines that match a public Sigma rule. The link is plain text, because this screen has no way out to the internet. */
export function RuleMatches({ current, ...shared }: Shared & { current: Case }) {
  const [all, setAll] = useState(false);
  const { sigma } = current;
  if (!sigma) return null; // exam portal logs, and cases stored before the rules were added
  const claims = ruleMatches(current);
  const used = sigma.problem || `${sigma.loaded.toLocaleString("en-IN")} public Sigma rules were checked, ${sigma.skipped.toLocaleString("en-IN")} could not be used.`;
  return (
    <Section title="Matches of public rules" intro={<><b className="text-ink">A rule match is a lead, not proof.</b> {claims.length ? "Administrators and installers cause many of them. " : "No rule matches. This does not show that nothing happened. "}{used}</>}>
      {claims.length > 0 && (
        <div className="grid items-start border-2 border-dashed border-ink bg-white lg:grid-cols-2">
          {claims.slice(0, all ? undefined : FIRST_MATCHES).map((c) => (
            <div key={c.id}>
              <Finding claim={c} {...shared} />
              {c.rule && <RuleSource rule={c.rule} />}
            </div>
          ))}
        </div>
      )}
      {claims.length > FIRST_MATCHES && <TextButton onClick={() => setAll(!all)}>{all ? "Show fewer" : `Show ${claims.length - FIRST_MATCHES} more`}</TextButton>}
      {sigma.left_out > 0 && <p className="mt-3 text-lg">{sigma.left_out.toLocaleString("en-IN")} more are left out here.</p>}
      {sigma.unchecked > 0 && <p className="mt-3 text-lg">{plural(sigma.unchecked, "line")} not checked, because the time for it was used up.</p>}
      {current.weaker && <WeakerLeads weaker={current.weaker} events={shared.events} onOpen={shared.onOpen} />}
    </Section>
  );
}

/** Closed at first, because ordinary work often matches these rules. */
function WeakerLeads({ weaker, events, onOpen }: { weaker: Weaker } & Pick<Shared, "events" | "onOpen">) {
  const link = "min-h-11 underline decoration-1 underline-offset-4 hover:decoration-2";
  return (
    <details className="mt-6 border-2 border-rule bg-white">
      <summary className="min-h-11 cursor-pointer p-5 text-xl font-bold">Weaker leads: {weaker.found.toLocaleString("en-IN")}</summary>
      <p className="px-5 pb-5 text-lg text-soft">
        {weaker.problem || <>Matches of {weaker.loaded.toLocaleString("en-IN")} public rules of level medium. Ordinary work often matches them, so they have no proof label and do not change the assessment.</>}
        {weaker.unchecked > 0 && ` ${plural(weaker.unchecked, "line")} not checked, because the time for it was used up.`}
      </p>
      <ul>
        {weaker.leads.map((x) => (
          <li key={`${x.rule.id} ${x.host}`} className="border-t border-rule pt-4">
            <p className="px-5 text-lg [overflow-wrap:anywhere]"><b>{x.rule.title}</b> matches {plural(x.count, "line")} on {x.host}.</p>
            <p className="flex flex-wrap items-center gap-x-5 px-5 text-lg">
              {x.events.map((id) => events.get(id)).filter((e) => e !== undefined).map((e) => (
                <button key={e.id} type="button" className={link} onClick={() => onOpen({ title: `Weaker lead: ${x.rule.title}`, events: [e.id], gaps: [] })}>Line {e.line.toLocaleString("en-IN")}</button>
              ))}
              {x.lines.length > 0 && <span className="py-2 text-soft [overflow-wrap:anywhere]">Not read by other rules: {x.lines.join("; ")}</span>}
              {x.count > x.events.length + x.lines.length && <span className="py-2 text-soft">and {(x.count - x.events.length - x.lines.length).toLocaleString("en-IN")} more</span>}
            </p>
            <RuleSource rule={x.rule} />
          </li>
        ))}
      </ul>
      {weaker.found > weaker.leads.length && <p className="border-t border-rule p-5 text-lg">{(weaker.found - weaker.leads.length).toLocaleString("en-IN")} more are left out here.</p>}
    </details>
  );
}

function RuleSource({ rule }: { rule: SigmaRule }) {
  const rows = [["Level", rule.level], ["ATT&CK", rule.attack_ids.join(", ") || "none given"], ["Known false alarms", rule.innocent.join(". ") || "nothing given"],
    ["Author", rule.author], ["Rule ID", rule.id], ["Source", rule.link]];
  return (
    <details className="px-5 pb-5">
      <summary className="min-h-11 cursor-pointer py-2 text-lg [overflow-wrap:anywhere]"><b>Sigma rule</b> by {rule.author}{rule.attack_ids.length > 0 && `, ${rule.attack_ids.join(", ")}`}</summary>
      <dl className="grid gap-x-4 gap-y-1 text-base sm:grid-cols-[max-content_minmax(0,1fr)]">
        {rows.map(([name, value]) => <div key={name} className="contents"><dt className="text-soft">{name}</dt><dd className="[overflow-wrap:anywhere]">{value}</dd></div>)}
      </dl>
    </details>
  );
}

/** Work that only ML finds unusual. A quiet note: thin lines, no proof label, and never part of the assessment. */
export function WorthALook({ current, onOpen, challenges, challenged, onChallenge }: Pick<Shared, "onOpen" | "challenges" | "challenged" | "onChallenge"> & { current: Case }) {
  const notes = current.ml?.notes ?? [];
  if (!notes.length) return null;
  const button = "min-h-11 underline decoration-1 underline-offset-4 hover:decoration-2";
  return (
    <Section title="Worth a look" intro="Only ML noticed this. It does not change the assessment or any proof label, and it is often normal work.">
      <div className="grid items-start gap-6 lg:grid-cols-2">
        {notes.map((n) => (
          <article key={n.id} className="border border-rule bg-white p-5 text-lg">
            <h3 className="text-xl leading-snug font-semibold [overflow-wrap:anywhere]">{n.title}</h3>
            <table className="mt-3 w-full text-left">
              <thead><tr className="text-base text-soft"><th scope="col" className="font-normal">Compared with other staff</th><th scope="col" className="px-2 text-right font-normal">Here</th><th scope="col" className="px-2 text-right font-normal">Usually</th><th scope="col" className="pl-2 text-right font-normal">Rarely above</th></tr></thead>
              <tbody>{n.numbers.map((x) => (
                <tr key={x.name} className="border-t border-rule">
                  <th scope="row" className="py-2 font-normal">{x.name}</th><td className="px-2 text-right font-bold">{x.value}</td>
                  <td className="px-2 text-right">{x.usual}</td><td className="pl-2 text-right">{x.often_up_to}</td>
                </tr>
              ))}</tbody>
            </table>
            <p className="mt-3 text-soft [overflow-wrap:anywhere]">{n.habit}</p>
            <div className="mt-2 flex flex-wrap items-center gap-x-6">
              <button type="button" className={button} onClick={() => onOpen({ title: n.title, why: n.text, events: n.evidence, gaps: [] })}>Show the log lines</button>
              {challenges.has(n.id) && (
                <button type="button" className={button} aria-expanded={challenged === n.id} onClick={() => onChallenge(n.id)}>Challenge this</button>
              )}
            </div>
          </article>
        ))}
      </div>
    </Section>
  );
}

/** Somebody may be trying to steer an AI through the logs. The text itself is only shown as plain text, in the evidence. */
export function AiText({ current, ...shared }: Shared & { current: Case }) {
  const claims = aiText(current);
  if (!claims.length) return null;
  return (
    <Section title="Text aimed at an AI, needs review" intro="Raw log text is never sent to the AI that words the report.">
      <div className="border-2 border-dashed border-ink bg-white">{claims.map((c) => <Finding key={c.id} claim={c} {...shared} />)}</div>
    </Section>
  );
}

export function Verdict({ current, previous, ...shared }: Props) {
  const before = new Map(previous?.claims.map((c) => [claimKey(c), c.status]));
  const claims = onCards(current);
  return (
    <section aria-label="What happened" className="mt-6 grid items-start gap-6 lg:grid-cols-3">
      {stages(current.assessment.verdict).map(({ stage, title }) => {
        const main = headline(claims, stage);
        return (
          <Card key={stage} title={title} main={main} {...shared}
            // The lead can be another claim than before, for example when the login is no longer shown at all
            mainWas={main && (before.get(claimKey(main)) ?? headline(previous?.claims.filter((c) => c.review === main.review) ?? [], stage)?.status)}
            rest={claims.filter((c) => c.stage === stage && c !== main)}
            was={(c) => before.get(claimKey(c))} />
        );
      })}
    </section>
  );
}

interface CardProps extends Shared {
  title: string; main?: Claim; mainWas?: Status; rest: Claim[]; was: (c: Claim) => Status | undefined;
}

function Card({ title, main, mainWas, rest, was, ...shared }: CardProps) {
  const [open, setOpen] = useState(false);
  const tally = (["corroborated", "single_source", "not_proven"] as const)
    .map((s) => [rest.filter((c) => c.status === s).length, STATUS_LABEL[s].toLowerCase()] as const)
    .filter(([n]) => n > 0).map(([n, label]) => `${n} ${label}`).join(", ");
  return (
    <article className="border-2 border-ink bg-white">
      <h2 className="bg-ink px-5 py-3 text-xl font-bold text-paper">{title}</h2>
      {!main && <p className="p-5 text-lg text-soft">These logs say nothing about this.</p>}
      {main && <Finding claim={main} was={mainWas} large {...shared} />}
      {rest.length > 0 && (
        <button type="button" aria-expanded={open} onClick={() => setOpen(!open)}
          className="flex min-h-14 w-full items-center justify-between gap-4 border-t-2 border-ink px-5 py-3 text-left text-lg hover:bg-paper">
          <span><b>{open ? "Hide" : "Show"} {plural(rest.length, "more finding")}</b>{!open && <span className="block text-base text-soft">{tally}</span>}</span>
          <span aria-hidden className="text-2xl font-bold">{open ? "−" : "+"}</span>
        </button>
      )}
      {open && rest.map((c) => (
        <div key={c.id} className="border-t border-rule"><Finding claim={c} was={was(c)} {...shared} /></div>
      ))}
    </article>
  );
}

function Finding({ claim, was, large, events, exhibits, selected, onOpen, challenges, challenged, onChallenge }: Shared & { claim: Claim; was?: Status; large?: boolean }) {
  const isOpen = selected?.title === claim.text;
  const cited = [...claim.evidence].sort((a, b) => exhibits.get(a)! - exhibits.get(b)!).slice(0, claim.evidence.length > CHIPS + 1 ? CHIPS : undefined);
  const link = "min-h-11 px-2 -mx-2 underline decoration-1 underline-offset-4 hover:decoration-2";
  return (
    <div className="p-5">
      <button type="button" aria-pressed={isOpen} onClick={() => onOpen(claimSelection(claim))}
        className={`block w-full text-left decoration-2 underline-offset-4 hover:underline ${isOpen ? "underline" : ""}`}>
        <span className={`block [overflow-wrap:anywhere] ${large
          ? "text-3xl leading-tight font-extrabold 2xl:text-[2.6rem]" : "text-xl leading-snug font-semibold"}`}>{claim.text}</span>
      </button>
      <div className="mt-4"><StatusLabel status={claim.status} was={was} large={large} /></div>
      {claim.why && <p className="mt-3 text-lg text-soft [overflow-wrap:anywhere]">{claim.why}</p>}
      {claim.attack_ids.length > 0 && (
        <ul className="mt-3 text-lg" aria-label="MITRE ATT&CK techniques">
          {claim.attack_ids.map((id) => <li key={id}><b className="font-mono text-base font-semibold">{id}</b> {ATTACK_NAME[id]}</li>)}
        </ul>
      )}
      <div className="mt-2 flex flex-wrap items-center gap-x-5 text-lg">
        {cited.map((id) => (
          <button key={id} type="button" className={link} title={`${events.get(id)!.file}, line ${events.get(id)!.line}`}
            onClick={() => onOpen({ title: `Exhibit ${exhibits.get(id)}`, events: [id], gaps: [] })}>
            Exhibit {exhibits.get(id)}
          </button>
        ))}
        {claim.evidence.length > cited.length && (
          <button type="button" className={link} onClick={() => onOpen(claimSelection(claim))}>
            and {claim.evidence.length - cited.length} more
          </button>
        )}
        {claim.evidence.length === 0 && <span className="py-2 text-soft">No exhibits</span>}
        {claim.gaps.length > 0 && (
          <button type="button" className={`${link} text-red`} onClick={() => onOpen(claimSelection(claim))}>
            {plural(claim.gaps.length, "missing record")}
          </button>
        )}
      </div>
      {challenges.has(claim.id) && (
        <button type="button" aria-expanded={challenged === claim.id} onClick={() => onChallenge(claim.id)}
          className={`mt-3 min-h-11 border-2 border-ink px-4 text-lg font-bold ${challenged === claim.id ? "bg-ink text-paper" : "hover:bg-paper"}`}>
          Challenge this
        </button>
      )}
    </div>
  );
}
