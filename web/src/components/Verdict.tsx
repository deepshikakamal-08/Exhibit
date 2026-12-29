import { useState } from "react";
import { claimKey, type EarlierRun, headline } from "../lib/compare.ts";
import { plural, STAGES } from "../lib/format.ts";
import type { Case, Claim, Status } from "../lib/types.ts";
import type { Selection } from "./Evidence.tsx";
import { TextButton } from "./Section.tsx";
import { StatusLabel } from "./StatusLabel.tsx";

const SHOWN = 5;

interface Props { current: Case; previous: EarlierRun | null; selected: Selection | null; onOpen: (s: Selection) => void }

export function Verdict({ current, previous, selected, onOpen }: Props) {
  const before = new Map(previous?.claims.map((c) => [claimKey(c), c.status]));
  return (
    <section aria-label="Verdict" className="mt-8 grid items-start gap-6 lg:grid-cols-3">
      {STAGES.map(({ stage, title }) => {
        const main = headline(current.claims, stage);
        return (
          <Card key={stage} title={title} main={main} selected={selected} onOpen={onOpen}
            mainWas={previous ? headline(previous.claims, stage)?.status : undefined}
            rest={current.claims.filter((c) => c.stage === stage && c !== main)}
            was={(c) => before.get(claimKey(c))} />
        );
      })}
    </section>
  );
}

interface CardProps {
  title: string; main?: Claim; mainWas?: Status; rest: Claim[];
  was: (c: Claim) => Status | undefined; selected: Selection | null; onOpen: (s: Selection) => void;
}

function Card({ title, main, mainWas, rest, was, selected, onOpen }: CardProps) {
  const [all, setAll] = useState(false);
  return (
    <article className="border-2 border-ink">
      <h2 className="border-b-2 border-ink px-5 py-3 text-xl font-bold">{title}</h2>
      {!main && <p className="p-5 text-lg text-soft">These logs say nothing about this.</p>}
      {main && <ClaimButton claim={main} was={mainWas} large selected={selected} onOpen={onOpen} />}
      {(all ? rest : rest.slice(0, SHOWN)).map((c) => (
        <div key={c.id} className="border-t border-rule">
          <ClaimButton claim={c} was={was(c)} selected={selected} onOpen={onOpen} />
        </div>
      ))}
      {rest.length > SHOWN && (
        <div className="border-t border-rule px-5 pb-3">
          <TextButton onClick={() => setAll(!all)}>
            {all ? "Show fewer" : `Show ${plural(rest.length - SHOWN, "more finding")}`}
          </TextButton>
        </div>
      )}
    </article>
  );
}

interface ClaimProps {
  claim: Claim; was?: Status; large?: boolean; selected: Selection | null; onOpen: (s: Selection) => void;
}

function ClaimButton({ claim, was, large, selected, onOpen }: ClaimProps) {
  const open = selected?.title === claim.text;
  return (
    <button type="button" aria-pressed={open}
      onClick={() => onOpen({ title: claim.text, status: claim.status, why: claim.why, events: claim.evidence, gaps: claim.gaps })}
      className={`block w-full p-5 text-left hover:bg-white ${open ? "bg-white" : ""}`}>
      <span className={`block [overflow-wrap:anywhere] ${large
        ? "text-2xl leading-snug font-bold sm:text-3xl sm:leading-snug" : "text-lg leading-snug"}`}>
        {claim.text}
      </span>
      {claim.why && <span className="mt-2 block text-base text-soft [overflow-wrap:anywhere]">{claim.why}</span>}
      <span className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-2">
        <StatusLabel status={claim.status} was={was} />
        <span className="text-base text-soft underline underline-offset-4">
          {plural(claim.evidence.length, "log line")}
          {claim.gaps.length > 0 && `, ${plural(claim.gaps.length, "gap")}`}
        </span>
      </span>
    </button>
  );
}
