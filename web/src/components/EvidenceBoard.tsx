import { type CSSProperties, type KeyboardEvent, type MouseEvent, type ReactNode, useEffect, useMemo, useRef, useState } from "react";
import { axisTicks, type Board, buildBoard, COLUMN, CUT, LANES, MAX_COLUMNS, type Dot, type Mark, outsideWindow, type Ring, type Thread } from "../lib/board.ts";
import { clockLine, clockSentence, ist, istClock, istDay, plural, SOURCE_LABEL } from "../lib/format.ts";
import type { Case, Missing, Source } from "../lib/types.ts";
import type { Selection } from "./Evidence.tsx";
import { Section } from "./Section.tsx";

const LANE = 88, TOP = 56, R = 9;
const LANE_NAME: Partial<Record<Source, string>> = { auth: "Login", file: "File", process: "Program", network: "Network" };
const y = (s: Source) => TOP + LANES.indexOf(s) * LANE;
const WINDOW = { attack: "Attack window", review: "Unusual activity", nothing: "Cited records", unknown: "Cited records" };
const HEIGHT = TOP + 3 * LANE + 72;

interface Props {
  current: Case; missing: Missing | null; exhibits: Map<string, number>; selection: Selection | null;
  onOpen: (s: Selection) => void;
}

export function EvidenceBoard({ current, missing, exhibits, selection, onOpen }: Props) {
  const [whole, setWhole] = useState(() => !!missing && outsideWindow(current, missing));
  const [showClock, setShowClock] = useState(false);
  const [touched, setTouched] = useState(false); // after a view change, what is missing is old news: do not animate it again
  const [box, setBox] = useState(0);
  const frame = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const watch = new ResizeObserver(([entry]) => setBox(Math.floor(entry.contentRect.width)));
    watch.observe(frame.current!);
    return () => watch.disconnect();
  }, []);

  const mainCount = useMemo(() => {
    const cited = new Set([...current.claims.flatMap((c) => c.evidence),
      ...current.events.filter((e) => e.score >= current.suspicious_score).map((e) => e.id)]);
    return current.actions.filter((a) => a.events.some((id) => cited.has(id))).length;
  }, [current]);
  // On a narrow screen the board keeps its spacing and scrolls sideways inside its frame
  const columns = (mainCount > MAX_COLUMNS ? 0 : mainCount) * COLUMN + 40;
  const width = Math.max(box, whole ? 0 : showClock ? 2 * columns + CUT : columns);
  const more = current.counts.actions > 0 && current.marks.some((m) => m[4] === 1);
  const board = useMemo(() => (box ? buildBoard(current, width, whole, showClock, missing ?? undefined) : null), [current, box, width, whole, showClock, missing]);
  const changed = useMemo(() => new Set(touched ? [] : board?.rings.filter((r) => r.fresh.length).map((r) => r.key)), [board, touched]);
  const lost = missing?.lines ?? [];
  const openLost = (which: number[]) => onOpen({ title: which.length === 1 ? lostName(lost[which[0]]) : `${which.length} lines gone since the last run`,
    why: `In the last run, not in this one: ${which.map((i) => lost[i].raw).join("  |  ")}`, events: [], gaps: [...new Set(which.flatMap((i) => lost[i].gap ?? []))] });

  const windows = current.kind === "windows";
  const clock = current.clocks.find((c) => c.source === "network");
  const canShowClock = (clock?.status === "corrected" || clock?.status === "estimated") && clock.clock_fix_s !== 0;
  const tab = (value: boolean, label: string) => (
    <button type="button" aria-pressed={whole === value} onClick={() => { setWhole(value); setShowClock(false); setTouched(true); }}
      className={`min-h-11 border-2 border-ink px-4 font-bold ${whole === value ? "bg-ink text-paper" : ""}`}>{label}</button>
  );

  return (
    <Section title="Evidence board" intro={board && !board.hasAttack
      ? "No record stands out, so every record is shown."
      : windows ? "Each column is one action. Records of all computers are drawn together, by what they are about. Choose any mark to read it." : "Each column is one action, seen by up to four logs. Choose any mark to read it."}>
      <div className="flex flex-wrap items-center gap-x-8 gap-y-3">
        {board?.hasAttack && <div className="flex">{tab(false, WINDOW[current.assessment.verdict])}<span className="-ml-0.5">{tab(true, "All records")}</span></div>}
        {canShowClock && board?.hasAttack !== false ? (
          <button type="button" role="switch" aria-checked={showClock} onClick={() => { setShowClock(!showClock); setWhole(false); setTouched(true); }}
            className="flex min-h-11 items-center gap-3 text-lg font-bold">
            <span aria-hidden className={`flex h-7 w-12 items-center border-2 border-ink p-0.5 ${showClock ? "justify-end bg-ink" : ""}`}>
              <span className={`size-5 ${showClock ? "bg-paper" : "bg-ink"}`} />
            </span>
            Show clock correction
          </button>
        ) : <p className="text-lg">{clockLine(current)}.</p>}
        {showClock && canShowClock && <p className="text-lg">{clockSentence(clock)}. Hollow marks show the logged time.</p>}
      </div>

      {missing && missing.total > 0 && (
        <p className="mt-4 flex flex-wrap items-center gap-x-5 text-lg">
          <span className="font-bold text-red">{plural(missing.total, "line")} of the last run {missing.total === 1 ? "is" : "are"} gone</span>
          {lost.slice(0, 5).map((m, i) => (
            <button key={i} type="button" onClick={() => openLost([i])} className="min-h-11 underline underline-offset-4">{lostName(m)}</button>
          ))}
          {missing.total > 5 && <span className="text-soft">and {(missing.total - 5).toLocaleString("en-IN")} more</span>}
        </p>
      )}

      <div className="mt-4 grid grid-cols-[6.25rem_minmax(0,1fr)] border-2 border-ink bg-white sm:grid-cols-[12rem_minmax(0,1fr)]">
        <div className="relative border-r border-rule" style={{ height: HEIGHT }}>
          {LANES.map((s) => {
            const file = current.files.find((f) => f.source === s);
            const read = windows ? current.counts.sources[s] ?? 0 : 0;
            return (
              <p key={s} className="absolute left-3 -translate-y-1/2 leading-tight sm:left-4" style={{ top: y(s) }}>
                <span className="block text-lg font-bold sm:text-xl">{LANE_NAME[s]}</span>
                {windows ? <span className="block text-base text-soft">{plural(read, "record")}</span>
                  : file?.events ? <span className="hidden font-mono text-base text-soft sm:block sm:max-w-40 sm:truncate">{file.name}</span>
                  : <span className="block font-bold text-red">No log</span>}
              </p>
            );
          })}
          <p className="absolute bottom-3 left-3 text-soft sm:left-4">IST</p>
        </div>
        <div ref={frame} className="overflow-x-auto overflow-y-hidden" tabIndex={width > box ? 0 : undefined}
          role={width > box ? "region" : undefined} aria-label={width > box ? "Evidence board, scrolls sideways" : undefined}>
          {board && <Drawing key={`${whole}-${showClock}`} board={board} changed={changed} exhibits={exhibits} selection={selection}
            showClock={showClock && canShowClock} onOpen={onOpen} onLost={openLost} />}
        </div>
      </div>
      {more && <p className="mt-3 text-base">There are too many unusual records to draw each one. Some are left out here, all are in the timeline.</p>}
      <Legend timeOnly={!!board?.threads.some((t) => t.main && t.action.network_by_time_only)} spread={!whole && !!board?.hasAttack && !board.crowded} />
    </Section>
  );
}

const lostName = (m: Missing["lines"][number]) => `${SOURCE_LABEL[m.source]}, ${ist(m.time_utc)}`;

interface DrawingProps {
  board: Board; changed: Set<string>; exhibits: Map<string, number>; selection: Selection | null;
  showClock: boolean; onOpen: (s: Selection) => void; onLost: (which: number[]) => void;
}

function Drawing({ board, changed, exhibits, selection, showClock, onOpen, onLost }: DrawingProps) {
  const chosen = new Set(selection?.events);
  const chosenGaps = new Set(selection?.gaps);
  const openEvent = (e: Dot) => onOpen({ title: name(e, exhibits), events: [e.id], gaps: [] });
  const openRing = (r: Ring) => r.fresh.length ? onLost(r.fresh) : onOpen({ title: `Missing record in the ${SOURCE_LABEL[r.source].toLowerCase()}`, events: [], gaps: r.gaps });
  const shift = { "--from": `${board.clockShift}px` } as CSSProperties;

  const lane = (s: Source) => {
    const normal = board.normal.filter((m) => m.event.source === s);
    const main = board.main.filter((m) => m.event.source === s);
    return (
      <g key={s}>
        {showClock && s === "network" && <path d={dots(main, R - 3, board.clockShift)} transform={`translate(0 ${y(s)})`} className="fill-none stroke-soft" strokeWidth="1.5" />}
        <g className={showClock && s === "network" ? "clock-slide" : ""} style={shift}>
          <Normal marks={normal} lane={s} width={board.width} onOpen={openEvent} />
          {board.crowded && <Normal marks={main} lane={s} width={board.width} onOpen={openEvent} main />}
          {!board.crowded && main.map((m) => (
            <Press key={m.event.id} label={`${name(m.event, exhibits)}, ${ist(m.event.time_utc)}`} onPress={() => openEvent(m.event)}>
              <circle cx={m.x} cy={y(s)} r={15} className="fill-transparent" />
              {chosen.has(m.event.id) && <circle cx={m.x} cy={y(s)} r={R + 4} className="fill-white stroke-ink" strokeWidth="2" />}
              <circle cx={m.x} cy={y(s)} r={R} className="fill-ink" />
            </Press>
          ))}
        </g>
      </g>
    );
  };

  return (
    <svg width={board.width} height={HEIGHT} className="block" role="group" aria-label="Evidence board">
      {LANES.map((s) => <line key={s} x1={0} x2={board.width} y1={y(s)} y2={y(s)} className="stroke-rule" />)}
      <Axis board={board} />
      <path d={board.threads.filter((t) => !t.main).flatMap(solidParts).join("")} className="fill-none stroke-rule" />
      {board.crowded && <path d={board.threads.filter((t) => t.main).flatMap(solidParts).join("")} className="fill-none stroke-ink opacity-20" />}
      {board.threads.filter((t) => !board.crowded || t.nodes.some((n) => n.missing)).map((t) => <ThreadLines key={t.action.id} thread={t} changed={changed} showClock={showClock} />)}
      {LANES.map(lane)}
      {board.rings.map((r) => {
        const isNew = changed.has(r.key);
        return (
          <g key={r.key}>
            {isNew && <circle cx={r.x} cy={y(r.source)} r={R} className="mark-gone fill-ink" />}
            <g className={isNew ? "ring-new" : ""}>
              <Press label={`Missing record in the ${SOURCE_LABEL[r.source].toLowerCase()}`} onPress={() => openRing(r)}>
                <circle cx={r.x} cy={y(r.source)} r={r.gaps.some((g) => chosenGaps.has(g)) ? R + 4 : R} className="fill-white stroke-red" strokeWidth="3.5" />
              </Press>
              {r.label && <RingLabel ring={r} width={board.width} />}
            </g>
          </g>
        );
      })}
    </svg>
  );
}

function name(e: Dot, exhibits: Map<string, number>) {
  const n = exhibits.get(e.id);
  return `${n ? `Exhibit ${n}: ` : ""}${e.file}, line ${e.line}`;
}

/** Something on the board that can be clicked, or reached with Tab and pressed with Enter or Space. */
function Press({ label, onPress, children }: { label: string; onPress: () => void; children: ReactNode }) {
  const key = (e: KeyboardEvent) => {
    if (e.key !== "Enter" && e.key !== " ") return;
    e.preventDefault();
    onPress();
  };
  return (
    <g role="button" tabIndex={0} aria-label={label} onClick={onPress} onKeyDown={key} className="board-mark cursor-pointer">
      <title>{label}</title>{children}
    </g>
  );
}

/** Many small circles as one shape, so thousands cost no more than one. */
const dots = (marks: Mark[], r: number, dx = 0) =>
  marks.map((m) => `M${(m.x + dx - r).toFixed(1)} 0a${r} ${r} 0 1 0 ${2 * r} 0a${r} ${r} 0 1 0 ${-2 * r} 0`).join("");

interface NormalProps { marks: Mark[]; lane: Source; width: number; onOpen: (e: Dot) => void; main?: boolean }

function Normal({ marks, lane, width, onOpen, main }: NormalProps) {
  const shape = useMemo(() => dots(marks, main ? 5 : 3), [marks, main]);
  function pick(e: MouseEvent<SVGRectElement>) {
    const x = e.clientX - e.currentTarget.getBoundingClientRect().left;
    const nearest = marks.reduce<Mark | null>((a, b) => (!a || Math.abs(b.x - x) < Math.abs(a.x - x) ? b : a), null);
    if (nearest && Math.abs(nearest.x - x) <= 12) onOpen(nearest.event);
  }
  return (
    <>
      <path d={shape} transform={`translate(0 ${y(lane)})`} className={main ? "fill-ink" : "fill-[#8a877e]"} />
      {marks.length > 0 && <rect x={0} y={y(lane) - 14} width={width} height={28} className="cursor-pointer fill-transparent" onClick={pick} />}
    </>
  );
}

const solidParts = (t: Thread) => t.nodes.slice(1).flatMap((n, i) =>
  n.missing || t.nodes[i].missing ? [] : [`M${t.x} ${y(t.nodes[i].source)}V${y(n.source)}`]);

function ThreadLines({ thread: t, changed, showClock }: { thread: Thread; changed: Set<string>; showClock: boolean }) {
  return (
    <g className="fill-none">
      {t.nodes.slice(1).map((n, i) => {
        const from = t.nodes[i];
        const [a, b] = [y(from.source), y(n.source)];
        if (from.missing || n.missing) {
          const isNew = [from, n].some((x) => x.missing && changed.has(`${t.action.id}|${x.source}`));
          return (
            <g key={n.source}>
              {isNew && <path d={`M${t.x} ${a}V${b}`} className="mark-gone stroke-ink" strokeWidth="1.5" />}
              {/* Loose ends with a clear break. The label sits above a ring, so a ring below the break has no loose end */}
              <path d={`M${t.x} ${a + R}v20l-5 5${n.missing ? "" : `M${t.x} ${b - R}v-20l5 -5`}`} strokeWidth="1.5"
                className={`stroke-red ${isNew ? "ring-new" : ""}`} />
            </g>
          );
        }
        if (!t.main) return null; // drawn together with the other normal threads
        const timeOnly = n.source === "network" && t.action.network_by_time_only;
        return <path key={n.source} d={`M${t.x} ${a}V${b}`} strokeWidth="1.5" strokeDasharray={timeOnly ? "2 5" : undefined}
          className={`stroke-ink ${showClock && n.source === "network" ? "thread-after-slide" : ""}`} />;
      })}
    </g>
  );
}

function RingLabel({ ring, width }: { ring: Ring; width: number }) {
  const left = ring.x < 60, right = ring.x > width - 60;
  return (
    <text x={left ? 4 : right ? width - 4 : ring.x} y={y(ring.source) - 19} textAnchor={left ? "start" : right ? "end" : "middle"}
      className="fill-red stroke-white font-bold [paint-order:stroke]" strokeWidth="5" fontSize="17">{ring.label}</text>
  );
}

function Axis({ board }: { board: Board }) {
  const bottom = y("network") + 38;
  return (
    <g className="stroke-ink">
      {board.segments.map((s) => (
        <g key={s.start}>
          <line x1={s.x} x2={s.x + s.width} y1={bottom} y2={bottom} />
          {axisTicks(s.start, s.end, s.width).map(({ t, x }) => (
            <g key={t}>
              <line x1={s.x + x} x2={s.x + x} y1={bottom} y2={bottom + 6} />
              {x > 36 && x < s.width - 36 && (
                <text x={s.x + x} y={bottom + 25} textAnchor="middle" fontSize="16" className="fill-ink stroke-none font-mono">
                  {s.end - s.start > 20 * 3600 * 1000 ? istDay(t) : istClock(t)}
                </text>
              )}
            </g>
          ))}
        </g>
      ))}
      {board.segments.length > 1 && (
        <g>
          <rect x={board.segments[1].x - CUT} y={0} width={CUT} height={bottom + 1} className="fill-paper stroke-none" />
          <path d={`M${board.segments[1].x - CUT} 0V${bottom}M${board.segments[1].x} 0V${bottom}`} className="stroke-rule" />
          <path d={`M${board.segments[1].x - CUT / 2 - 9} ${bottom + 7}l6 -14m6 14l6 -14`} />
          {board.segments.map((s) => (
            <text key={s.start} x={s.x + 10} y={22} fontSize="16" className="fill-soft stroke-none">
              {(board.clockShift > 0) === (s.x === 0) ? "Corrected time" : "Firewall's own time"}
            </text>
          ))}
        </g>
      )}
    </g>
  );
}

function Legend({ timeOnly, spread }: { timeOnly: boolean; spread: boolean }) {
  const item = (icon: ReactNode, text: string) => (
    <li className="flex items-center gap-2"><svg width="26" height="22" aria-hidden className="fill-none">{icon}</svg>{text}</li>
  );
  return (
    <div className="mt-3 text-base">
      <ul className="flex flex-wrap gap-x-7 gap-y-1">
        {item(<circle cx="13" cy="11" r="8" className="fill-ink" />, "Unusual or cited in a finding")}
        {item(<circle cx="13" cy="11" r="3" className="fill-[#8a877e]" />, "Normal record")}
        {item(<path d="M13 0V22" className="stroke-ink" strokeWidth="1.5" />, "Same action")}
        {timeOnly && item(<path d="M13 0V22" className="stroke-ink" strokeWidth="1.5" strokeDasharray="2 5" />, "Matched by time only")}
        {item(<circle cx="13" cy="11" r="8" className="stroke-red" strokeWidth="3.5" />, "Missing: deleted or never logged")}
      </ul>
      {spread && <p className="mt-1 text-soft">Actions in the same second are spread slightly apart, in the order they were written.</p>}
    </div>
  );
}
