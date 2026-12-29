"""Raw files in, full analysis out. No web code and no disk access here."""
from collections import Counter
from dataclasses import asdict
from datetime import datetime, timezone

from . import actions, assess, claims, clocks, coordinator, defence, gaps, instructions, ml, scoring, windows
from . import config as c
from .models import iso
from .parsers import auth, detect, parse_file
from .parsers import splunk
from .parsers.windows import looks_like


class CaseError(ValueError):
    """The upload cannot be analysed. The message is safe to show."""


def analyse(files, now=None):
    """files: list of (name, bytes)."""
    *_, (_, result) = steps(files, now)
    return result


def lost_logs(events, present):
    """Logs that are absent, empty or mostly gone: {source: what is wrong}. The portal writes one line per action to
    every log, so a log far shorter than the busiest one has lost most of its lines."""
    lines = Counter(e.source for e in events)
    busiest = max(lines.values(), default=0)
    lost = {}
    for source in ("auth", "file", "process", "network"):
        if source not in present:
            lost[source] = "was not supplied, or is not recognised"
        elif not lines[source]:
            lost[source] = "is empty or unreadable"
        elif lines[source] < c.LOST_SHARE * busiest:
            lost[source] = f"has only {lines[source]:,} readable lines, while another log has {busiest:,}"
    return lost


def steps_of_exports(paths, computer=None):
    """The same for Splunk exports, which are read as a stream. Only the import command uses this."""
    try:
        yield from windows.steps_of_exports(paths, computer)
    except ValueError as problem:
        raise CaseError(str(problem)) from None


def steps(files, now=None, imported=False):
    """The analysis, reporting each step with its real count as it finishes. The last item is the result.
    imported: by the import command, which has larger limits."""
    if any(splunk.looks_like(data) for _, data in files):
        raise CaseError("This is a Splunk export. Import it with: python -m engine.import_logs <file>")
    if any(looks_like(data) for _, data in files):
        if len(files) > 1:
            raise CaseError("A Windows event file is investigated on its own. Upload it alone.")
        try:
            yield from windows.steps(*files[0], imported)
        except ValueError as problem:
            raise CaseError(str(problem)) from None
        return
    now = now or datetime.now(timezone.utc)
    chosen = [(name, data, detect(name, data, now)) for name, data in files]
    used = [p.SOURCE for _, _, p in chosen if p]
    if len(used) != len(set(used)):
        raise CaseError("Two files look like the same kind of log. Upload one of each.")

    # auth.log has no year, so read it last and use the newest date in the other logs as a guide
    chosen.sort(key=lambda item: item[2] is auth)
    events, reports, latest = [], {}, None
    for name, data, parser in chosen:
        if parser is None:
            reports[name] = {"name": name, "source": "unknown", "events": 0, "bad_lines": [],
                             "note": "Unknown log format. Nothing was read from this file."}
            continue
        found, counts = parse_file(parser, name, data, latest or now)
        events += found
        reports[name] = {"name": name, "source": parser.SOURCE, **counts}
        if parser is not auth and found:
            newest = max(e.when for e in found)
            latest = max(latest, newest) if latest else newest

    yield "read", sum(r["events"] + len(r["bad_lines"]) for r in reports.values())
    present = [s for s in ("auth", "file", "process", "network") if s in used]
    clock_report = clocks.correct(events, present)
    clock_status = next((x["status"] for x in clock_report if x["source"] == "network"), None)
    clock_ok = clock_status == "corrected"
    yield "clocks", next((x["pairs"] for x in clock_report if x["source"] == "network"), 0)
    events.sort(key=lambda e: (e.when, e.source, e.line))
    joined = actions.join(events, clock_ok or clock_status == "estimated")
    lost = lost_logs(events, present)
    waves, compared = scoring.score(joined, {e.source for e in events} - set(lost))  # a lost log cannot count against anyone
    bad = {r["source"]: [b["line"] for b in r["bad_lines"]] for r in reports.values()}
    found_gaps, touched = gaps.find(events, joined, present, bad, clock_ok)
    yield "gaps", len(found_gaps)
    conclusions, subjects = claims.build(joined, found_gaps, touched, waves, lost, clock_status)
    unread = [(r["name"], b["line"], b["raw"]) for r in reports.values() for b in r["bad_lines"]]
    ai_text = instructions.find(events, unread, conclusions, found_gaps)
    yield "claims", len(conclusions)
    assessment = assess.assess(joined, waves, lost, ai_text, compared)
    challenges = defence.challenge(conclusions, subjects, joined, found_gaps, touched, lost)
    # ML comes after everything the rules decide, and only adds to it
    second = coordinator.combine(joined, assessment["verdict"], ml.find(joined))
    challenges += [defence.challenge_note(n["id"], s) for n, s in zip(second["notes"], second.pop("sessions"))]
    gap_ids = {}
    for gap_id, group in touched.items():
        for a in group:
            gap_ids.setdefault(id(a), []).append(gap_id)
    yield "result", {
            "files": [reports[name] for name, _ in files],
            "suspicious_score": c.SUSPICIOUS,
            "lost_logs": [{"source": s, "state": state} for s, state in lost.items()],
            "clocks": clock_report,
            "events": [e.report() for e in events],
            "gaps": [asdict(g) for g in found_gaps],
            "assessment": assessment,
            "ml": second,
            "claims": [asdict(x) for x in conclusions],
            "challenges": challenges,
            # Which lines were joined as one action. Screens may only draw these links
            "actions": [{"id": f"action-{n}", "kind": a.kind, "user": a.user, "time_utc": iso(a.when),
                         "result": a.login_result, "events": [e.id for e in a.lines.values()], "gaps": gap_ids.get(id(a), []),
                         "network_by_time_only": a.ip_by_time_only, "verdict": a.verdict} for n, a in enumerate(joined, 1)]}
