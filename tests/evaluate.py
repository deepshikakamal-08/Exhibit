"""Compare one engine run on the seeded attack with the answer key. This is a test tool, the engine never sees the key.

python tests/evaluate.py            prints the report
python tests/evaluate.py --sample   also saves the case as docs/sample_case.json
"""
import json
import os
import subprocess
import sys
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
END = "2026-12-29T18:00:00+05:30"
work = Path(tempfile.mkdtemp())
os.environ["EXHIBIT_DATA"] = str(work)
sys.path.insert(0, str(ROOT))
subprocess.run([sys.executable, "-m", "portal.seed", "--attack", "--end", END], cwd=ROOT, check=True, capture_output=True)

from engine import cases, config  # noqa: E402
from engine.parsers import PARSERS  # noqa: E402

case = cases.create(cases.snapshot())
key = json.loads((work / "truth/answer_key.json").read_text())
SOURCE = {p.FILENAME: p.SOURCE for p in PARSERS}

# 1. Suspicious events
removed = [(r["file"], r["line"]) for r in key["attack_steps"][-1]["removed"]]
attack = {(n, line) for s in key["attack_steps"][:-1] for n, line in s["lines"].items()} - set(removed)
flagged = {(e["file"], e["raw"]): e for e in case["events"] if e["score"] >= config.SUSPICIOUS}
hits = attack & set(flagged)
print(f"Events: {len(case['events'])}, attack lines still present: {len(attack)}, flagged: {len(flagged)}")
print(f"  precision {len(hits)}/{len(flagged)} = {len(hits) / len(flagged):.1%}")
print(f"  recall    {len(hits)}/{len(attack)} = {len(hits) / len(attack):.1%}")
for name, line in sorted(attack - set(flagged)):
    print("  MISS       ", name, line)
for name, line in sorted(set(flagged) - attack):
    print("  FALSE ALARM", name, line)

# 2. Gaps: a missing line is found if a gap in that log sits exactly where the line should be
events = {e["id"]: e for e in case["events"]}
parsers = {p.FILENAME: p for p in PARSERS}


def raw_seconds(e):
    """Time as the log itself shows it, before clock correction."""
    return int(datetime.fromisoformat(e["time_utc"]).timestamp()) - e["clock_fix_s"]


missing = [(n, line, "deleted by attacker") for n, line in removed]
missing += [(f["file"], f["line"], "natural failure") for f in key["natural_failures"]]
explained, lost = Counter(), []
for name, line, why in missing:
    t = int(parsers[name].parse_line(line, datetime.now(timezone.utc))["when"].timestamp())
    found = [g for g in case["gaps"] if g["source"] == SOURCE[name]
             and (not g["after_event"] or raw_seconds(events[g["after_event"]]) <= t)
             and (not g["before_event"] or t <= raw_seconds(events[g["before_event"]]))]
    explained.update(g["id"] for g in found)
    if not found:
        lost.append((why, name, line))
wrong = [g for g in case["gaps"] if g["id"] not in explained]
print(f"\nGaps reported: {len(case['gaps'])}", dict(Counter(f"{g['source']} {g['kind']}" for g in case["gaps"])))
for why in ("deleted by attacker", "natural failure"):
    total = sum(m[2] == why for m in missing)
    print(f"  {why}: {total - sum(m[0] == why for m in lost)}/{total} missing lines found")
print(f"  gaps that point at a really missing line: {len(case['gaps']) - len(wrong)}/{len(case['gaps'])}")
for why, name, line in lost:
    print("  MISSED GAP ", why, name, line)
for g in wrong:
    print("  FALSE GAP  ", g)

print("\nClocks:", [(c["source"], c["status"], c["clock_fix_s"], c["pairs"]) for c in case["clocks"]])
print("Claims:", dict(Counter(c["status"] for c in case["claims"])))
if "--sample" in sys.argv:
    out = ROOT / "docs/sample_case.json"
    out.write_text(json.dumps(case, indent=1), encoding="utf-8")
    print(f"Saved {out} ({out.stat().st_size / 1e6:.1f} MB)")
