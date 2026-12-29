"""Makes engine/windows/sigma/rules.json from a copy of the public Sigma rules. Only needed to change the commit, the engine never runs it.

    git clone https://github.com/SigmaHQ/sigma.git <folder>
    git -C <folder> checkout 7e5653f48a85fd2e12f79f2ead7451776e49dce0
    venv\\Scripts\\python.exe tests\\get_sigma.py <folder>

It needs PyYAML. Rules of the levels high and critical in rules/windows are taken over, none is left out here: the engine itself says which it cannot use.
"""
import json
import subprocess
import sys
from pathlib import Path

COMMIT = "7e5653f48a85fd2e12f79f2ead7451776e49dce0"
KEPT = ("title", "id", "status", "author", "level", "tags", "falsepositives", "logsource", "detection")
ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "engine" / "windows" / "sigma" / "rules.json"
NOTICE = """This product includes detection rules from other people.

Sigma rules, https://github.com/SigmaHQ/sigma
Commit {commit}, folder rules/windows, levels high and critical, {count:,} rules
Licence: Detection Rule License (DRL) 1.1, https://github.com/SigmaHQ/Detection-Rule-License

Changes: the rules were copied from YAML into one JSON file, engine/windows/sigma/rules.json. The descriptions, references and dates
were left out. Nothing in their titles, authors or detection logic was changed. Exhibit A does not use all of them, see docs/SIGMA.md.
Not affiliated with or endorsed by SigmaHQ or the authors.

Each rule with its title, id, author and link:

"""


def convert(folder):
    import yaml

    rules = []
    for path in sorted((folder / "rules" / "windows").rglob("*.yml")):
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        if raw["level"] in ("high", "critical"):
            rules.append({**{k: raw[k] for k in KEPT if k in raw}, "path": path.relative_to(folder).as_posix()})
    return rules


if __name__ == "__main__":
    folder = Path(sys.argv[1])
    head = subprocess.run(["git", "-C", str(folder), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    if head != COMMIT:
        raise SystemExit(f"This copy is at {head}, not at {COMMIT}.")
    rules = convert(folder)
    lines = ",\n".join(json.dumps(r, ensure_ascii=False) for r in rules)  # one rule in a line, so a change is easy to see
    RULES.write_text(f'{{"source": "https://github.com/SigmaHQ/sigma", "license": "DRL 1.1", "commit": "{COMMIT}", "rules": [\n{lines}\n]}}\n', encoding="utf-8", newline="\n")
    each = "\n".join(f"{r['title']}\n  id: {r['id']}\n  author: {r['author']}\n  https://github.com/SigmaHQ/sigma/blob/{COMMIT}/{r['path']}\n" for r in rules)
    (ROOT / "NOTICE").write_text(NOTICE.format(commit=COMMIT, count=len(rules)) + each, encoding="utf-8", newline="\n")
    print(f"{len(rules):,} rules written to {RULES}")
