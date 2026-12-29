"""Measures how the engine and the database behave with more lines. Synthetic exam portal logs, one after another in their own process.

    venv\\Scripts\\python.exe tests\\scale.py 5000 50000 200000 500000
"""
import json
import subprocess
import sys
import tempfile
import time
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
SEARCHES = ["", "user=staff07", "ip=192.168.1.27", "log=login action=login_failed", "ip=192.168.1.10 log=firewall", "user=staff0* action=login_ok",
            "user=nobody", "from=2026-12-28 to=2026-12-28", "user=*7 ip=192.168.*"]


def logs(lines):
    """The usual week of the portal, repeated further back in time with other random numbers, and the scripted attack."""
    import weeks
    from portal import config, seed
    actions, one_week = lines // 4, seed.normal_events
    per_week = max(1250, -(-actions // 45))  # auth.log has no year, so all logs must fit into one

    def many_weeks(rng, end):
        found = []
        while len(found) < actions:
            with patch.object(config, "NORMAL_ACTIONS", min(per_week, actions - len(found))):
                found += one_week(rng, end - timedelta(days=7 * (len(found) // per_week)))
        return found
    with patch.object(seed, "normal_events", many_weeks):
        return weeks.week(5, attack=True)


def middle(times):
    return sorted(times)[len(times) // 2]


def timed(work, times=5):
    """(milliseconds, result). The middle of several runs."""
    took = []
    for _ in range(times):
        start = time.perf_counter()
        result = work()
        took.append((time.perf_counter() - start) * 1000)
    return round(middle(took), 1), result


def peak_mb():
    """The most memory this process has used so far (Windows)."""
    import ctypes
    from ctypes import wintypes

    class Counters(ctypes.Structure):
        _fields_ = [("cb", wintypes.DWORD), ("faults", wintypes.DWORD)] + [(n, ctypes.c_size_t) for n in ("peak", "now", "a", "b", "c", "d", "e", "f")]
    counters = Counters(cb=ctypes.sizeof(Counters))
    kernel = ctypes.WinDLL("kernel32")
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    kernel.K32GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD]
    kernel.K32GetProcessMemoryInfo(kernel.GetCurrentProcess(), ctypes.byref(counters), counters.cb)
    return round(counters.peak / 1024 ** 2)


def measure(folder):
    from fastapi.testclient import TestClient

    from engine import api, cases, config, ml, store
    files = [(p.name, p.read_bytes()) for p in sorted(folder.glob("*.*"))]
    config.CASES = folder / "cases"
    ml.load()
    before, start, last, steps = peak_mb(), time.perf_counter(), time.perf_counter(), {}
    save, wrote = store.save, []

    def timed_save(db, case):
        begin = time.perf_counter()
        save(db, case)
        wrote.append(time.perf_counter() - begin)
    store.save = timed_save
    for step, value in cases.create_steps(files, short=True, most=config.IMPORT_FILE_BYTES):
        steps[step], last = round(time.perf_counter() - last, 2), time.perf_counter()
    result = {"lines": sum(d.count(b"\n") for _, d in files), "log_mb": round(sum(len(d) for _, d in files) / 1e6, 1), "total_s": round(time.perf_counter() - start, 1),
              "save_s": round(sum(wrote), 1), "steps_s": steps, "memory_mb": peak_mb(), "memory_before_mb": before, "saved": value["saved"],
              "verdict": value["assessment"]["verdict"], "findings": len(value["claims"]), "gaps": value["counts"]["gaps"], "ml": value["ml"]["text"]}
    result["database_mb"] = round((config.CASES / config.DATABASE).stat().st_size / 1e6, 1)
    client = TestClient(api.app, base_url="http://127.0.0.1:8001")
    case = value["id"]
    result["open_ms"], opened = timed(lambda: client.get(f"/cases/{case}?short=true"), 3)
    result["first_page_kb"] = round(len(opened.content) / 1000)
    result["first_lines"] = len(opened.json()["events"])
    result["full_case_mb"] = round(len(client.get(f"/cases/{case}").content) / 1e6, 1) if result["lines"] < 300_000 else None
    result["search_ms"] = {}
    for text in SEARCHES:
        took, answer = timed(lambda: client.get(f"/cases/{case}/events", params={"search": text}))
        pages = answer.json()["pages"]
        end, _ = timed(lambda: client.get(f"/cases/{case}/events", params={"search": text, "page": max(0, pages - 1)}))
        result["search_ms"][text or "all lines"] = {"found": answer.json()["total"], "first_page": took, "last_page": end, "kb": round(len(answer.content) / 1000)}
    return result


if __name__ == "__main__":
    if sys.argv[1] == "--measure":
        print(json.dumps(measure(Path(sys.argv[2]))))
        sys.exit()
    for n in map(int, sys.argv[1:]):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as name:
            for file, data in logs(n).items():
                (Path(name) / file).write_bytes(data)
            done = subprocess.run([sys.executable, __file__, "--measure", name], capture_output=True, text=True)
            print(json.dumps(json.loads(done.stdout), indent=1) if done.returncode == 0 else done.stderr[-3000:], flush=True)
