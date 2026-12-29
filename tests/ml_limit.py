"""Sets ML_LIMIT in engine/config.py, on normal weeks that are used for nothing else.

python tests/ml_limit.py

ML_LIMIT is the score that only 1 in 20 normal work sessions reaches. A note also needs numbers far from normal (ml.py).
Then it counts how many of these normal weeks would get a note. It uses weeks 2000 to 2099, in our own synthetic data.
The measured weeks (ml_results.py) and the tests use small week numbers.
"""
import math
from concurrent.futures import ProcessPoolExecutor

from false_alarms import WORKERS, run
from weeks import week

from engine import config, coordinator, ml

WEEKS = range(2000, 2100)
SHARE = 0.05


def scores(number):
    """(score, whether its numbers are far enough from normal for a note) of every session in one normal week."""
    found, judge = [], ml.judge

    def listen(*args):
        result = judge(*args)
        found.extend((score, s) for s, score in result)
        return result
    ml.judge = listen
    try:
        run(week(number))
    finally:
        ml.judge = judge
    return [(score, bool(s.far) and not coordinator.is_normal(s)) for score, s in found]


if __name__ == "__main__":
    with ProcessPoolExecutor(WORKERS) as pool:
        weeks = list(pool.map(scores, WEEKS, chunksize=5))
    every = sorted((score for found in weeks for score, _ in found), reverse=True)
    limit = math.ceil(every[int(len(every) * SHARE)] * 100) / 100
    print(f"{len(every):,} normal sessions. Reached by 1 in 20: {every[int(len(every) * SHARE)]:.3f}, by 1 in 100: {every[len(every) // 100]:.3f}, highest {every[0]:.3f}")
    noted = sum(any(score >= limit and far for score, far in found) for found in weeks)
    by_score = sum(any(score >= limit for score, _ in found) for found in weeks)
    print(f"ML_LIMIT = {limit:.2f}: {noted} of {len(weeks)} normal weeks get a note. By the score alone it would be {by_score}. Now in config.py: {config.ML_LIMIT}")
