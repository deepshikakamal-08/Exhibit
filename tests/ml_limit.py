"""Sets ML_LIMIT in engine/config.py, on normal weeks that are used for nothing else.

python tests/ml_limit.py

The rule for the limit was fixed before looking at any result: at most 1 in 100 normal weeks may get a note.
It uses weeks 2000 to 2199. The measured weeks (ml_results.py) and the tests use small week numbers.
"""
import math
from concurrent.futures import ProcessPoolExecutor

from false_alarms import WORKERS, run
from weeks import week

from engine import config, coordinator, ml

WEEKS = range(2000, 2200)
ALLOWED = len(WEEKS) // 100


def highest(number):
    """The score of the most unusual normal session of one week that would become a note."""
    scores = []
    judge = ml.judge

    def listen(*args):
        found = judge(*args)
        scores.extend(score for s, score in found if s.high and not coordinator.own_habit(s))
        return found
    ml.judge = listen
    try:
        run(week(number))
    finally:
        ml.judge = judge
    return max(scores)


if __name__ == "__main__":
    with ProcessPoolExecutor(WORKERS) as pool:
        top = sorted(pool.map(highest, WEEKS, chunksize=5), reverse=True)
    limit = math.floor(top[ALLOWED] * 100 + 1) / 100  # just above the first week that must stay quiet
    print("highest scores:", " ".join(f"{x:.3f}" for x in top[:12]), f"... middle {top[len(top) // 2]:.3f}")
    print(f"ML_LIMIT = {limit:.2f}: {sum(x >= limit for x in top)} of {len(top)} normal weeks get a note. Now in config.py: {config.ML_LIMIT}")
