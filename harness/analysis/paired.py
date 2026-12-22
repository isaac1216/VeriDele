"""Paired t intervals by round, task and initialization block for paper E1-E4."""

from functools import lru_cache
import math
import statistics as st
from scipy.stats import t
from harness.public_init import BLOCKS, ROUNDS, rounds

mean = st.fmean


@lru_cache(None)
def critical(n):
    return float(t.ppf(0.975, n - 1))


def estimate(vals):
    n = len(vals)
    if not n:
        return dict(n=0, delta=None, low=None, high=None)
    center = mean(vals)
    e = critical(n) * st.stdev(vals) / math.sqrt(n) if n > 1 else None
    return dict(
        n=n,
        delta=center,
        low=center - e if n > 1 else None,
        high=center + e if n > 1 else None,
    )


def block_estimate(values):
    """One paired difference per initialization block, never per call."""
    if not values:
        means = []
    else:
        if len(values) != ROUNDS:
            raise ValueError("Incomplete paired rounds")
        means = [mean(values[r - 1] for r in rounds(b)) for b in BLOCKS]
    return {
        **{"block_" + key: value for key, value in estimate(means).items()},
        **{f"block_{b}": value for b, value in zip(BLOCKS, means)},
    }


def paired_stats(left, right, field, by_task=False):
    def differences(a, b):
        assert len(a) == len(b)
        result = []
        for x, y in zip(a, b):
            assert (x[field] is None) == (y[field] is None)
            if x[field] is not None:
                result.append(x[field] - y[field])
        return result

    if not by_task:
        values = differences(left, right)
        return dict(**estimate(values), **block_estimate(values))
    # Keep the primary task-level interval. For the block interval average
    # tasks equally within each round, excluding tasks without this metric.
    assert len(left) == len(right)
    per_task = [differences(a, b) for a, b in zip(left, right)]
    valid = [d for d in per_task if d]
    assert all(len(d) == ROUNDS for d in valid)
    values = [mean(d) for d in valid]
    per_round = [mean(d) for d in zip(*valid)]
    return dict(**estimate(values), **block_estimate(per_round))
