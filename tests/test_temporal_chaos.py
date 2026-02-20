"""
Tests for TemporalChaosEngine — Logistic Map interval generator.

Covers:
  - All generated intervals fall within declared [min, max] bounds
  - Intervals are actually varied (not a flat line)
  - The chaos value never gets stuck at 0 or 1
  - Two instances with different seeds (via reset()) produce different sequences
  - reset() with an explicit seed is reproducible
  - Providing an invalid min/max raises ValueError
  - Providing an out-of-range seed raises ValueError
"""

import pytest

from src.ai.temporal_chaos import TemporalChaosEngine


N_SAMPLES = 200  # how many intervals to generate per test


def collect_intervals(engine, n=N_SAMPLES):
    return [engine.get_next_interval() for _ in range(n)]


class TestIntervalBounds:
    def test_all_intervals_within_bounds(self):
        engine = TemporalChaosEngine(min_interval=10.0, max_interval=50.0)
        for interval in collect_intervals(engine):
            assert 10.0 <= interval <= 50.0, f"Interval out of bounds: {interval}"

    def test_custom_bounds_respected(self):
        engine = TemporalChaosEngine(min_interval=5.0, max_interval=15.0)
        for interval in collect_intervals(engine):
            assert 5.0 <= interval <= 15.0


class TestChaosVariation:
    def test_intervals_are_not_constant(self):
        engine = TemporalChaosEngine(min_interval=10.0, max_interval=50.0)
        intervals = collect_intervals(engine)
        unique = set(round(v, 2) for v in intervals)
        assert len(unique) > N_SAMPLES * 0.5, \
            f"Expected high variation in intervals, only {len(unique)} unique values"

    def test_chaos_value_never_zero(self):
        engine = TemporalChaosEngine()
        for _ in range(N_SAMPLES):
            engine.get_next_interval()
            assert engine.x > 0.0, f"Chaos value hit zero: {engine.x}"

    def test_chaos_value_never_one(self):
        engine = TemporalChaosEngine()
        for _ in range(N_SAMPLES):
            engine.get_next_interval()
            assert engine.x < 1.0, f"Chaos value hit one: {engine.x}"


class TestSeeding:
    def test_reset_with_seed_is_reproducible(self):
        engine = TemporalChaosEngine()
        engine.reset(seed=0.314159)
        seq_a = collect_intervals(engine, n=10)

        engine.reset(seed=0.314159)
        seq_b = collect_intervals(engine, n=10)

        assert seq_a == seq_b, "Same seed should produce identical sequence"

    def test_different_seeds_produce_different_sequences(self):
        engine = TemporalChaosEngine()

        engine.reset(seed=0.1)
        seq_a = collect_intervals(engine, n=20)

        engine.reset(seed=0.9)
        seq_b = collect_intervals(engine, n=20)

        assert seq_a != seq_b, "Different seeds should produce different sequences"

    def test_os_entropy_seed_differs_between_instances(self):
        # With OS entropy, two fresh engines almost certainly differ
        a = TemporalChaosEngine()
        b = TemporalChaosEngine()
        seq_a = collect_intervals(a, n=10)
        seq_b = collect_intervals(b, n=10)
        # This could theoretically fail (astronomically rare), but is a good sanity check
        assert seq_a != seq_b, "Two OS-seeded engines should produce different sequences"


class TestInvalidConfig:
    def test_min_interval_zero_raises(self):
        with pytest.raises(ValueError):
            TemporalChaosEngine(min_interval=0.0, max_interval=30.0)

    def test_min_interval_negative_raises(self):
        with pytest.raises(ValueError):
            TemporalChaosEngine(min_interval=-5.0, max_interval=30.0)

    def test_max_less_than_min_raises(self):
        with pytest.raises(ValueError):
            TemporalChaosEngine(min_interval=30.0, max_interval=10.0)

    def test_equal_min_max_raises(self):
        with pytest.raises(ValueError):
            TemporalChaosEngine(min_interval=20.0, max_interval=20.0)

    def test_reset_with_invalid_seed_raises(self):
        engine = TemporalChaosEngine()
        with pytest.raises(ValueError):
            engine.reset(seed=0.0)
        with pytest.raises(ValueError):
            engine.reset(seed=1.0)
        with pytest.raises(ValueError):
            engine.reset(seed=1.5)
