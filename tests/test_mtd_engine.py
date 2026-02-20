"""
Tests for MTDEngine — IP mutation logic.

Covers:
  - Initial mapping assigns a valid virtual IP to every real host
  - Virtual IPs are unique across hosts
  - Round-trip resolution: get_real_ip(get_virtual_ip(rip)) == rip
  - is_real_ip / is_virtual_ip predicates
  - Mappings actually change after shuffles
  - Graceful migration: old VIP resolves during the grace window
  - Graceful migration: old VIP returns None after the grace window expires
  - Zero grace period means immediate invalidation
  - Startup raises ValueError when pool is too small

Flakiness notes
---------------
The two grace-period tests (active + expired) previously used pytest.skip when
the shuffle happened to produce the same mapping. With an exact-sized pool
(pool length == real IP count) the engine *can* still produce the same
permutation by chance. We solve this by running the shuffle in a loop until
the mapping actually changes, which is guaranteed to terminate in very few
iterations (probability of identical permutation = 1/n! → tiny).
"""

import time
import pytest

from src.logic.mtd_engine import MTDEngine


REAL_IPS  = ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
# Pool exactly equal in size to REAL_IPS — forces every slot to be used,
# maximising churn and ensuring the grace-period tests always have moved VIPs.
EXACT_POOL = ["10.0.0.10", "10.0.0.11", "10.0.0.12"]
# Larger pool used where extra slots are needed (startup validation tests)
LARGE_POOL = ["10.0.0.10", "10.0.0.11", "10.0.0.12", "10.0.0.13", "10.0.0.14"]


def make_engine(grace_period: float = 10.0, pool=None) -> MTDEngine:
    return MTDEngine(REAL_IPS, pool or LARGE_POOL, grace_period=grace_period)


def make_engine_exact(grace_period: float = 10.0) -> MTDEngine:
    """Engine with pool == real IPs so every shuffle always reassigns all VIPs."""
    return MTDEngine(REAL_IPS, EXACT_POOL, grace_period=grace_period)


def shuffle_until_changed(engine: MTDEngine, max_attempts: int = 20) -> dict:
    """
    Shuffle until the mapping is different from current, return old mapping.
    Avoids flaky skips caused by coincidental identical permutations.
    """
    before = engine.get_current_mappings()
    for _ in range(max_attempts):
        engine.shuffle_mappings()
        after = engine.get_current_mappings()
        if after != before:
            return before
    pytest.fail(
        "Mapping did not change after 20 shuffles — "
        "this is a statistical impossibility and indicates a bug."
    )


# ---------------------------------------------------------------------------

class TestInitialMapping:
    def test_every_real_ip_has_a_virtual_ip(self):
        engine = make_engine()
        for rip in REAL_IPS:
            vip = engine.get_virtual_ip(rip)
            assert vip is not None, f"{rip} has no virtual IP assigned"
            assert vip in LARGE_POOL

    def test_virtual_ips_are_unique(self):
        engine = make_engine()
        assigned = [engine.get_virtual_ip(rip) for rip in REAL_IPS]
        assert len(assigned) == len(set(assigned)), "Duplicate virtual IPs assigned"

    def test_round_trip_resolution(self):
        engine = make_engine()
        for rip in REAL_IPS:
            vip = engine.get_virtual_ip(rip)
            resolved = engine.get_real_ip(vip)
            assert resolved == rip, f"Round-trip failed: {rip} -> {vip} -> {resolved}"

    def test_is_real_ip(self):
        engine = make_engine()
        for rip in REAL_IPS:
            assert engine.is_real_ip(rip)
        assert not engine.is_real_ip("192.168.1.1")

    def test_is_virtual_ip(self):
        engine = make_engine()
        for rip in REAL_IPS:
            vip = engine.get_virtual_ip(rip)
            assert engine.is_virtual_ip(vip)

    def test_non_assigned_virtual_ip_is_not_recognised(self):
        engine = make_engine()
        assert not engine.is_virtual_ip("10.0.0.99")


class TestShuffle:
    def test_mappings_change_after_shuffle(self):
        engine = make_engine()
        before = engine.get_current_mappings()
        changed = False
        for _ in range(10):
            engine.shuffle_mappings()
            if engine.get_current_mappings() != before:
                changed = True
                break
        assert changed, "After 10 shuffles, mapping never changed (statistical impossibility)"

    def test_all_assignments_still_valid_after_shuffle(self):
        engine = make_engine()
        engine.shuffle_mappings()
        for rip in REAL_IPS:
            vip = engine.get_virtual_ip(rip)
            assert vip is not None
            assert vip in LARGE_POOL

    def test_round_trip_still_works_after_shuffle(self):
        engine = make_engine()
        engine.shuffle_mappings()
        for rip in REAL_IPS:
            vip = engine.get_virtual_ip(rip)
            assert engine.get_real_ip(vip) == rip


class TestGracefulMigration:
    """
    Pool design
    -----------
    To test the grace buffer properly we need VIPs that are genuinely inactive
    after a mutation (i.e., not assigned to any host in the new mapping).
    With an exact-size pool every VIP is always active, so get_real_ip(old_vip)
    would return the new host — the grace buffer is never the sole resolver.

    Using a pool twice as large as REAL_IPS guarantees that after any shuffle,
    exactly N VIPs are active and N are inactive. The inactive ones can only be
    resolved via the grace buffer during the grace window.
    """
    # Pool size = 2× real IPs — ensures some VIPs go truly inactive each shuffle
    GRACE_POOL = [
        "10.0.0.10", "10.0.0.11", "10.0.0.12",  # set A
        "10.0.0.20", "10.0.0.21", "10.0.0.22",  # set B
    ]
    GRACE_REAL_IPS = ["10.0.0.1", "10.0.0.2", "10.0.0.3"]

    def _make(self, grace_period: float) -> MTDEngine:
        return MTDEngine(self.GRACE_REAL_IPS, self.GRACE_POOL, grace_period=grace_period)

    @staticmethod
    def _shuffle_until_inactive_vips(engine, old_active_vips, max_attempts=20):
        """
        Shuffle until at least one currently active VIP is no longer active.
        Returns the set of VIPs that went inactive.
        """
        for _ in range(max_attempts):
            engine.shuffle_mappings()
            new_active = set(engine.get_current_mappings().values())
            gone = old_active_vips - new_active
            if gone:
                return gone
        pytest.fail(
            "No VIPs went inactive after 20 shuffles. "
            "Pool may be too small relative to real IP count."
        )

    def test_old_virtual_ip_resolves_during_grace_period(self):
        engine = self._make(grace_period=30.0)
        old_active = set(engine.get_current_mappings().values())
        inactive_vips = self._shuffle_until_inactive_vips(engine, old_active)

        for vip in inactive_vips:
            result = engine.get_real_ip(vip)
            assert result is not None, (
                f"Grace buffer miss for {vip} immediately after shuffle"
            )
            assert result in self.GRACE_REAL_IPS

    def test_expired_grace_entry_returns_none(self):
        engine = self._make(grace_period=0.05)
        old_active = set(engine.get_current_mappings().values())
        inactive_vips = self._shuffle_until_inactive_vips(engine, old_active)

        time.sleep(0.15)  # let the 50 ms grace period expire

        for vip in inactive_vips:
            result = engine.get_real_ip(vip)
            assert result is None, (
                f"Expected None after grace expiry for {vip}, got {result!r}"
            )

    def test_zero_grace_period_means_instant_invalidation(self):
        engine = self._make(grace_period=0.0)
        old_active = set(engine.get_current_mappings().values())
        inactive_vips = self._shuffle_until_inactive_vips(engine, old_active)

        for vip in inactive_vips:
            assert engine.get_real_ip(vip) is None, (
                f"Expected immediate invalidation for {vip} (grace_period=0)"
            )


class TestStartupValidation:
    def test_raises_when_pool_too_small(self):
        with pytest.raises(ValueError, match="too small"):
            MTDEngine(
                real_ips=["10.0.0.1", "10.0.0.2", "10.0.0.3"],
                virtual_ip_pool=["10.0.0.10", "10.0.0.11"],  # only 2 for 3 hosts
            )

    def test_exact_pool_size_works(self):
        engine = MTDEngine(
            real_ips=["10.0.0.1", "10.0.0.2"],
            virtual_ip_pool=["10.0.0.10", "10.0.0.11"],
        )
        assert engine.get_virtual_ip("10.0.0.1") is not None
