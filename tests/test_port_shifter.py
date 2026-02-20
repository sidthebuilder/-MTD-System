"""
Tests for PortShifter — port rotation logic.

Covers:
  - Round-trip: get_real_port(get_virtual_port(p)) == p
  - All protected ports get unique virtual ports
  - Mappings change after shuffle (probabilistic)
  - Grace-period: old virtual port still resolves after shuffle
  - Grace-period: old virtual port returns None after expiry
  - is_virtual_port() positive and negative cases
  - Startup raises ValueError if port range too small
"""

import time
import pytest

from src.logic.port_shifter import PortShifter

REAL_PORTS = [80, 22, 443]
VIRTUAL_RANGE = range(10000, 10050)


def make_shifter(grace_period=10.0):
    return PortShifter(REAL_PORTS, VIRTUAL_RANGE, grace_period=grace_period)


class TestInitialMapping:
    def test_every_real_port_has_a_virtual_port(self):
        ps = make_shifter()
        for rp in REAL_PORTS:
            vp = ps.get_virtual_port(rp)
            assert vp is not None, f"Port {rp} has no virtual port"
            assert vp in VIRTUAL_RANGE

    def test_virtual_ports_are_unique(self):
        ps = make_shifter()
        assigned = [ps.get_virtual_port(rp) for rp in REAL_PORTS]
        assert len(assigned) == len(set(assigned)), "Duplicate virtual ports"

    def test_round_trip(self):
        ps = make_shifter()
        for rp in REAL_PORTS:
            vp = ps.get_virtual_port(rp)
            assert ps.get_real_port(vp) == rp

    def test_is_virtual_port_positive(self):
        ps = make_shifter()
        for rp in REAL_PORTS:
            vp = ps.get_virtual_port(rp)
            assert ps.is_virtual_port(vp)

    def test_is_virtual_port_negative(self):
        ps = make_shifter()
        assert not ps.is_virtual_port(9999)
        assert not ps.is_virtual_port(80)   # 80 is a real port, not a virtual one


class TestShuffle:
    def test_mappings_change(self):
        ps = make_shifter()
        before = ps.get_current_mappings()
        changed = False
        for _ in range(15):
            ps.shuffle_ports()
            if ps.get_current_mappings() != before:
                changed = True
                break
        assert changed, "Port mapping never changed after 15 shuffles"

    def test_all_ports_valid_after_shuffle(self):
        ps = make_shifter()
        ps.shuffle_ports()
        for rp in REAL_PORTS:
            vp = ps.get_virtual_port(rp)
            assert vp is not None
            assert vp in VIRTUAL_RANGE

    def test_round_trip_after_shuffle(self):
        ps = make_shifter()
        ps.shuffle_ports()
        for rp in REAL_PORTS:
            vp = ps.get_virtual_port(rp)
            assert ps.get_real_port(vp) == rp


class TestGracefulMigration:
    def test_old_virtual_port_resolves_during_grace(self):
        ps = make_shifter(grace_period=30.0)
        old_mapping = ps.get_current_mappings()   # {real: virtual}
        old_virtuals = set(old_mapping.values())

        ps.shuffle_ports()
        new_virtuals = set(ps.get_current_mappings().values())
        moved = old_virtuals - new_virtuals

        if not moved:
            pytest.skip("Mapping did not change.")

        for vp in moved:
            assert ps.get_real_port(vp) is not None, \
                f"Grace buffer miss for port {vp}"

    def test_expired_grace_entry_returns_none(self):
        ps = make_shifter(grace_period=0.05)
        old_mapping = ps.get_current_mappings()
        old_virtuals = set(old_mapping.values())

        ps.shuffle_ports()
        new_virtuals = set(ps.get_current_mappings().values())
        moved = old_virtuals - new_virtuals

        if not moved:
            pytest.skip("Mapping did not change.")

        time.sleep(0.15)

        for vp in moved:
            assert ps.get_real_port(vp) is None


class TestStartupValidation:
    def test_raises_when_range_too_small(self):
        with pytest.raises(ValueError):
            PortShifter(
                real_ports=[80, 22, 443, 8080],
                virtual_port_range=range(10000, 10003),  # only 3 ports for 4 services
            )
