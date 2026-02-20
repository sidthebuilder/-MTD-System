"""
Tests for ThreatAnalyzer — statistical flow-based threat detection.

Covers:
  - Baseline (normal) traffic produces a low score
  - High SYN ratio pushes score up
  - Many distinct destination ports pushes score up
  - High packet rate pushes score up
  - Combined attack pattern produces a score above the default threshold
  - should_trigger_mutation() reflects the threshold correctly
  - Scores are bounded to [0.0, 1.0]
  - clear_all() resets state
  - reset_source() removes only that source
"""

import time
import pytest

from src.ai.threat_analyzer import ThreatAnalyzer


def make_analyzer(threshold=0.75, window=10.0):
    return ThreatAnalyzer(scan_threshold=threshold, window_seconds=window)


class TestNormalTraffic:
    def test_single_packet_score_is_low(self):
        ta = make_analyzer()
        score = ta.analyze_packet("192.168.1.1", dst_port=80, is_syn=False)
        assert score < 0.5, f"Expected low score for single normal packet, got {score}"

    def test_repeated_normal_packets_stay_low(self):
        ta = make_analyzer()
        for _ in range(20):
            score = ta.analyze_packet("192.168.1.2", dst_port=80, is_syn=False)
        assert score < ta.scan_threshold

    def test_score_in_zero_one_range(self):
        ta = make_analyzer()
        for port in [80, 443, 8080]:
            score = ta.analyze_packet("10.0.0.1", dst_port=port, is_syn=False)
            assert 0.0 <= score <= 1.0


class TestSynScan:
    def test_high_syn_ratio_raises_score(self):
        ta = make_analyzer()
        # All SYN, no completion — classic SYN scan
        for _ in range(30):
            ta.analyze_packet("10.0.0.99", dst_port=22, is_syn=True)
        score = ta.threat_level
        assert score > 0.5, f"Expected elevated score for SYN scan, got {score}"

    def test_should_trigger_mutation_on_pure_syn_scan(self):
        ta = make_analyzer(threshold=0.5)
        for _ in range(50):
            ta.analyze_packet("10.0.0.99", dst_port=22, is_syn=True)
        assert ta.should_trigger_mutation(ta.threat_level)


class TestPortSweep:
    def test_many_distinct_ports_raises_score(self):
        ta = make_analyzer()
        # Scan 30 distinct ports from one source
        for port in range(1, 31):
            ta.analyze_packet("10.0.0.50", dst_port=port, is_syn=False)
        score = ta.threat_level
        assert score > 0.4, f"Expected elevated score for port sweep, got {score}"

    def test_combined_syn_and_port_sweep_triggers_mutation(self):
        ta = make_analyzer(threshold=0.75)
        for port in range(1, 40):
            ta.analyze_packet("10.0.0.77", dst_port=port, is_syn=True)
        assert ta.should_trigger_mutation(ta.threat_level), \
            f"Expected mutation trigger, score was {ta.threat_level}"


class TestScoreBoundary:
    def test_score_never_exceeds_one(self):
        ta = make_analyzer()
        for _ in range(200):
            for port in range(1, 30):
                s = ta.analyze_packet("10.0.0.1", dst_port=port, is_syn=True)
                assert s <= 1.0

    def test_score_never_below_zero(self):
        ta = make_analyzer()
        s = ta.analyze_packet("10.0.0.2", dst_port=80, is_syn=False)
        assert s >= 0.0


class TestStateManagement:
    def test_clear_all_resets_threat_level(self):
        ta = make_analyzer()
        for port in range(1, 30):
            ta.analyze_packet("10.0.0.3", dst_port=port, is_syn=True)
        assert ta.threat_level > 0
        ta.clear_all()
        assert ta.threat_level == 0.0

    def test_clear_all_removes_all_sources(self):
        ta = make_analyzer()
        ta.analyze_packet("10.0.0.4", dst_port=80, is_syn=False)
        ta.analyze_packet("10.0.0.5", dst_port=22, is_syn=True)
        ta.clear_all()
        assert ta.get_stats() == {}

    def test_reset_source_removes_only_that_source(self):
        ta = make_analyzer()
        ta.analyze_packet("10.0.0.10", dst_port=80, is_syn=True)
        ta.analyze_packet("10.0.0.11", dst_port=80, is_syn=True)
        ta.reset_source("10.0.0.10")
        stats = ta.get_stats()
        assert "10.0.0.10" not in stats
        assert "10.0.0.11" in stats


class TestThreshold:
    def test_should_trigger_false_below_threshold(self):
        ta = make_analyzer(threshold=0.9)
        assert not ta.should_trigger_mutation(0.5)
        assert not ta.should_trigger_mutation(0.89)

    def test_should_trigger_true_at_threshold(self):
        ta = make_analyzer(threshold=0.75)
        assert ta.should_trigger_mutation(0.75)
        assert ta.should_trigger_mutation(1.0)


class TestInvalidConfig:
    def test_invalid_threshold_raises(self):
        with pytest.raises(ValueError):
            ThreatAnalyzer(scan_threshold=0.0)

    def test_threshold_above_one_raises(self):
        with pytest.raises(ValueError):
            ThreatAnalyzer(scan_threshold=1.5)
