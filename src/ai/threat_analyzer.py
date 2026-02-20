"""
Flow Statistics Analyzer — statistical network threat detection.

This is NOT machine learning. It is a set of statistical heuristics derived
from well-documented network reconnaissance patterns:

  - High SYN ratio: port scanners that never complete the three-way handshake
    (e.g., nmap -sS sends SYN, never ACK).
  - High port entropy: sweeping across many distinct destination ports from one
    source address.
  - High packet rate: rapid probing that exceeds typical user traffic.

Score formula per source:
    score = (syn_ratio × 0.4) + (port_norm × 0.4) + (rate_norm × 0.2)

All components are normalized to [0, 1] before weighting.

threat_level on the analyzer object always reflects the max score across ALL
active source records — not just the last one analyzed.
"""

import collections
import logging
import time
from typing import Dict, Optional

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Per-source traffic record
# ---------------------------------------------------------------------------

class _SourceRecord:
    """
    Tracks recent packet metadata for a single source IP within a sliding
    time window. Old entries are pruned on each update to keep memory bounded.
    """

    def __init__(self, window_seconds: float):
        self.window = window_seconds
        # Each entry: {"ts": float, "dst_port": int, "is_syn": bool}
        self._packets: collections.deque = collections.deque()

    def record_packet(self, dst_port: int, is_syn: bool) -> None:
        now = time.monotonic()
        self._packets.append({"ts": now, "dst_port": dst_port, "is_syn": is_syn})
        self._prune(now)

    def stats(self) -> dict:
        """
        Return computed stats over the current window:
          packet_count   — total packets in window
          syn_ratio      — fraction of packets with SYN flag set
          unique_ports   — number of distinct destination ports seen
          rate_per_second — packets / elapsed window time
        """
        now = time.monotonic()
        self._prune(now)

        pkts = list(self._packets)
        count = len(pkts)
        if count == 0:
            return {
                "packet_count": 0,
                "syn_ratio": 0.0,
                "unique_ports": 0,
                "rate_per_second": 0.0,
            }

        syn_count = sum(1 for p in pkts if p["is_syn"])
        unique_ports = len(set(p["dst_port"] for p in pkts))

        oldest = pkts[0]["ts"]
        elapsed = max(now - oldest, 0.001)  # avoid division by zero
        rate = count / elapsed

        return {
            "packet_count": count,
            "syn_ratio": syn_count / count,
            "unique_ports": unique_ports,
            "rate_per_second": rate,
        }

    def is_empty(self) -> bool:
        """True if no packets remain inside the current window."""
        now = time.monotonic()
        self._prune(now)
        return len(self._packets) == 0

    def _prune(self, now: float) -> None:
        cutoff = now - self.window
        while self._packets and self._packets[0]["ts"] < cutoff:
            self._packets.popleft()


# ---------------------------------------------------------------------------
# Main analyzer
# ---------------------------------------------------------------------------

class ThreatAnalyzer:
    """
    Analyzes per-source traffic statistics to produce a [0, 1] threat score.

    Key design properties
    ---------------------
    - threat_level always reflects the maximum score across ALL active sources,
      not just the most recently analyzed one. This is correct behaviour in a
      live network where hundreds of sources may be active concurrently.
    - After clear_all() or reset_source(), threat_level is recomputed from
      whatever sources remain — it naturally falls to 0.0 once all records
      expire or are cleared.
    - Per-source records prune old packets automatically based on window_seconds,
      so memory usage is bounded even for long-running deployments.
    """

    # Rate above which the rate component is clamped to 1.0
    MAX_RATE_PPS = 20.0

    # Unique port count above which the port component is clamped to 1.0
    MAX_UNIQUE_PORTS = 25

    def __init__(
        self,
        scan_threshold: float = 0.75,
        window_seconds: float = 10.0,
    ):
        if not (0.0 < scan_threshold <= 1.0):
            raise ValueError(
                f"scan_threshold must be between 0 (exclusive) and 1 (inclusive), "
                f"got {scan_threshold!r}."
            )

        self.scan_threshold: float = scan_threshold
        self.window_seconds: float = window_seconds
        self.threat_level: float = 0.0  # max score across all active sources
        self._sources: Dict[str, _SourceRecord] = {}

    # ------------------------------------------------------------------
    # Primary interface
    # ------------------------------------------------------------------

    def analyze_packet(
        self,
        src_ip: str,
        dst_port: int,
        is_syn: bool = False,
    ) -> float:
        """
        Record one packet from src_ip and return its current threat score.

        Parameters
        ----------
        src_ip   : source IP address string
        dst_port : destination port number
        is_syn   : True if TCP SYN flag is set (or similar probe indicator)

        Returns
        -------
        float in [0.0, 1.0] — threat score for this source
        """
        record = self._sources.setdefault(
            src_ip, _SourceRecord(self.window_seconds)
        )
        record.record_packet(dst_port, is_syn)

        stats = record.stats()
        score = self._compute_score(stats)

        # Update the global threat level to always reflect the worst active source.
        # This is the correct view for the REST API and for the mutation trigger —
        # we want to know "is anyone currently scanning?" not "what did the last
        # packet do?".
        self._update_threat_level(score)

        if score >= self.scan_threshold:
            logger.warning(
                "High threat from %s — score=%.2f "
                "(syn_ratio=%.2f, unique_ports=%d, rate=%.1f pps)",
                src_ip, score,
                stats["syn_ratio"], stats["unique_ports"], stats["rate_per_second"],
            )
        else:
            logger.debug("Threat score for %s: %.2f", src_ip, score)

        return score

    def should_trigger_mutation(self, score: float) -> bool:
        """Return True if the score warrants an immediate MTD mutation."""
        return score >= self.scan_threshold

    # ------------------------------------------------------------------
    # State management
    # ------------------------------------------------------------------

    def reset_source(self, src_ip: str) -> None:
        """
        Clear accumulated data for one source (e.g., after identifying it as
        a trusted host). Recomputes threat_level from remaining sources.
        """
        self._sources.pop(src_ip, None)
        self._recompute_threat_level()

    def clear_all(self) -> None:
        """
        Clear all source records. Call after a mutation — the attacker's
        accumulated knowledge is now stale so we start with a clean slate.
        threat_level is reset to 0.0.
        """
        self._sources.clear()
        self.threat_level = 0.0

    def get_stats(self) -> Dict[str, dict]:
        """Return a snapshot of stats for all currently tracked sources."""
        return {ip: record.stats() for ip, record in self._sources.items()}

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _compute_score(self, stats: dict) -> float:
        """Compute a [0, 1] threat score from a pre-computed stats dict."""
        syn_component = stats["syn_ratio"]  # already in [0, 1]
        port_component = min(stats["unique_ports"] / self.MAX_UNIQUE_PORTS, 1.0)
        rate_component = min(stats["rate_per_second"] / self.MAX_RATE_PPS, 1.0)

        score = (syn_component * 0.4) + (port_component * 0.4) + (rate_component * 0.2)
        return round(min(score, 1.0), 4)

    def _update_threat_level(self, new_score: float) -> None:
        """
        Update threat_level to be the max of its current value and new_score.
        If the current threat_level was set by a source that has since expired,
        this could leave it inflated — call _recompute_threat_level() for an
        accurate picture (done on clear_all / reset_source).
        """
        if new_score > self.threat_level:
            self.threat_level = new_score

    def _recompute_threat_level(self) -> None:
        """
        Recompute threat_level as the actual maximum across all remaining
        active sources. Called whenever sources are removed so the level
        can decrease rather than staying permanently elevated.
        """
        if not self._sources:
            self.threat_level = 0.0
            return
        scores = [
            self._compute_score(record.stats())
            for record in self._sources.values()
        ]
        self.threat_level = max(scores) if scores else 0.0
