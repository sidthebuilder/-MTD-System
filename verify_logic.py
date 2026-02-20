"""
Standalone sanity check for the three MTD defense layers.

This script imports and exercises the logic and AI modules directly,
without needing a running Ryu controller or Mininet network.
Use it to confirm the core math works before spinning up the full system.

Run from the project root:
    python verify_logic.py
"""

import sys
import os
import logging

# Make 'src' and the project root importable without installing the package
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

logging.basicConfig(level="WARNING")  # suppress debug noise during verification

from src.logic.mtd_engine import MTDEngine
from src.logic.port_shifter import PortShifter
from src.ai.temporal_chaos import TemporalChaosEngine
from src.ai.threat_analyzer import ThreatAnalyzer
from config import settings


def section(title: str) -> None:
    print(f"\n{'='*60}")
    print(f"  {title}")
    print('='*60)


def check(label: str, condition: bool) -> None:
    status = "  PASS" if condition else "  FAIL"
    print(f"    {status}  {label}")
    if not condition:
        sys.exit(1)


def main():
    print("\nMTD System — Layer Verification\n")

    # ------------------------------------------------------------------
    # Layer 1: IP Mutation (Space)
    # ------------------------------------------------------------------
    section("Layer 1: IP Mutation (Space)")

    real_ips = settings.REAL_HOST_IPS[:4]   # use first 4 for brevity
    engine = MTDEngine(real_ips, settings.VIRTUAL_IP_POOL, grace_period=5.0)

    print(f"\n  Initial mappings:")
    initial = engine.get_current_mappings()
    for rip, vip in initial.items():
        print(f"    {rip}  ->  {vip}")

    check("All real IPs assigned a virtual IP",
          all(engine.get_virtual_ip(rip) is not None for rip in real_ips))
    check("Round-trip resolution works",
          all(engine.get_real_ip(engine.get_virtual_ip(rip)) == rip for rip in real_ips))

    engine.shuffle_mappings()
    after = engine.get_current_mappings()
    print(f"\n  After mutation:")
    for rip, vip in after.items():
        print(f"    {rip}  ->  {vip}")

    check("All IPs still valid after mutation",
          all(engine.get_virtual_ip(rip) is not None for rip in real_ips))

    # ------------------------------------------------------------------
    # Layer 2: Port Rotation (State)
    # ------------------------------------------------------------------
    section("Layer 2: Port Rotation (State)")

    shifter = PortShifter(
        real_ports=settings.PROTECTED_PORTS,
        virtual_port_range=range(10000, 10020),
        grace_period=5.0,
    )

    print(f"\n  Initial port mappings:")
    for rp, vp in shifter.get_current_mappings().items():
        print(f"    port {rp}  ->  virtual port {vp}")

    check("All protected ports have a virtual port",
          all(shifter.get_virtual_port(p) is not None for p in settings.PROTECTED_PORTS))
    check("Port round-trip works",
          all(shifter.get_real_port(shifter.get_virtual_port(p)) == p
              for p in settings.PROTECTED_PORTS))

    shifter.shuffle_ports()
    print(f"\n  After mutation:")
    for rp, vp in shifter.get_current_mappings().items():
        print(f"    port {rp}  ->  virtual port {vp}")

    # ------------------------------------------------------------------
    # Layer 3: Temporal Chaos (Time)
    # ------------------------------------------------------------------
    section("Layer 3: Temporal Chaos (Time)")
    chaos = TemporalChaosEngine(min_interval=10.0, max_interval=50.0)

    print(f"\n  Next 8 mutation intervals (Logistic Map, r=3.99):")
    intervals = [chaos.get_next_interval() for _ in range(8)]
    for i, secs in enumerate(intervals, 1):
        print(f"    [{i}] {secs:.3f}s")

    check("All intervals within [10, 50] seconds",
          all(10.0 <= s <= 50.0 for s in intervals))
    check("Intervals are varied (not a flat line)",
          len(set(round(s, 1) for s in intervals)) > 4)

    # ------------------------------------------------------------------
    # Threat Analyzer (AI Detection)
    # ------------------------------------------------------------------
    section("Threat Analyzer: Statistical Flow Analysis")

    ta = ThreatAnalyzer(scan_threshold=0.75, window_seconds=10.0)

    # Simulate a normal request
    normal_score = ta.analyze_packet("10.0.0.1", dst_port=80, is_syn=False)
    print(f"\n  Normal HTTP packet score:  {normal_score:.4f}")
    check("Normal traffic score is below threshold", normal_score < ta.scan_threshold)

    # Simulate a port scan from another host
    for port in range(1, 35):
        scan_score = ta.analyze_packet("10.0.0.99", dst_port=port, is_syn=True)
    print(f"  Port scan score (35 SYN):  {scan_score:.4f}")
    check("Port scan detected above threshold",
          ta.should_trigger_mutation(scan_score))

    # ------------------------------------------------------------------
    # Config validation
    # ------------------------------------------------------------------
    section("Config Validation")
    try:
        settings.validate()
        check("settings.validate() passes", True)
    except ValueError as e:
        print(f"    FAIL  Config error: {e}")
        sys.exit(1)

    print(f"\n{'='*60}")
    print("  ALL CHECKS PASSED — System is functional.")
    print(f"{'='*60}\n")


if __name__ == "__main__":
    main()
