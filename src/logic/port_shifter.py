"""
Port Shifter — virtual port rotation for Moving Target Defense.

Maps each protected service port to a randomly chosen virtual port.
The SDN controller rewrites destination ports on ingress packets
(virtual → real) and source ports on egress packets (real → virtual),
hiding which ports are actually open on the protected hosts.

Thread safety  : all reads and writes use a per-instance RLock.
Graceful migration : the previous virtual→real port mapping stays alive
                     for `grace_period` seconds after each shuffle so
                     in-flight TCP connections aren't abruptly killed.
RNG isolation  : each PortShifter uses its own random.Random() instance
                 seeded from OS entropy on every shuffle. This avoids
                 polluting or being polluted by the global random state
                 (notably MTDEngine.shuffle_mappings uses the same module).
"""

import os
import random
import threading
import time
import logging
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)


class PortShifter:
    """
    Maps each protected real port to a randomly-chosen virtual port.

    Parameters
    ----------
    real_ports         : list of real service ports to protect (e.g. [22, 80])
    virtual_port_range : range of candidate virtual ports (e.g. range(10000, 11000))
    grace_period       : seconds to keep old virtual→real mapping after a shuffle
    """

    def __init__(
        self,
        real_ports: List[int],
        virtual_port_range: range,
        grace_period: float = 10.0,
    ):
        if len(real_ports) > len(virtual_port_range):
            raise ValueError(
                f"Virtual port range ({len(virtual_port_range)} ports) is "
                f"smaller than the number of protected ports ({len(real_ports)}). "
                "Widen VIRTUAL_PORT_RANGE in config/settings.py."
            )

        self.real_ports = list(real_ports)
        self.virtual_port_pool = list(virtual_port_range)
        self.grace_period = grace_period

        self._lock = threading.RLock()

        # Active mappings
        self._r2v: Dict[int, int] = {}   # real port → virtual port
        self._v2r: Dict[int, int] = {}   # virtual port → real port

        # Grace-period buffer: virtual_port → (real_port, expiry_timestamp)
        self._grace_v2r: Dict[int, Tuple[int, float]] = {}

        # Isolated RNG — seeded fresh from OS entropy on every shuffle.
        # Using a local instance means we never interfere with global random
        # state and aren't affected by seeds set elsewhere (e.g. MTDEngine).
        self._rng = random.Random()

        self._do_shuffle()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def shuffle_ports(self) -> None:
        """Assign new random virtual ports to all protected real ports."""
        with self._lock:
            self._do_shuffle()

    def get_virtual_port(self, real_port: int) -> Optional[int]:
        """Return the current virtual port for a real port, or None."""
        with self._lock:
            return self._r2v.get(real_port)

    def get_real_port(self, virtual_port: int) -> Optional[int]:
        """
        Return the real port for a virtual port.
        Checks the active mapping first, then the grace-period buffer.
        """
        with self._lock:
            real = self._v2r.get(virtual_port)
            if real is not None:
                return real
            entry = self._grace_v2r.get(virtual_port)
            if entry:
                real_port, expires_at = entry
                if time.monotonic() < expires_at:
                    return real_port
                del self._grace_v2r[virtual_port]
            return None

    def is_virtual_port(self, port: int) -> bool:
        """True if this port is a currently active virtual port."""
        with self._lock:
            return port in self._v2r

    def get_current_mappings(self) -> Dict[int, int]:
        """Return a snapshot of the current real → virtual port mapping."""
        with self._lock:
            return dict(self._r2v)

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _do_shuffle(self) -> None:
        """
        Core shuffle. Must be called while holding _lock (or from __init__
        before other threads exist).

        Seeds the local RNG from OS entropy so each rotation is genuinely
        unpredictable and independent of the IP mutation shuffle.
        """
        # Fresh OS-entropy seed for this shuffle only
        self._rng.seed(os.urandom(16))

        available = self.virtual_port_pool.copy()
        self._rng.shuffle(available)

        new_r2v: Dict[int, int] = {}
        new_v2r: Dict[int, int] = {}
        for real_port in self.real_ports:
            virtual_port = available.pop()
            new_r2v[real_port] = virtual_port
            new_v2r[virtual_port] = real_port

        # Move current active mapping into grace buffer so in-flight
        # TCP sessions can still resolve their established virtual port.
        now = time.monotonic()
        if self._v2r and self.grace_period > 0:
            expires_at = now + self.grace_period
            for v_port, r_port in self._v2r.items():
                existing = self._grace_v2r.get(v_port)
                if not existing or existing[1] < expires_at:
                    self._grace_v2r[v_port] = (r_port, expires_at)

        # Prune any grace entries that have already expired. This keeps
        # _grace_v2r bounded in long-running deployments rather than
        # accumulating stale entries indefinitely.
        expired = [v for v, (_, exp) in self._grace_v2r.items() if exp <= now]
        for v in expired:
            del self._grace_v2r[v]

        self._r2v = new_r2v
        self._v2r = new_v2r

        logger.info("Port mapping rotated. New assignments: %s", new_r2v)
