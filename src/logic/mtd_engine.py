import os
import random
import threading
import time
import logging
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)


class MTDEngine:
    """
    Manages the Virtual IP (VIP) ↔ Real IP (RIP) mapping for Moving Target Defense.

    On each mutation, every real host is assigned a new virtual IP drawn at
    random from the pool. The SDN controller rewrites packet headers so that
    the outside world only ever sees virtual IPs.

    Thread safety: all public methods acquire a lock before touching mappings.

    Graceful migration: the previous mapping is kept alive for `grace_period`
    seconds after each mutation. This prevents dropping established TCP sessions
    mid-transfer. During the grace period, both old and new virtual IPs resolve
    to their real hosts.
    """

    def __init__(
        self,
        real_ips: List[str],
        virtual_ip_pool: List[str],
        grace_period: float = 10.0,
    ):
        if len(virtual_ip_pool) < len(real_ips):
            raise ValueError(
                f"Virtual IP pool ({len(virtual_ip_pool)} IPs) is too small "
                f"to cover all real hosts ({len(real_ips)} hosts). "
                "Add more addresses to VIRTUAL_IP_POOL in config/settings.py."
            )

        self.real_ips = list(real_ips)
        self.virtual_ip_pool = list(virtual_ip_pool)
        self.grace_period = grace_period

        self._lock = threading.RLock()

        # Active mapping: real → virtual and virtual → real
        self._r2v: Dict[str, str] = {}
        self._v2r: Dict[str, str] = {}

        # Previous mapping kept alive during the grace period
        # Format: {virtual_ip: (real_ip, expiry_timestamp)}
        self._grace_v2r: Dict[str, Tuple[str, float]] = {}

        # Do the initial assignment
        self._do_shuffle()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def shuffle_mappings(self) -> None:
        """Assign a new set of virtual IPs to all real hosts."""
        with self._lock:
            self._do_shuffle()

    def get_virtual_ip(self, real_ip: str) -> Optional[str]:
        """Return the current virtual IP for a real IP, or None."""
        with self._lock:
            return self._r2v.get(real_ip)

    def get_real_ip(self, virtual_ip: str) -> Optional[str]:
        """
        Return the real IP for a virtual IP.
        Checks the active mapping first, then the grace-period buffer.
        """
        with self._lock:
            real = self._v2r.get(virtual_ip)
            if real is not None:
                return real
            # Check grace-period entries that are still within their window
            entry = self._grace_v2r.get(virtual_ip)
            if entry:
                real_ip, expires_at = entry
                if time.monotonic() < expires_at:
                    return real_ip
                # Entry has expired — remove it to keep the dict tidy
                del self._grace_v2r[virtual_ip]
            return None

    def is_real_ip(self, ip: str) -> bool:
        with self._lock:
            return ip in self._r2v

    def is_virtual_ip(self, ip: str) -> bool:
        """True if this IP is a currently active virtual address."""
        with self._lock:
            return ip in self._v2r

    def get_current_mappings(self) -> Dict[str, str]:
        """Return a snapshot of the current real → virtual mapping."""
        with self._lock:
            return dict(self._r2v)

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _do_shuffle(self) -> None:
        """
        Core shuffle logic. Must be called with _lock already held (or from
        __init__ before other threads exist).
        """
        # Seed from OS entropy so each shuffle is genuinely unpredictable
        random.seed(os.urandom(16))

        available = self.virtual_ip_pool.copy()
        random.shuffle(available)

        new_r2v: Dict[str, str] = {}
        new_v2r: Dict[str, str] = {}
        for real_ip, virtual_ip in zip(self.real_ips, available):
            new_r2v[real_ip] = virtual_ip
            new_v2r[virtual_ip] = real_ip

        # Park the current virtual→real mapping in the grace buffer
        # so active connections aren't immediately broken.
        now = time.monotonic()
        if self._v2r and self.grace_period > 0:
            expires_at = now + self.grace_period
            for virtual_ip, real_ip in self._v2r.items():
                # Don't overwrite a grace entry that's already there and
                # still valid — keep whichever expires later.
                existing = self._grace_v2r.get(virtual_ip)
                if not existing or existing[1] < expires_at:
                    self._grace_v2r[virtual_ip] = (real_ip, expires_at)

        # Prune any grace entries that have already expired. Without this,
        # _grace_v2r would grow without bound in a long-running deployment.
        expired = [vip for vip, (_, exp) in self._grace_v2r.items() if exp <= now]
        for vip in expired:
            del self._grace_v2r[vip]

        self._r2v = new_r2v
        self._v2r = new_v2r

        logger.info("IP mapping rotated. New assignments: %s", new_r2v)
