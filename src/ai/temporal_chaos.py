import os
import logging
from typing import Optional

logger = logging.getLogger(__name__)


class TemporalChaosEngine:
    """
    Generates unpredictable mutation intervals using the Logistic Map.

    The Logistic Map is a classic example of deterministic chaos:
        x[n+1] = r * x[n] * (1 - x[n])

    With r near 4.0, the system is in full chaos — the sequence is sensitive
    to initial conditions and looks random, but is deterministic given the seed.

    We seed from OS entropy (os.urandom) so that every startup produces a
    different sequence. This makes timing attacks impractical because an
    attacker can't reconstruct the sequence without knowing the seed.

    The interval output is mapped from the 0–1 chaos range to a practical
    window of seconds (default: 10–50 seconds).
    """

    # r must be in (3.57, 4.0] for the map to be in the chaotic regime.
    # 3.99 gives strong chaos without the fixed-point attractors near 4.0.
    CHAOS_R = 3.99

    def __init__(self, min_interval: float = 10.0, max_interval: float = 50.0):
        if min_interval <= 0:
            raise ValueError("min_interval must be positive.")
        if max_interval <= min_interval:
            raise ValueError("max_interval must be greater than min_interval.")

        self.min_interval = min_interval
        self.max_interval = max_interval

        # Seed the initial state from OS entropy so each run is unique
        self.x = self._random_seed()
        logger.debug("Chaos engine initialized with seed x=%.6f", self.x)

    def get_next_interval(self) -> float:
        """
        Advance the chaos map by one step and return the next interval in seconds.
        """
        self.x = self.CHAOS_R * self.x * (1 - self.x)

        # The logistic map can converge to 0 or 1 in edge cases (e.g., if x
        # starts exactly at 0 or 1, or drifts there due to floating-point
        # accumulation). We detect this and perturb slightly rather than
        # jumping to random.random(), which would break the chaotic sequence.
        if self.x < 0.001:
            self.x += 0.013  # nudge into active range
        elif self.x > 0.999:
            self.x -= 0.013

        # Map chaos value (0, 1) linearly to [min_interval, max_interval]
        interval = self.min_interval + self.x * (self.max_interval - self.min_interval)

        logger.debug("Next mutation in %.2fs (chaos x=%.4f)", interval, self.x)
        return interval

    def reset(self, seed: Optional[float] = None) -> None:
        """
        Reset the chaos sequence. Pass a seed (0 < seed < 1) for reproducibility,
        or None to reseed from OS entropy (default, used in production).
        """
        if seed is not None:
            if not (0.0 < seed < 1.0):
                raise ValueError("seed must be strictly between 0 and 1.")
            self.x = seed
        else:
            self.x = self._random_seed()

    @staticmethod
    def _random_seed() -> float:
        """Generate a seed in (0, 1) using OS entropy."""
        # Read 8 bytes of OS entropy and convert to a float in (0, 1)
        raw = int.from_bytes(os.urandom(8), byteorder="big")
        value = raw / (2 ** 64)
        # Clamp away from the fixed points 0 and 1
        return max(0.001, min(0.999, value))
