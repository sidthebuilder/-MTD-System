import os


# ---------------------------------------------------------------------------
# OpenFlow
# ---------------------------------------------------------------------------
OFP_VERSION = 0x04  # OpenFlow 1.3

# ---------------------------------------------------------------------------
# MTD Timing
# ---------------------------------------------------------------------------

# How long the mutation loop waits by default (seconds).
# The temporal chaos engine overrides this with a dynamic interval.
MTD_DEFAULT_INTERVAL = 30

# Minimum seconds between two mutations, regardless of threat triggers.
# Prevents a flood of triggers from hammering the network.
MUTATION_COOLDOWN_SECONDS = 5

# Seconds to keep the previous IP/port mapping alive after a mutation.
# This gives existing TCP sessions time to finish without being hard-killed.
# Set to 0 to disable graceful migration (mutations become instant).
MIGRATION_GRACE_PERIOD = 10

# ---------------------------------------------------------------------------
# Virtual IP Pool
# ---------------------------------------------------------------------------

# The pool of virtual IPs the system can assign to real hosts.
# Must be larger than the number of real hosts you're protecting.
VIRTUAL_IP_POOL = [
    "10.0.0.9",  "10.0.0.10", "10.0.0.11", "10.0.0.12",
    "10.0.0.13", "10.0.0.14", "10.0.0.15", "10.0.0.16",
    "10.0.0.17", "10.0.0.18", "10.0.0.19", "10.0.0.20",
    "10.0.0.21", "10.0.0.22", "10.0.0.23", "10.0.0.24",
    "10.0.0.25", "10.0.0.26", "10.0.0.27", "10.0.0.28",
    "10.0.0.29", "10.0.0.30", "10.0.0.31", "10.0.0.32",
    "10.0.0.33", "10.0.0.34", "10.0.0.35", "10.0.0.36",
]

# The real (internal) IPs of the hosts you want to protect.
# Virtual IPs will be randomly assigned to these on each mutation.
REAL_HOST_IPS = [
    "10.0.0.1",
    "10.0.0.2",
    "10.0.0.3",
    "10.0.0.4",
    "10.0.0.5",
    "10.0.0.6",
    "10.0.0.7",
    "10.0.0.8",
]

# ---------------------------------------------------------------------------
# Port Hopping
# ---------------------------------------------------------------------------

# The real (internal) service ports running on your hosts.
PROTECTED_PORTS = [80, 22]

# The range of ephemeral ports available for virtual port assignment.
VIRTUAL_PORT_RANGE = range(10000, 20000)

# ---------------------------------------------------------------------------
# Threat Detection
# ---------------------------------------------------------------------------

# A source IP with a threat score at or above this threshold will trigger
# an immediate mutation (overrides the timer).
THREAT_SCORE_THRESHOLD = 0.75

# How many seconds of traffic history the threat analyzer keeps per source.
THREAT_ANALYSIS_WINDOW_SECONDS = 10

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")

# ---------------------------------------------------------------------------
# Startup validation
# ---------------------------------------------------------------------------

def validate():
    """
    Call this at startup to catch obvious config mistakes early.
    Raises ValueError if the config is invalid.
    """
    if len(VIRTUAL_IP_POOL) < len(REAL_HOST_IPS):
        raise ValueError(
            f"Virtual IP pool ({len(VIRTUAL_IP_POOL)}) is smaller than "
            f"the number of real hosts ({len(REAL_HOST_IPS)}). "
            "Add more virtual IPs to VIRTUAL_IP_POOL."
        )
    if MIGRATION_GRACE_PERIOD < 0:
        raise ValueError("MIGRATION_GRACE_PERIOD cannot be negative.")
    if not (0.0 < THREAT_SCORE_THRESHOLD <= 1.0):
        raise ValueError("THREAT_SCORE_THRESHOLD must be between 0 and 1.")
    if MUTATION_COOLDOWN_SECONDS < 0:
        raise ValueError("MUTATION_COOLDOWN_SECONDS cannot be negative.")
