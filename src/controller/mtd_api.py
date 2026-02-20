"""
MTD REST API — Ryu WSGI endpoints for control and observability.

Endpoints:
  GET  /mtd/status       — Health check, current IP/port mappings, metrics
  GET  /mtd/stats        — Per-source threat statistics from the flow analyzer
  POST /mtd/mutate       — Trigger an immediate manual mutation
  GET  /mtd/config       — Read runtime-configurable parameters
  POST /mtd/config       — Update runtime parameters (threshold, cooldown)

Rate limiting:
  POST /mtd/mutate enforces a per-caller IP rate limit of MAX_MANUAL_MUTATIONS_PER_MIN
  requests per minute regardless of the mutation cooldown. This prevents a
  single API client from hammering the endpoint even if cooldown is set to 0.
  Without authentication, this is a best-effort defence — it prevents accidental
  loops and casual abuse but not a determined local attacker.
"""

import json
import time
import logging
from collections import defaultdict, deque

from ryu.app.wsgi import ControllerBase, route
from webob import Request, Response

logger = logging.getLogger(__name__)

MTD_INSTANCE_NAME = "mtd_controller_instance"

# Max manual mutation calls from a single caller IP per 60-second window
MAX_MANUAL_MUTATIONS_PER_MIN = 10


def _json_response(body: dict, status: int = 200) -> Response:
    return Response(
        status=status,
        content_type="application/json",
        body=json.dumps(body, indent=2).encode("utf-8"),
    )


def _error(message: str, status: int = 400) -> Response:
    return _json_response({"error": message}, status=status)


class _RateLimiter:
    """
    Simple token-bucket-style per-IP rate limiter using a sliding window.
    Thread-safe via a per-caller deque of request timestamps.
    """

    def __init__(self, max_calls: int, window_seconds: float = 60.0):
        self._max = max_calls
        self._window = window_seconds
        self._calls: dict = defaultdict(deque)  # caller_ip → deque of timestamps

    def is_allowed(self, caller_ip: str) -> bool:
        """Return True if caller_ip is within quota, False if rate-limited."""
        now = time.monotonic()
        cutoff = now - self._window
        q = self._calls[caller_ip]
        # Prune old entries outside the window
        while q and q[0] < cutoff:
            q.popleft()
        if len(q) >= self._max:
            return False
        q.append(now)
        return True


# Module-level rate limiter shared across all API requests
_mutate_limiter = _RateLimiter(max_calls=MAX_MANUAL_MUTATIONS_PER_MIN)


class MTDAPIController(ControllerBase):
    """
    REST API controller wired into Ryu's WSGI server.
    All methods access the live MTDController instance via self._ctrl.
    """

    def __init__(self, req, link, data, **config):
        super().__init__(req, link, data, **config)
        self._ctrl = data[MTD_INSTANCE_NAME]

    # ------------------------------------------------------------------
    # GET /mtd/status
    # ------------------------------------------------------------------

    @route("mtd_status", "/mtd/status", methods=["GET"])
    def get_status(self, req: Request, **kwargs) -> Response:
        """System health, current IP/port mappings, and metrics."""
        ctrl = self._ctrl
        metrics = ctrl.metrics

        mutation_history = [
            {
                "timestamp": e.timestamp,
                "reason": e.reason,
                "mutation_id": e.mutation_id,
            }
            for e in list(metrics.mutation_history)
        ]

        body = {
            "status": "active",
            # uptime since controller start, NOT since last mutation
            "uptime_seconds": round(time.time() - ctrl._start_time, 1),
            "switches_connected": len(ctrl.datapaths),
            "ip_mappings": ctrl.mtd_engine.get_current_mappings(),
            "port_mappings": {
                str(k): v
                for k, v in ctrl.port_shifter.get_current_mappings().items()
            },
            "metrics": {
                "packets_in": metrics.packets_in,
                "mutations_total": metrics.mutations_total,
                "threat_triggers": metrics.threat_triggers,
                "timer_triggers": metrics.timer_triggers,
                "current_threat_level": round(ctrl.threat_analyzer.threat_level, 4),
            },
            "recent_mutations": mutation_history[-10:],
        }
        return _json_response(body)

    # ------------------------------------------------------------------
    # GET /mtd/stats
    # ------------------------------------------------------------------

    @route("mtd_stats", "/mtd/stats", methods=["GET"])
    def get_stats(self, req: Request, **kwargs) -> Response:
        """Per-source IP threat statistics from the flow analyzer."""
        raw = self._ctrl.threat_analyzer.get_stats()
        body = {
            "sources": {
                ip: {
                    "packet_count": s["packet_count"],
                    "syn_ratio": round(s["syn_ratio"], 3),
                    "unique_ports": s["unique_ports"],
                    "rate_per_second": round(s["rate_per_second"], 2),
                }
                for ip, s in raw.items()
            }
        }
        return _json_response(body)

    # ------------------------------------------------------------------
    # POST /mtd/mutate
    # ------------------------------------------------------------------

    @route("mtd_mutate", "/mtd/mutate", methods=["POST"])
    def trigger_mutation(self, req: Request, **kwargs) -> Response:
        """
        Trigger an immediate manual mutation.

        Optional JSON body:
          { "reason": "manual-operator" }

        Returns:
          200  — mutation ran successfully
          429  — blocked by per-IP rate limit or mutation cooldown
        """
        # Per-caller-IP rate limit — first line of defence
        caller_ip = req.remote_addr or "unknown"
        if not _mutate_limiter.is_allowed(caller_ip):
            logger.warning("POST /mtd/mutate rate-limited for caller %s.", caller_ip)
            return _json_response(
                {
                    "result": "rate_limited",
                    "reason": f"Max {MAX_MANUAL_MUTATIONS_PER_MIN} calls/min exceeded.",
                },
                status=429,
            )

        reason = "manual"
        if req.body:
            try:
                payload = json.loads(req.body)
                reason = str(payload.get("reason", "manual"))[:64]
            except (json.JSONDecodeError, ValueError):
                return _error("Invalid JSON body.")

        ran = self._ctrl.trigger_mutation(reason=reason)
        if ran:
            return _json_response({
                "result": "mutation_triggered",
                "reason": reason,
                "new_ip_mappings": self._ctrl.mtd_engine.get_current_mappings(),
            })
        else:
            return _json_response(
                {"result": "suppressed", "reason": "cooldown_active"},
                status=429,
            )

    # ------------------------------------------------------------------
    # GET /mtd/config
    # ------------------------------------------------------------------

    @route("mtd_config_get", "/mtd/config", methods=["GET"])
    def get_config(self, req: Request, **kwargs) -> Response:
        """Return the current runtime-configurable parameters."""
        ctrl = self._ctrl
        body = {
            "threat_score_threshold": ctrl.threat_analyzer.scan_threshold,
            "mutation_cooldown_seconds": ctrl._mutation_cooldown,
            "grace_period_seconds": ctrl.mtd_engine.grace_period,
            "analysis_window_seconds": ctrl.threat_analyzer.window_seconds,
        }
        return _json_response(body)

    # ------------------------------------------------------------------
    # POST /mtd/config
    # ------------------------------------------------------------------

    @route("mtd_config_post", "/mtd/config", methods=["POST"])
    def update_config(self, req: Request, **kwargs) -> Response:
        """
        Update runtime parameters without restarting the controller.

        Accepted JSON fields (all optional):
          threshold  (float, 0 < x <= 1) — threat score that triggers mutation
          cooldown   (float, >= 0)        — minimum seconds between mutations
        """
        if not req.body:
            return _error("Request body is required.")

        try:
            payload = json.loads(req.body)
        except (json.JSONDecodeError, ValueError):
            return _error("Invalid JSON body.")

        updated = {}
        ctrl = self._ctrl

        if "threshold" in payload:
            val = payload["threshold"]
            if not isinstance(val, (int, float)) or not (0.0 < val <= 1.0):
                return _error("'threshold' must be a float between 0 (exclusive) and 1.")
            ctrl.threat_analyzer.scan_threshold = float(val)
            updated["threat_score_threshold"] = float(val)

        if "cooldown" in payload:
            val = payload["cooldown"]
            if not isinstance(val, (int, float)) or val < 0:
                return _error("'cooldown' must be a non-negative number.")
            ctrl._mutation_cooldown = float(val)  # controller reads this field directly
            updated["mutation_cooldown_seconds"] = float(val)

        if not updated:
            return _error(
                "No recognised fields in request body. Accepted: 'threshold', 'cooldown'."
            )

        logger.info("Runtime config updated via API: %s", updated)
        return _json_response({"result": "updated", "changes": updated})
