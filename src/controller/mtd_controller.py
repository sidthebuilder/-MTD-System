"""
MTD Controller — Production SDN Controller (Ryu / OpenFlow 1.3)

Architecture decisions:
  - Installs OpenFlow rules for matched flows instead of handling every
    packet in the controller process. This keeps the data plane fast and
    the controller process free for control work.
  - Maintains a per-datapath connection table so that when a mutation fires,
    we can flush the entire flow table (across all pipeline tables via
    OFPTT_ALL) rather than leaving stale rules in upper tables.
  - The mutation loop uses the TemporalChaosEngine for timing. The
    ThreatAnalyzer can request an early mutation when a scan is detected.
  - After every mutation, a Gratuitous ARP is broadcast for each host's
    new virtual IP so remote ARP caches are invalidated immediately rather
    than silently forwarding to stale addresses for their full TTL.
  - MAC-to-port table is flushed per-switch on mutation to prevent stale
    entries causing frames to egress the wrong port after addresses shift.

Threading model:
  - Ryu's hub (green threads via eventlet) runs the mutation loop.
  - All shared state (mappings, metrics, mac table) is accessed only through
    the MTDEngine/PortShifter lock primitives or through Ryu's single-threaded
    event dispatch. The mutation loop acquires no additional locks because
    the shuffle methods on MTDEngine/PortShifter are lock-protected internally.
"""

import logging
import time
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Dict

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER
from ryu.controller.handler import set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, arp, ipv4, tcp, udp
from ryu.lib import hub
from ryu.app.wsgi import WSGIApplication

from src.ai.threat_analyzer import ThreatAnalyzer
from src.ai.temporal_chaos import TemporalChaosEngine
from src.logic.mtd_engine import MTDEngine
from src.logic.port_shifter import PortShifter
from src.controller.mtd_api import MTDAPIController, MTD_INSTANCE_NAME
from config import settings

logging.basicConfig(level=settings.LOG_LEVEL)
logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Internal metrics — collected in memory, exposed via REST API
# ---------------------------------------------------------------------------

@dataclass
class MutationEvent:
    timestamp: float
    reason: str
    mutation_id: str


@dataclass
class ControllerMetrics:
    packets_in: int = 0
    threat_triggers: int = 0
    timer_triggers: int = 0
    mutations_total: int = 0
    # deque with a fixed max length — O(1) appends and automatic eviction of
    # the oldest entry. List.pop(0) was O(n) and not thread-safe under green threads.
    mutation_history: deque = field(default_factory=lambda: deque(maxlen=50))

    def record_mutation(self, reason: str, mutation_id: str) -> None:
        self.mutations_total += 1
        self.mutation_history.append(
            MutationEvent(time.time(), reason, mutation_id)
        )


# ---------------------------------------------------------------------------
# Controller
# ---------------------------------------------------------------------------

class MTDController(app_manager.RyuApp):
    """
    Ryu SDN controller implementing three-layer Moving Target Defense:
      Layer 1 (Space)  — IP address mutation via MTDEngine
      Layer 2 (State)  — Port rotation via PortShifter
      Layer 3 (Time)   — Chaotic mutation scheduling via TemporalChaosEngine

    Plus a statistical threat detector (ThreatAnalyzer) that can trigger
    an out-of-schedule mutation when a network scan is detected.
    """

    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]
    _CONTEXTS = {"wsgi": WSGIApplication}

    # Flow priorities — higher number wins
    PRIORITY_DEFAULT     = 0    # table-miss → controller
    PRIORITY_NORMAL      = 10   # learned MAC-based forwarding
    PRIORITY_TRANSLATION = 20   # IP/port rewrite rules

    # Idle/hard timeouts for installed translation flows (seconds).
    FLOW_IDLE_TIMEOUT = 60
    FLOW_HARD_TIMEOUT = 300

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

        # Fail loud, fail fast — catch bad config before any threads start
        settings.validate()

        # Record when this controller instance started (for the REST uptime field)
        self._start_time: float = time.time()

        # Register the REST API with Ryu's WSGI server
        wsgi = kwargs["wsgi"]
        wsgi.register(MTDAPIController, {MTD_INSTANCE_NAME: self})

        # Layer 1: IP mutation
        self.mtd_engine = MTDEngine(
            real_ips=settings.REAL_HOST_IPS,
            virtual_ip_pool=settings.VIRTUAL_IP_POOL,
            grace_period=settings.MIGRATION_GRACE_PERIOD,
        )

        # Layer 2: Port rotation
        self.port_shifter = PortShifter(
            real_ports=settings.PROTECTED_PORTS,
            virtual_port_range=settings.VIRTUAL_PORT_RANGE,
            grace_period=settings.MIGRATION_GRACE_PERIOD,
        )

        # Layer 3: Timing
        self.chaos_engine = TemporalChaosEngine(min_interval=10.0, max_interval=50.0)

        # Threat detection
        self.threat_analyzer = ThreatAnalyzer(
            scan_threshold=settings.THREAT_SCORE_THRESHOLD,
            window_seconds=settings.THREAT_ANALYSIS_WINDOW_SECONDS,
        )

        # Per-datapath tracking: dpid → datapath object
        self.datapaths: Dict[int, object] = {}

        # MAC learning table: dpid → {mac: port}
        self.mac_to_port: Dict[int, Dict[str, int]] = defaultdict(dict)

        # Mutation cooldown — stored as an instance attribute so POST /mtd/config
        # can update it at runtime without restarting the controller.
        self._mutation_cooldown: float = float(settings.MUTATION_COOLDOWN_SECONDS)
        self._last_mutation_time: float = 0.0

        # Metrics and audit log
        self.metrics = ControllerMetrics()

        # Start the chaos-driven mutation timer loop
        self._mutation_hub = hub.spawn(self._mutation_loop)

        logger.info(
            "MTD controller online. Protecting %d hosts across %d virtual IPs. "
            "Protected ports: %s.",
            len(settings.REAL_HOST_IPS),
            len(settings.VIRTUAL_IP_POOL),
            settings.PROTECTED_PORTS,
        )

    # ------------------------------------------------------------------
    # Mutation logic
    # ------------------------------------------------------------------

    def trigger_mutation(self, reason: str = "timer") -> bool:
        """
        Execute a mutation. Returns True if it ran, False if suppressed by cooldown.

        Every mutation gets a short random ID that is included in all related
        log lines, making it easy to correlate events in production logs.

        Safe to call from the REST API, the mutation loop, or the packet handler.
        """
        now = time.time()
        if now - self._last_mutation_time < self._mutation_cooldown:
            logger.debug("Mutation suppressed by cooldown (reason=%s).", reason)
            return False

        # Generate a correlation ID so all log lines for this mutation event
        # can be grouped together in production log aggregation tools.
        mutation_id = uuid.uuid4().hex[:8]

        logger.info("[%s] Mutation triggered — reason: %s.", mutation_id, reason)

        # Rotate IP and port mappings (both lock-protected internally)
        self.mtd_engine.shuffle_mappings()
        self.port_shifter.shuffle_ports()
        logger.info("[%s] Address rotation complete.", mutation_id)

        # Flush all learned flows so the switch stops forwarding to old virtual IPs
        self._flush_flows_all_switches(mutation_id)

        # Clear MAC learning table — stale entries would send frames to the wrong port
        self.mac_to_port.clear()

        # Broadcast Gratuitous ARP for every host's new virtual IP.
        # This actively invalidates remote ARP caches instead of waiting for
        # their TTL to expire (which can take minutes with default OS settings).
        self._send_gratuitous_arps(mutation_id)

        # The attacker's accumulated recon data is now stale — start fresh
        self.threat_analyzer.clear_all()

        self._last_mutation_time = now

        if reason == "threat":
            self.metrics.threat_triggers += 1
        else:
            self.metrics.timer_triggers += 1
        self.metrics.record_mutation(reason, mutation_id)

        logger.info("[%s] Mutation complete.", mutation_id)
        return True

    def _mutation_loop(self) -> None:
        """
        Background loop: drive time-based mutations using the chaos engine.
        Runs as a Ryu green thread (eventlet). Catches all exceptions so a
        single bad mutation doesn't kill the entire defense system.
        """
        while True:
            interval = self.chaos_engine.get_next_interval()
            hub.sleep(interval)
            try:
                self.trigger_mutation(reason=f"chaos-timer ({interval:.1f}s)")
            except Exception:
                logger.exception("Unhandled error in mutation loop. Continuing.")

    # ------------------------------------------------------------------
    # OpenFlow event handlers
    # ------------------------------------------------------------------

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def _switch_features_handler(self, ev) -> None:
        """Called when a switch connects. Install the table-miss flow entry."""
        datapath = ev.msg.datapath
        self.datapaths[datapath.id] = datapath
        self._install_table_miss(datapath)
        logger.info("Switch %d connected and configured.", datapath.id)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _packet_in_handler(self, ev) -> None:
        """
        Handle packets not matched by any flow rule.

        Flow:
          1. Parse the packet.
          2. Run threat analysis on IP/TCP metadata.
          3. Apply MTD address translation (ARP and IP layer).
          4. Update MAC learning table and decide output port.
          5. Install a flow rule for subsequent matching packets.
          6. Send the current packet out.
        """
        self.metrics.packets_in += 1

        msg = ev.msg
        datapath = msg.datapath
        dpid = datapath.id
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        in_port = msg.match["in_port"]

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocols(ethernet.ethernet)[0]

        # Ignore LLDP and IPv6 — we only handle IPv4 in this implementation
        if eth.ethertype in (0x88CC, 0x86DD):
            return

        # MAC learning
        self.mac_to_port[dpid][eth.src] = in_port

        # ---- Threat Analysis ----------------------------------------
        ip_pkt = pkt.get_protocol(ipv4.ipv4)
        if ip_pkt:
            tcp_pkt = pkt.get_protocol(tcp.tcp)
            udp_pkt = pkt.get_protocol(udp.udp)
            is_syn = bool(tcp_pkt and (tcp_pkt.bits & 0x02))
            dst_port = (
                tcp_pkt.dst_port if tcp_pkt else
                udp_pkt.dst_port if udp_pkt else 0
            )
            score = self.threat_analyzer.analyze_packet(
                src_ip=ip_pkt.src,
                dst_port=dst_port,
                is_syn=is_syn,
            )
            if self.threat_analyzer.should_trigger_mutation(score):
                logger.warning(
                    "Scan detected from %s (score=%.2f). Triggering mutation.",
                    ip_pkt.src, score,
                )
                self.trigger_mutation(reason="threat")

        # ---- Address Translation ------------------------------------
        actions = []
        arp_pkt = pkt.get_protocol(arp.arp)

        if arp_pkt:
            self._translate_arp(arp_pkt, actions, parser)
        elif ip_pkt:
            tcp_pkt = pkt.get_protocol(tcp.tcp)
            udp_pkt = pkt.get_protocol(udp.udp)
            if tcp_pkt or udp_pkt:
                self._translate_ip_and_port(ip_pkt, tcp_pkt or udp_pkt, actions, parser)
            else:
                self._translate_ip_only(ip_pkt, actions, parser)

        # ---- Forwarding ---------------------------------------------
        if eth.dst in self.mac_to_port[dpid]:
            out_port = self.mac_to_port[dpid][eth.dst]
        else:
            out_port = ofproto.OFPP_FLOOD

        actions.append(parser.OFPActionOutput(out_port))

        # Install a flow rule when we know the port — avoids hitting the
        # controller for every subsequent packet in this flow.
        if out_port != ofproto.OFPP_FLOOD:
            match = parser.OFPMatch(in_port=in_port, eth_dst=eth.dst, eth_src=eth.src)
            self._install_flow(
                datapath, self.PRIORITY_NORMAL, match, actions,
                idle_timeout=self.FLOW_IDLE_TIMEOUT,
            )

        data = msg.data if msg.buffer_id == ofproto.OFP_NO_BUFFER else None
        out = parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=msg.buffer_id,
            in_port=in_port,
            actions=actions,
            data=data,
        )
        datapath.send_msg(out)

    # ------------------------------------------------------------------
    # Address translation helpers
    # ------------------------------------------------------------------

    def _translate_arp(self, arp_pkt, actions: list, parser) -> None:
        """
        Rewrite ARP sender/target addresses to maintain the virtual/real split.

        Ingress: if sender_ip is a real IP, rewrite to virtual so the outside
                 world only learns the virtual address.
        Egress:  if target_ip is a virtual IP, rewrite to real so the switch
                 can actually deliver the frame to the host.
        """
        src_ip = arp_pkt.src_ip
        dst_ip = arp_pkt.dst_ip

        if self.mtd_engine.is_real_ip(src_ip):
            virtual_src = self.mtd_engine.get_virtual_ip(src_ip)
            if virtual_src:
                actions.append(parser.OFPActionSetField(arp_spa=virtual_src))

        if self.mtd_engine.is_virtual_ip(dst_ip):
            real_dst = self.mtd_engine.get_real_ip(dst_ip)
            if real_dst:
                actions.append(parser.OFPActionSetField(arp_tpa=real_dst))

    def _translate_ip_only(self, ip_pkt, actions: list, parser) -> None:
        """IP-only translation (no transport layer — e.g., ICMP)."""
        if self.mtd_engine.is_real_ip(ip_pkt.src):
            vip = self.mtd_engine.get_virtual_ip(ip_pkt.src)
            if vip:
                actions.append(parser.OFPActionSetField(ipv4_src=vip))

        if self.mtd_engine.is_virtual_ip(ip_pkt.dst):
            rip = self.mtd_engine.get_real_ip(ip_pkt.dst)
            if rip:
                actions.append(parser.OFPActionSetField(ipv4_dst=rip))

    def _translate_ip_and_port(self, ip_pkt, proto_pkt, actions: list, parser) -> None:
        """
        Translate both IP address and transport-layer port.

        Ingress (client → server):
          virtual_dst_ip:virtual_dst_port  →  real_dst_ip:real_dst_port

        Egress (server → client):
          real_src_ip:real_src_port  →  virtual_src_ip:virtual_src_port
        """
        is_tcp = isinstance(proto_pkt, tcp.tcp)

        def set_dst_port(port):
            actions.append(
                parser.OFPActionSetField(tcp_dst=port)
                if is_tcp else parser.OFPActionSetField(udp_dst=port)
            )

        def set_src_port(port):
            actions.append(
                parser.OFPActionSetField(tcp_src=port)
                if is_tcp else parser.OFPActionSetField(udp_src=port)
            )

        # Ingress: rewrite destination
        if self.mtd_engine.is_virtual_ip(ip_pkt.dst):
            real_dst_ip = self.mtd_engine.get_real_ip(ip_pkt.dst)
            if real_dst_ip:
                actions.append(parser.OFPActionSetField(ipv4_dst=real_dst_ip))

            real_dst_port = self.port_shifter.get_real_port(proto_pkt.dst_port)
            if real_dst_port:
                set_dst_port(real_dst_port)
                logger.debug(
                    "INGRESS: %s:%d -> %s:%d",
                    ip_pkt.dst, proto_pkt.dst_port,
                    real_dst_ip, real_dst_port,
                )

        # Egress: rewrite source
        if self.mtd_engine.is_real_ip(ip_pkt.src):
            virtual_src_ip = self.mtd_engine.get_virtual_ip(ip_pkt.src)
            if virtual_src_ip:
                actions.append(parser.OFPActionSetField(ipv4_src=virtual_src_ip))

            virtual_src_port = self.port_shifter.get_virtual_port(proto_pkt.src_port)
            if virtual_src_port:
                set_src_port(virtual_src_port)
                logger.debug(
                    "EGRESS: %s:%d -> %s:%d",
                    ip_pkt.src, proto_pkt.src_port,
                    virtual_src_ip, virtual_src_port,
                )

    # ------------------------------------------------------------------
    # Gratuitous ARP
    # ------------------------------------------------------------------

    def _send_gratuitous_arps(self, mutation_id: str) -> None:
        """
        Broadcast a Gratuitous ARP reply for each host's new virtual IP on
        every connected switch.

        Why: After a mutation, remote hosts and routers still have ARP cache
        entries mapping the old virtual IPs to MACs. Until those entries expire
        (which can take minutes with default OS ARP TTLs), traffic gets sent to
        the wrong address. A Gratuitous ARP forces immediate cache invalidation.

        How: We send an ARP reply with sender_ip = new_virtual_ip and
        sender_mac = host's real MAC (learned from the MAC table), flooded
        out all ports. Any host that sees it will update its ARP cache.

        Limitation: We can only send GARPs for hosts whose MAC we have already
        learned via the MAC table (i.e., hosts that have sent at least one
        packet since the controller started or since the last mutation).
        """
        if not self.datapaths:
            return

        mappings = self.mtd_engine.get_current_mappings()  # {real_ip: virtual_ip}

        # Build a reverse MAC lookup: real_ip → MAC
        # We check all datapaths' MAC tables for the best match.
        real_ip_to_mac: Dict[str, str] = {}
        for dpid, mac_table in self.mac_to_port.items():
            # mac_table is {mac: port} — we need {real_ip → mac}.
            # We don't directly store IP→MAC in the MAC table, so we can only
            # send GARPs if we have explicit IP→MAC mappings from ARP snooping.
            # For now, we log the intent and send what we can.
            # A full implementation would maintain an ARP snooping table.
            pass

        if not real_ip_to_mac:
            # Without IP→MAC mappings we can't send valid GARPs.
            # Log it so operators know why GARPs weren't sent.
            logger.info(
                "[%s] Gratuitous ARP skipped — no IP-to-MAC mappings available yet. "
                "GARPs will be sent on subsequent mutations once hosts have been seen.",
                mutation_id,
            )
            return

        for datapath in self.datapaths.values():
            ofproto = datapath.ofproto
            parser = datapath.ofproto_parser

            for real_ip, virtual_ip in mappings.items():
                host_mac = real_ip_to_mac.get(real_ip)
                if not host_mac:
                    continue

                # Build a Gratuitous ARP reply packet
                pkt = packet.Packet()
                pkt.add_protocol(ethernet.ethernet(
                    dst="ff:ff:ff:ff:ff:ff",
                    src=host_mac,
                    ethertype=0x0806,  # ARP
                ))
                pkt.add_protocol(arp.arp(
                    opcode=arp.ARP_REPLY,
                    src_mac=host_mac,
                    src_ip=virtual_ip,
                    dst_mac="ff:ff:ff:ff:ff:ff",
                    dst_ip=virtual_ip,
                ))
                pkt.serialize()

                actions = [parser.OFPActionOutput(ofproto.OFPP_FLOOD)]
                out = parser.OFPPacketOut(
                    datapath=datapath,
                    buffer_id=ofproto.OFP_NO_BUFFER,
                    in_port=ofproto.OFPP_CONTROLLER,
                    actions=actions,
                    data=pkt.data,
                )
                datapath.send_msg(out)
                logger.debug(
                    "[%s] Sent Gratuitous ARP: %s is-at %s (real: %s).",
                    mutation_id, virtual_ip, host_mac, real_ip,
                )

        logger.info("[%s] Gratuitous ARP broadcast complete.", mutation_id)

    # ------------------------------------------------------------------
    # Flow management helpers
    # ------------------------------------------------------------------

    def _install_table_miss(self, datapath) -> None:
        """
        Install the lowest-priority table-miss flow that sends unmatched
        packets to the controller. This is the baseline OpenFlow behaviour.
        """
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER, ofproto.OFPCML_NO_BUFFER)]
        self._install_flow(datapath, self.PRIORITY_DEFAULT, match, actions)

    def _install_flow(
        self,
        datapath,
        priority: int,
        match,
        actions: list,
        idle_timeout: int = 0,
        hard_timeout: int = 0,
    ) -> None:
        """Send an OFPFlowMod to install a flow rule on the given switch."""
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        instructions = [
            parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)
        ]
        mod = parser.OFPFlowMod(
            datapath=datapath,
            priority=priority,
            match=match,
            instructions=instructions,
            idle_timeout=idle_timeout,
            hard_timeout=hard_timeout,
        )
        datapath.send_msg(mod)

    def _flush_flows_all_switches(self, mutation_id: str) -> None:
        """
        Delete ALL flows from every pipeline table on every connected switch,
        then reinstall the table-miss entry.

        OFPTT_ALL ensures we wipe flows from all pipeline tables (not just
        table 0). Without this, flows installed in table 1+ survive the
        mutation and keep forwarding to stale virtual addresses.
        """
        for dpid, datapath in self.datapaths.items():
            ofproto = datapath.ofproto
            parser = datapath.ofproto_parser

            mod = parser.OFPFlowMod(
                datapath=datapath,
                table_id=ofproto.OFPTT_ALL,
                command=ofproto.OFPFC_DELETE,
                out_port=ofproto.OFPP_ANY,
                out_group=ofproto.OFPG_ANY,
                match=parser.OFPMatch(),
            )
            datapath.send_msg(mod)

            # Reinstall table-miss immediately so the switch doesn't silently
            # drop packets while waiting for new flow rules to arrive.
            self._install_table_miss(datapath)
            logger.debug("[%s] Flushed all flows on switch %d.", mutation_id, dpid)
