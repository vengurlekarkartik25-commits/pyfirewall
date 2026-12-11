import time

from .conntrack import ConnTracker
from .detect import Blocklist, PortScanDetector, RateDetector
from .rules import decide
from .tcpstate import TCPTracker


class Firewall:
    """Combines rules, state tracking and detection.
    judge(packet) returns (action, rule_index, reason)."""

    def __init__(self, rules, default="drop", local_ips=(), admin_ip=None,
                 ban_seconds=300, clock=time.time):
        self.rules = rules
        self.default = default
        self.local_ips = set(local_ips)
        self.admin_ip = admin_ip
        self.ban_seconds = ban_seconds
        self.clock = clock
        self.tcp = TCPTracker(clock=clock)
        self.conn = ConnTracker(clock=clock)
        self.bans = Blocklist(clock=clock)
        self.scan = PortScanDetector(max_ports=10, window=10, clock=clock)
        self.syn_flood = RateDetector(limit=100, window=10, clock=clock)
        self.ssh_brute = RateDetector(limit=5, window=60, clock=clock)
        self._last_cleanup = clock()

    def maybe_cleanup(self):
        if self.clock() - self._last_cleanup > 30:
            self.tcp.cleanup()
            self.conn.cleanup()
            self._last_cleanup = self.clock()

    def judge(self, p):
        self.maybe_cleanup()
        if p["src"] in self.local_ips:
            return self._outbound(p)
        return self._inbound(p)

    def _outbound(self, p):
        """Traffic leaving the protected machine is allowed and remembered,
        so the replies can come back."""
        if p["proto"] == "tcp":
            if p.get("flags") == "S":
                self.tcp.start(p)
            else:
                self.tcp.process(p)
        else:
            self.conn.add(p)
        return "allow", None, "outbound"

    def _detect(self, p):
        """Run the detectors on an inbound SYN. Returns an alert name or None."""
        alerts = []
        if self.scan.observe(p):
            alerts.append("port_scan")
        if self.syn_flood.observe(p["src"]):
            alerts.append("syn_flood")
        if p["dport"] == 22 and self.ssh_brute.observe((p["src"], 22)):
            alerts.append("ssh_bruteforce")
        return alerts[0] if alerts else None

    def _by_rules(self, p):
        action, idx = decide(p, self.rules, self.default)
        return action, idx, ("rule" if idx is not None else "default")

    def _inbound(self, p):
        src = p["src"]
        if self.admin_ip and src == self.admin_ip:
            return "allow", None, "admin"
        if self.bans.is_banned(src):
            return "drop", None, "banned"

        if p["proto"] == "tcp":
            if p.get("flags") == "S":
                alert = self._detect(p)
                if alert:
                    self.bans.ban(src, self.ban_seconds)
                    return "drop", None, alert
                action, idx, reason = self._by_rules(p)
                if action == "allow":
                    self.tcp.start(p)
                return action, idx, reason
            if self.tcp.process(p):
                return "allow", None, "tracked"
            return "drop", None, "invalid_state"

        if self.conn.is_reply(p):
            return "allow", None, "reply"
        return self._by_rules(p)