import time
from collections import defaultdict, deque


class Blocklist:
    """Temporary bans that expire on their own."""

    def __init__(self, clock=time.time):
        self.clock = clock
        self.bans = {}          # ip -> expiry time

    def ban(self, ip, seconds=300):
        self.bans[ip] = self.clock() + seconds

    def is_banned(self, ip):
        expiry = self.bans.get(ip)
        if expiry is None:
            return False
        if self.clock() >= expiry:
            del self.bans[ip]
            return False
        return True


class PortScanDetector:
    """Flags a source that touches many DIFFERENT ports in a short time.
    Call observe() for new connection attempts (SYNs)."""

    def __init__(self, max_ports=10, window=10, clock=time.time):
        self.max_ports = max_ports
        self.window = window
        self.clock = clock
        self.events = defaultdict(deque)    # src -> deque of (time, dport)

    def observe(self, pkt):
        now = self.clock()
        q = self.events[pkt["src"]]
        q.append((now, pkt["dport"]))
        while q and now - q[0][0] > self.window:
            q.popleft()
        return len({port for _, port in q}) >= self.max_ports


class RateDetector:
    """Flags a key (an IP, or an IP + port) that does too many events
    inside a time window. Use it for SYN floods and SSH brute force."""

    def __init__(self, limit, window, clock=time.time):
        self.limit = limit
        self.window = window
        self.clock = clock
        self.events = defaultdict(deque)

    def observe(self, key):
        now = self.clock()
        q = self.events[key]
        q.append(now)
        while q and now - q[0] > self.window:
            q.popleft()
        return len(q) >= self.limit