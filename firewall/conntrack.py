import time


class ConnTracker:
    """Tracks connections by 5-tuple. Allows reply traffic for connections
    that were started from the protected side."""

    def __init__(self, timeout=60, clock=time.time):
        self.timeout = timeout
        self.clock = clock          # injectable so tests don't need real waiting
        self.table = {}             # key -> last_seen timestamp

    @staticmethod
    def key(pkt):
        return (pkt["src"], pkt["dst"], pkt["sport"], pkt["dport"], pkt["proto"])

    @staticmethod
    def reverse_key(pkt):
        return (pkt["dst"], pkt["src"], pkt["dport"], pkt["sport"], pkt["proto"])

    def add(self, pkt):
        """Record an allowed outgoing/initiating packet."""
        self.table[self.key(pkt)] = self.clock()

    def is_reply(self, pkt):
        """True if this packet is the reply to a tracked, unexpired connection."""
        k = self.reverse_key(pkt)
        last = self.table.get(k)
        if last is None:
            return False
        if self.clock() - last > self.timeout:
            del self.table[k]
            return False
        self.table[k] = self.clock()    # refresh on activity
        return True

    def cleanup(self):
        """Remove expired entries. Returns how many were removed."""
        now = self.clock()
        dead = [k for k, t in self.table.items() if now - t > self.timeout]
        for k in dead:
            del self.table[k]
        return len(dead)