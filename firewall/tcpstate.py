import time

SYN_SENT = "SYN_SENT"          # first SYN seen
SYN_RECV = "SYN_RECV"          # SYN-ACK seen
ESTABLISHED = "ESTABLISHED"    # handshake finished
FIN_WAIT = "FIN_WAIT"          # a FIN was seen, connection closing


class TCPTracker:
    """Follows TCP connections through their states.
    Packets need a 'flags' string such as 'S', 'SA', 'A', 'PA', 'FA', 'R'."""

    DEFAULT_TIMEOUTS = {
        SYN_SENT: 30,       # half-open connections expire quickly
        SYN_RECV: 30,
        ESTABLISHED: 300,
        FIN_WAIT: 30,
    }

    def __init__(self, timeouts=None, clock=time.time):
        self.timeouts = {**self.DEFAULT_TIMEOUTS, **(timeouts or {})}
        self.clock = clock
        self.table = {}     # initiator's 5-tuple -> {"state", "last"}

    @staticmethod
    def key(p):
        return (p["src"], p["dst"], p["sport"], p["dport"], p["proto"])

    @staticmethod
    def reverse_key(p):
        return (p["dst"], p["src"], p["dport"], p["sport"], p["proto"])

    @staticmethod
    def _flags(p):
        return set(p.get("flags", ""))

    def _live(self, k):
        """Return the entry for k if it exists and has not expired."""
        e = self.table.get(k)
        if e is None:
            return None
        if self.clock() - e["last"] > self.timeouts[e["state"]]:
            del self.table[k]
            return None
        return e

    def start(self, pkt):
        """Call this for a SYN that your rules allowed."""
        if self._flags(pkt) == {"S"}:
            self.table[self.key(pkt)] = {"state": SYN_SENT, "last": self.clock()}
            return True
        return False

    def state_of(self, pkt):
        e = self._live(self.key(pkt)) or self._live(self.reverse_key(pkt))
        return e["state"] if e else None

    def process(self, pkt):
        """True if the packet belongs to a tracked connection and makes sense
        for its current state. False means: not tracked or invalid."""
        flags = self._flags(pkt)
        k = self.key(pkt)
        e = self._live(k)
        from_initiator = e is not None
        if e is None:
            k = self.reverse_key(pkt)
            e = self._live(k)
            if e is None:
                return False

        if "R" in flags:                       # reset ends the connection
            del self.table[k]
            return True

        if from_initiator:
            if e["state"] == SYN_SENT and flags != {"S"}:
                return False                   # data before the handshake
            if "F" in flags:
                e["state"] = FIN_WAIT
            elif e["state"] == SYN_RECV and "A" in flags and "S" not in flags:
                e["state"] = ESTABLISHED
        else:
            if e["state"] == SYN_SENT:
                if flags >= {"S", "A"}:
                    e["state"] = SYN_RECV
                else:
                    return False               # reply without a SYN-ACK
            elif "F" in flags:
                e["state"] = FIN_WAIT

        e["last"] = self.clock()
        return True

    def cleanup(self):
        now = self.clock()
        dead = [k for k, e in self.table.items()
                if now - e["last"] > self.timeouts[e["state"]]]
        for k in dead:
            del self.table[k]
        return len(dead)