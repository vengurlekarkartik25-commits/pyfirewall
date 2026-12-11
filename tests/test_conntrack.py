from firewall.conntrack import ConnTracker


class FakeClock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def pkt(src, dst, sport, dport, proto="tcp"):
    return {"src": src, "dst": dst, "sport": sport, "dport": dport, "proto": proto}


def test_reply_allowed_after_outgoing():
    ct = ConnTracker()
    ct.add(pkt("10.0.0.5", "8.8.8.8", 40000, 443))
    assert ct.is_reply(pkt("8.8.8.8", "10.0.0.5", 443, 40000))


def test_unsolicited_packet_not_a_reply():
    ct = ConnTracker()
    assert not ct.is_reply(pkt("8.8.8.8", "10.0.0.5", 443, 40000))


def test_entry_expires():
    clock = FakeClock()
    ct = ConnTracker(timeout=60, clock=clock)
    ct.add(pkt("10.0.0.5", "8.8.8.8", 40000, 443))
    clock.t += 61
    assert not ct.is_reply(pkt("8.8.8.8", "10.0.0.5", 443, 40000))


def test_activity_refreshes_timer():
    clock = FakeClock()
    ct = ConnTracker(timeout=60, clock=clock)
    ct.add(pkt("10.0.0.5", "8.8.8.8", 40000, 443))
    clock.t += 50
    assert ct.is_reply(pkt("8.8.8.8", "10.0.0.5", 443, 40000))
    clock.t += 50   # 100s total, but only 50s since last activity
    assert ct.is_reply(pkt("8.8.8.8", "10.0.0.5", 443, 40000))


def test_cleanup_removes_expired():
    clock = FakeClock()
    ct = ConnTracker(timeout=60, clock=clock)
    ct.add(pkt("10.0.0.5", "8.8.8.8", 40000, 443))
    clock.t += 120
    assert ct.cleanup() == 1
    assert ct.table == {}