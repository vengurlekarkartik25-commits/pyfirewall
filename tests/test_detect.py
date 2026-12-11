from firewall.detect import Blocklist, PortScanDetector, RateDetector


class FakeClock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def syn(src, dport):
    return {"src": src, "dst": "10.0.0.9", "sport": 40000, "dport": dport, "proto": "tcp"}


def test_port_scan_detected():
    d = PortScanDetector(max_ports=10, window=10, clock=FakeClock())
    results = [d.observe(syn("1.1.1.1", p)) for p in range(1, 11)]
    assert results[-1] is True
    assert not any(results[:-1])


def test_same_port_repeated_is_not_a_scan():
    d = PortScanDetector(max_ports=10, window=10, clock=FakeClock())
    assert not any(d.observe(syn("1.1.1.1", 80)) for _ in range(50))


def test_slow_scan_not_detected():
    clock = FakeClock()
    d = PortScanDetector(max_ports=10, window=10, clock=clock)
    results = []
    for p in range(1, 11):
        results.append(d.observe(syn("1.1.1.1", p)))
        clock.t += 2
    assert not any(results)


def test_rate_limit_triggers():
    r = RateDetector(limit=5, window=60, clock=FakeClock())
    results = [r.observe(("1.1.1.1", 22)) for _ in range(5)]
    assert results == [False, False, False, False, True]


def test_rate_keys_are_separate():
    r = RateDetector(limit=3, window=60, clock=FakeClock())
    for _ in range(2):
        r.observe("1.1.1.1")
    assert r.observe("2.2.2.2") is False


def test_rate_window_expires():
    clock = FakeClock()
    r = RateDetector(limit=3, window=10, clock=clock)
    r.observe("a")
    r.observe("a")
    clock.t += 11
    assert r.observe("a") is False


def test_ban_expires():
    clock = FakeClock()
    b = Blocklist(clock=clock)
    assert not b.is_banned("1.1.1.1")
    b.ban("1.1.1.1", seconds=300)
    assert b.is_banned("1.1.1.1")
    clock.t += 301
    assert not b.is_banned("1.1.1.1")