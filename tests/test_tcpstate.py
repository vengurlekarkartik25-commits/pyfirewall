from firewall.tcpstate import (
    TCPTracker, SYN_SENT, SYN_RECV, ESTABLISHED, FIN_WAIT,
)


class FakeClock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def c2s(flags):   # client -> server
    return {"src": "1.1.1.1", "dst": "2.2.2.2", "sport": 5000, "dport": 22,
            "proto": "tcp", "flags": flags}


def s2c(flags):   # server -> client
    return {"src": "2.2.2.2", "dst": "1.1.1.1", "sport": 22, "dport": 5000,
            "proto": "tcp", "flags": flags}


def test_full_handshake():
    t = TCPTracker()
    assert t.start(c2s("S"))
    assert t.state_of(c2s("S")) == SYN_SENT
    assert t.process(s2c("SA"))
    assert t.state_of(c2s("S")) == SYN_RECV
    assert t.process(c2s("A"))
    assert t.state_of(c2s("A")) == ESTABLISHED
    assert t.process(s2c("PA"))


def test_untracked_packet_rejected():
    t = TCPTracker()
    assert not t.process(c2s("A"))


def test_synack_without_syn_rejected():
    t = TCPTracker()
    assert not t.process(s2c("SA"))


def test_data_before_handshake_rejected():
    t = TCPTracker()
    t.start(c2s("S"))
    assert not t.process(c2s("PA"))


def test_rst_removes_connection():
    t = TCPTracker()
    t.start(c2s("S"))
    assert t.process(s2c("R"))
    assert t.state_of(c2s("S")) is None


def test_fin_moves_to_fin_wait():
    t = TCPTracker()
    t.start(c2s("S"))
    t.process(s2c("SA"))
    t.process(c2s("A"))
    assert t.process(c2s("FA"))
    assert t.state_of(c2s("A")) == FIN_WAIT


def test_half_open_expires_fast_established_lasts():
    clock = FakeClock()
    t = TCPTracker(clock=clock)
    t.start(c2s("S"))
    clock.t += 31
    assert not t.process(s2c("SA"))          # half-open expired after 30s

    t2 = TCPTracker(clock=clock)
    t2.start(c2s("S"))
    t2.process(s2c("SA"))
    t2.process(c2s("A"))
    clock.t += 200
    assert t2.process(s2c("PA"))             # established survives 200s
    clock.t += 301
    assert not t2.process(s2c("PA"))         # but not past 300s of silence