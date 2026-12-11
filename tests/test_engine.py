from firewall.engine import Firewall
from firewall.rules import Rule

ME = "10.0.0.9"


class FakeClock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def pkt(src, dst, sport, dport, proto="tcp", flags=""):
    return {"src": src, "dst": dst, "sport": sport, "dport": dport,
            "proto": proto, "flags": flags}


def make(rules=None, **kw):
    return Firewall(rules or [], local_ips=[ME], clock=FakeClock(), **kw)


def test_reply_to_outbound_tcp_is_tracked():
    fw = make()
    assert fw.judge(pkt(ME, "8.8.8.8", 40000, 443, flags="S"))[0] == "allow"
    action, _, reason = fw.judge(pkt("8.8.8.8", ME, 443, 40000, flags="SA"))
    assert (action, reason) == ("allow", "tracked")


def test_unsolicited_syn_dropped_by_default():
    fw = make()
    action, _, reason = fw.judge(pkt("1.1.1.1", ME, 5000, 8080, flags="S"))
    assert (action, reason) == ("drop", "default")


def test_allowed_service_passes():
    fw = make([Rule("allow", protocol="tcp", dst_port="443")])
    assert fw.judge(pkt("1.1.1.1", ME, 5000, 443, flags="S"))[0] == "allow"


def test_non_syn_without_state_is_invalid():
    fw = make([Rule("allow", protocol="tcp", dst_port="443")])
    action, _, reason = fw.judge(pkt("1.1.1.1", ME, 5000, 443, flags="PA"))
    assert (action, reason) == ("drop", "invalid_state")


def test_port_scan_triggers_ban():
    fw = make()
    results = [fw.judge(pkt("1.1.1.1", ME, 5000, port, flags="S"))
               for port in range(1, 11)]
    assert results[-1][2] == "port_scan"
    assert fw.judge(pkt("1.1.1.1", ME, 5000, 80, flags="S"))[2] == "banned"


def test_ssh_bruteforce_triggers_ban():
    fw = make([Rule("allow", protocol="tcp", dst_port="22")])
    results = [fw.judge(pkt("2.2.2.2", ME, 6000 + i, 22, flags="S"))
               for i in range(5)]
    assert results[-1][2] == "ssh_bruteforce"


def test_udp_reply_allowed():
    fw = make()
    fw.judge(pkt(ME, "8.8.8.8", 5000, 53, proto="udp"))
    action, _, reason = fw.judge(pkt("8.8.8.8", ME, 53, 5000, proto="udp"))
    assert (action, reason) == ("allow", "reply")


def test_admin_ip_exempt():
    fw = make(admin_ip="192.168.56.1")
    action, _, reason = fw.judge(pkt("192.168.56.1", ME, 7000, 22, flags="S"))
    assert (action, reason) == ("allow", "admin")