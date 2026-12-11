from firewall.rules import Rule, decide


def pkt(src="10.0.0.5", dst="10.0.0.9", proto="tcp", sport=40000, dport=22):
    return {"src": src, "dst": dst, "proto": proto, "sport": sport, "dport": dport}


def test_default_deny():
    assert decide(pkt(), [])[0] == "drop"


def test_allow_by_port():
    rules = [Rule("allow", protocol="tcp", dst_port="443")]
    assert decide(pkt(dport=443), rules) == ("allow", 0)
    assert decide(pkt(dport=80), rules)[0] == "drop"


def test_cidr_match():
    rules = [Rule("drop", src_ip="10.0.0.0/24", dst_port="22"), Rule("allow")]
    assert decide(pkt(src="10.0.0.77"), rules) == ("drop", 0)
    assert decide(pkt(src="192.168.1.5"), rules) == ("allow", 1)


def test_port_range():
    rules = [Rule("allow", dst_port="1000-2000")]
    assert decide(pkt(dport=1500), rules)[0] == "allow"
    assert decide(pkt(dport=2500), rules)[0] == "drop"


def test_first_match_wins():
    rules = [Rule("drop", dst_port="22"), Rule("allow", dst_port="22")]
    assert decide(pkt(), rules) == ("drop", 0)