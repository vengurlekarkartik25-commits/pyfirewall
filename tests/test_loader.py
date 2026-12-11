from firewall.rules import load_rules, decide


def test_load_and_decide(tmp_path):
    f = tmp_path / "r.yaml"
    f.write_text(
        "default: drop\n"
        "rules:\n"
        "  - action: allow\n"
        "    protocol: tcp\n"
        "    dst_port: 443\n",
        encoding="utf-8",
    )
    rules, default = load_rules(str(f))
    assert default == "drop"
    pkt = {"src": "1.2.3.4", "dst": "5.6.7.8", "proto": "tcp", "sport": 5000, "dport": 443}
    assert decide(pkt, rules, default) == ("allow", 0)
    pkt["dport"] = 80
    assert decide(pkt, rules, default)[0] == "drop"