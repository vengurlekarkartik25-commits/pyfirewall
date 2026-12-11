import json
from firewall.logger import log_decision


def test_log_writes_json_line(tmp_path):
    p = tmp_path / "fw.log"
    pkt = {"src": "10.0.0.5", "dst": "10.0.0.9", "proto": "tcp", "sport": 4000, "dport": 22}
    log_decision(pkt, "drop", 2, path=str(p))
    entry = json.loads(p.read_text(encoding="utf-8").strip())
    assert entry["action"] == "drop"
    assert entry["rule"] == 2
    assert entry["dport"] == 22