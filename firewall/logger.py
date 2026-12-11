import json
from datetime import datetime, timezone


def log_decision(packet, action, rule_index, path="firewall.log", **extra):
    """Append one JSON line per decision."""
    entry = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "src": packet.get("src"),
        "dst": packet.get("dst"),
        "proto": packet.get("proto"),
        "sport": packet.get("sport"),
        "dport": packet.get("dport"),
        "action": action,
        "rule": rule_index,   # None means the default policy applied
    }
    entry.update(extra)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")
    return entry