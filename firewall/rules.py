import ipaddress
import yaml
from dataclasses import dataclass
from typing import Optional


@dataclass
class Rule:
    action: str                      # "allow" or "drop"
    protocol: Optional[str] = None   # "tcp", "udp", "icmp" or None for any
    src_ip: Optional[str] = None     # "10.0.0.5" or "10.0.0.0/24"
    dst_ip: Optional[str] = None
    src_port: Optional[str] = None   # "22" or "1000-2000"
    dst_port: Optional[str] = None


def _ip_match(rule_ip, pkt_ip):
    if rule_ip is None:
        return True
    return ipaddress.ip_address(pkt_ip) in ipaddress.ip_network(rule_ip, strict=False)


def _port_match(rule_port, pkt_port):
    if rule_port is None:
        return True
    if pkt_port is None:
        return False
    rule_port = str(rule_port)
    if "-" in rule_port:
        low, high = rule_port.split("-")
        return int(low) <= pkt_port <= int(high)
    return pkt_port == int(rule_port)


def matches(packet: dict, rule: Rule) -> bool:
    if rule.protocol and rule.protocol != packet.get("proto"):
        return False
    return (
        _ip_match(rule.src_ip, packet["src"])
        and _ip_match(rule.dst_ip, packet["dst"])
        and _port_match(rule.src_port, packet.get("sport"))
        and _port_match(rule.dst_port, packet.get("dport"))
    )


def decide(packet: dict, rules: list, default: str = "drop"):
    """First match wins. Returns (action, index of matching rule or None)."""
    for i, rule in enumerate(rules):
        if matches(packet, rule):
            return rule.action, i
    return default, None

def load_rules(path):
    """Read a YAML file and return (list of Rule objects, default action)."""
    with open(path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    default = data.get("default", "drop")
    rules = []
    for i, item in enumerate(data.get("rules", [])):
        if item.get("action") not in ("allow", "drop"):
            raise ValueError(f"Rule {i}: action must be 'allow' or 'drop'")
        rules.append(Rule(**item))
    return rules, default