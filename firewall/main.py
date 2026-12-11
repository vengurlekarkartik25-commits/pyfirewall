import argparse

from netfilterqueue import NetfilterQueue
from scapy.layers.inet import ICMP, IP, TCP, UDP

from firewall.engine import Firewall
from firewall.logger import log_decision
from firewall.rules import load_rules


def parse(payload):
    """Turn raw packet bytes into the dictionary the engine understands."""
    ip = IP(payload)
    p = {"src": ip.src, "dst": ip.dst, "proto": "other",
         "sport": None, "dport": None, "flags": ""}
    if ip.haslayer(TCP):
        t = ip[TCP]
        p.update(proto="tcp", sport=t.sport, dport=t.dport, flags=str(t.flags))
    elif ip.haslayer(UDP):
        u = ip[UDP]
        p.update(proto="udp", sport=u.sport, dport=u.dport)
    elif ip.haslayer(ICMP):
        p.update(proto="icmp")
    return p


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rules", default="rules.yaml")
    ap.add_argument("--queue", type=int, default=1)
    ap.add_argument("--mode", choices=["monitor", "enforce"], default="monitor")
    ap.add_argument("--log", default="firewall.log")
    ap.add_argument("--local-ip", action="append", default=None)
    ap.add_argument("--admin-ip", default=None)
    args = ap.parse_args()

    rules, default = load_rules(args.rules)
    local_ips = args.local_ip or ["192.168.56.101", "10.0.2.15"]
    fw = Firewall(rules, default, local_ips=local_ips, admin_ip=args.admin_ip)
    enforce = args.mode == "enforce"

    def handle(nfpkt):
        try:
            p = parse(nfpkt.get_payload())
            action, rule, reason = fw.judge(p)
        except Exception as exc:       # fail open: a bug must not cut the network
            print("error:", exc)
            nfpkt.accept()
            return
        log_decision(p, action, rule, path=args.log, reason=reason, mode=args.mode)
        if enforce and action == "drop":
            nfpkt.drop()
        else:
            nfpkt.accept()

    nfq = NetfilterQueue()
    nfq.bind(args.queue, handle)
    print(f"firewall running in {args.mode} mode on queue {args.queue}; Ctrl+C to stop")
    try:
        nfq.run()
    except KeyboardInterrupt:
        pass
    finally:
        nfq.unbind()


if __name__ == "__main__":
    main()