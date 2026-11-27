import argparse
import csv
import random
import sys

from scapy.all import ARP, Dot1Q, Ether, ICMP, IP, IPv6, TCP, UDP, Padding, Raw
from scapy.layers.inet6 import ICMPv6EchoReply, ICMPv6EchoRequest, ICMPv6Unknown
from scapy.utils import PcapNgWriter


def to_int(s, default=None):
    if s is None:
        return default
    try:
        return int(s, 0)
    except ValueError:
        return default


def build_packet(row):
    g = lambda k: row.get(k) or None

    eth_src = g("eth.src") or "00:00:00:00:00:00"
    eth_dst = g("eth.dst") or "ff:ff:ff:ff:ff:ff"
    vlan_id = to_int(g("vlan.id"))
    etype = to_int(g("vlan.etype")) if vlan_id is not None else to_int(g("eth.type"))

    def l2(with_type=False):
        if vlan_id is not None:
            tag = Dot1Q(vlan=vlan_id, **({"type": etype} if with_type and etype is not None else {}))
            return Ether(src=eth_src, dst=eth_dst) / tag
        return Ether(src=eth_src, dst=eth_dst, **({"type": etype} if with_type and etype is not None else {}))

    # ---- ARP ----
    if g("arp.opcode"):
        pkt = l2() / ARP(op=int(g("arp.opcode")),
                         hwsrc=g("arp.src.hw_mac"), psrc=g("arp.src.proto_ipv4"),
                         hwdst=g("arp.dst.hw_mac"), pdst=g("arp.dst.proto_ipv4"))
        return pkt, 0

    # ---- Layer 3 ----
    ip_proto = to_int(g("ip.proto"))
    if g("ip.src"):
        kw = {"src": g("ip.src"), "dst": g("ip.dst")}
        if g("ip.ttl"):
            kw["ttl"] = to_int(g("ip.ttl"))
        if g("ip.id"):
            kw["id"] = to_int(g("ip.id"))
        pkt = l2() / IP(**kw)
    elif g("ipv6.src"):
        kw = {"src": g("ipv6.src"), "dst": g("ipv6.dst")}
        if g("ipv6.hlim"):  # optional extra field
            kw["hlim"] = to_int(g("ipv6.hlim"))
        pkt = l2() / IPv6(**kw)
    else:
        return l2(with_type=True), 0

    # ---- Layer 4 ----
    payload_len = None
    if g("tcp.srcport"):
        kw = {"sport": int(g("tcp.srcport")), "dport": int(g("tcp.dstport"))}
        kw["flags"] = to_int(g("tcp.flags"), 0x10) & 0x1FF
        seq = to_int(g("tcp.seq_raw") or g("tcp.seq"))
        ack = to_int(g("tcp.ack_raw") or g("tcp.ack"))
        if seq is not None:
            kw["seq"] = seq
        if ack is not None:
            kw["ack"] = ack
        if g("tcp.window_size_value"):
            kw["window"] = to_int(g("tcp.window_size_value"))
        opt_len = (to_int(g("tcp.hdr_len"), 20) - 20)
        if opt_len > 0:
            kw["options"] = [("NOP", None)] * opt_len
        pkt = pkt / TCP(**kw)
        payload_len = to_int(g("tcp.len"))
    elif g("udp.srcport"):
        pkt = pkt / UDP(sport=int(g("udp.srcport")), dport=int(g("udp.dstport")))
        if g("udp.length"):
            payload_len = to_int(g("udp.length")) - 8
    elif g("icmp.type"):
        pkt = pkt / ICMP(type=int(g("icmp.type")), code=to_int(g("icmp.code"), 0))
    elif g("icmpv6.type"):
        t = int(g("icmpv6.type"))
        if t == 128:
            pkt = pkt / ICMPv6EchoRequest()
        elif t == 129:
            pkt = pkt / ICMPv6EchoReply()
        else:
            pkt = pkt / ICMPv6Unknown(type=t)
    elif ip_proto is not None and pkt.haslayer(IP):
        pkt[IP].proto = ip_proto

    return pkt, payload_len


def tsv2pcapng(tsv_path, out_path, payload="random", seed=0):
    """payload: 'random' (deterministic filler) or 'zero' for the bytes that pad up to frame.len."""
    rng = random.Random(seed)
    writer = PcapNgWriter(out_path)
    skipped = 0
    with open(tsv_path, newline="") as f:
        for row in csv.DictReader(f, delimiter="\t"):
            if not row.get("frame.time_epoch"):
                skipped += 1
                continue
            pkt, payload_len = build_packet(row)

            def filler(n):
                return rng.randbytes(n) if payload == "random" else b"\x00" * n

            if payload_len:
                pkt = pkt / Raw(filler(payload_len))
            missing = to_int(row.get("frame.len"), 0) - len(pkt)
            if missing > 0:
                if payload_len is not None:
                    pkt = pkt / Padding(b"\x00" * missing)
                else:
                    pkt = pkt / Raw(filler(missing))

            pkt.time = float(row["frame.time_epoch"])
            writer.write(pkt)
    writer.close()
    if skipped:
        print(f"skipped {skipped} rows without timestamp")


def main() -> None:
    parser = argparse.ArgumentParser(description="TSV (from tshark) -> pcapng")
    parser.add_argument("tsv", help="input TSV")
    parser.add_argument("-o", "--out", default=None,
                        help="output pcapng (default: <tsv without .tsv>_rebuilt.pcapng)")
    parser.add_argument("--payload", choices=["random", "zero"], default="random",
                        help="filler for payload bytes (default: random)")
    parser.add_argument("--seed", type=int, default=0,
                        help="seed for random payload (default: 0)")
    args = parser.parse_args()

    out = args.out
    if out is None:
        base = args.tsv[:-4] if args.tsv.endswith(".tsv") else args.tsv
        out = base.removesuffix(".pcapng") + "_rebuilt.pcapng"

    tsv2pcapng(args.tsv, out, payload=args.payload, seed=args.seed)


if __name__ == "__main__":
    sys.exit(main())
