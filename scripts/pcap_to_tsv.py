import argparse
import sys
import shutil
import subprocess

FIELDS = [
    # Form kitsune
    "frame.time_epoch", "frame.len",
    "eth.src", "eth.dst",
    "ip.src", "ip.dst",
    "tcp.srcport", "tcp.dstport",
    "udp.srcport", "udp.dstport",
    "icmp.type", "icmp.code",
    "arp.opcode", "arp.src.hw_mac", "arp.src.proto_ipv4", "arp.dst.hw_mac", "arp.dst.proto_ipv4",
    "ipv6.src", "ipv6.dst",
    # Added
    "eth.type", "vlan.id",
    "ip.ttl", "ip.id", "ip.proto",
    "icmpv6.type",
    "tcp.hdr_len", "tcp.len", "tcp.seq_raw", "tcp.ack_raw",
    "tcp.flags", "tcp.seq", "tcp.ack", "tcp.window_size_value",
]

def pcap2tsv_with_tshark(pcap_path, tsv_path=None, tshark_path=None):
    """Convert a pcap/pcapng to a TSV with tshark."""
    tshark_path = tshark_path or shutil.which("tshark")
    if not tshark_path:
        raise FileNotFoundError("tshark not found on PATH.")

    tsv_path = tsv_path or pcap_path + ".tsv"
    cmd = [tshark_path, "-r", pcap_path, "-T", "fields"]
    for field in FIELDS:
        cmd += ["-e", field]
    cmd += ["-E", "header=y", "-E", "occurrence=f"]

    with open(tsv_path, "w") as out:
        subprocess.run(cmd, stdout=out, check=True)

    print(f"tshark parsing complete. File saved as: {tsv_path}")
    return tsv_path


def main() -> None:
    parser = argparse.ArgumentParser(description="pcap/pcapng -> TSV (all packets, all fields)")
    parser.add_argument("pcap", help="input pcap/pcapng")
    parser.add_argument("-o", "--out", help="output TSV (default: <pcap>.tsv)")
    parser.add_argument("--tshark", help="path to tshark (default: from PATH)")
    args = parser.parse_args()
    pcap2tsv_with_tshark(args.pcap, args.out, args.tshark)

if __name__ == "__main__":
    sys.exit(main())
