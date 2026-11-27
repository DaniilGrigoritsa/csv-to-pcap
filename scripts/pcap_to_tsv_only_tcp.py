import argparse
import shutil
import subprocess
import sys

DISPLAY_FILTER = r'frame.protocols matches "^eth:ethertype:ip:tcp(:|$)"'

FIELDS = [
    "frame.time_epoch", "frame.len",
    "eth.src", "eth.dst",
    "ip.src", "ip.dst", "ip.ttl", "ip.id",
    "tcp.srcport", "tcp.dstport",
    "tcp.flags", "tcp.window_size_value",
    "tcp.seq_raw", "tcp.ack_raw",
    "tcp.hdr_len", "tcp.len",
]


def pcap2tsv_with_tshark(pcap_path, tsv_path=None, tshark_path=None, display_filter=DISPLAY_FILTER):
    """Convert a pcap/pcapng to a TSV with tshark, keeping only Ethernet/IPv4/TCP packets."""
    tshark_path = tshark_path or shutil.which("tshark")
    if not tshark_path:
        raise FileNotFoundError("tshark not found on PATH.")

    tsv_path = tsv_path or pcap_path + ".tsv"
    cmd = [tshark_path, "-r", pcap_path, "-Y", display_filter, "-T", "fields"]
    for field in FIELDS:
        cmd += ["-e", field]
    cmd += ["-E", "header=y", "-E", "occurrence=f"]

    with open(tsv_path, "w") as out:
        subprocess.run(cmd, stdout=out, check=True)

    with open(tsv_path) as f:
        rows = sum(1 for _ in f) - 1  # minus header
    print(f"tshark parsing complete: {rows} packets kept. File saved as: {tsv_path}")
    return tsv_path


def main() -> None:
    parser = argparse.ArgumentParser(description="pcap/pcapng -> TSV (Ethernet/IPv4/TCP packets only)")
    parser.add_argument("pcap", help="input pcap/pcapng")
    parser.add_argument("-o", "--out", help="output TSV (default: <pcap>.tsv)")
    parser.add_argument("--tshark", help="path to tshark (default: from PATH)")
    args = parser.parse_args()
    pcap2tsv_with_tshark(args.pcap, args.out, args.tshark)


if __name__ == "__main__":
    sys.exit(main())
