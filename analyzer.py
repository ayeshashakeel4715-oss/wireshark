import argparse
import csv
import json
from scapy.all import ARP, DNS, DNSQR, ICMP, IP, TCP, UDP, conf, get_if_list, rdpcap, sniff, wrpcap


def pick_interface(requested_iface: str | None) -> str | None:
    """Select a valid network interface automatically if not provided or not found."""
    interfaces = get_if_list()

    if requested_iface:
        if requested_iface in interfaces:
            return requested_iface
        print(f"[!] Interface '{requested_iface}' nahi mila. Available interfaces: {interfaces}")

    # Pehle non-loopback active/usable interface dhundein
    for iface in interfaces:
        if iface != "lo":
            return iface

    # Fallback: loopback ya Scapy default
    if "lo" in interfaces:
        return "lo"
    return str(conf.iface) if conf.iface else None


def build_sample_pcap(filename: str = "sample.pcap") -> str:
    """Create sample packets for offline testing."""
    packets = [
        Ether()
        / IP(src="10.0.0.5", dst="8.8.8.8")
        / UDP(sport=54123, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="example.com")),
        Ether()
        / IP(src="10.0.0.5", dst="1.1.1.1")
        / ICMP(type=8, code=0),
    ]
    wrpcap(filename, packets)
    return filename


def dissect_packet(pkt, index: int) -> dict:
    """Parse packet layers into a clean summary record."""
    record = {
        "no": index,
        "length": len(pkt),
        "protocol": "OTHER",
        "src": "",
        "dst": "",
        "info": pkt.summary(),
    }

    if pkt.haslayer(ARP):
        arp = pkt[ARP]
        record["protocol"] = "ARP"
        record["src"] = arp.psrc
        record["dst"] = arp.pdst
        record["info"] = f"Who has {arp.pdst}? Tell {arp.psrc}"
        return record

    if pkt.haslayer(IP):
        ip = pkt[IP]
        record["src"] = ip.src
        record["dst"] = ip.dst

        if pkt.haslayer(TCP):
            tcp = pkt[TCP]
            record["protocol"] = "TCP"
            record["info"] = f"{tcp.sport} -> {tcp.dport} [Flags={tcp.flags}] Seq={tcp.seq}"
        elif pkt.haslayer(UDP):
            udp = pkt[UDP]
            record["protocol"] = "UDP"
            if pkt.haslayer(DNS) and pkt[DNS].qd:
                qname = pkt[DNS].qd.qname.decode(errors="ignore").rstrip(".")
                record["protocol"] = "DNS"
                record["info"] = f"Standard query {qname} ({udp.sport} -> {udp.dport})"
            else:
                record["info"] = f"{udp.sport} -> {udp.dport} Len={udp.len}"
        elif pkt.haslayer(ICMP):
            icmp = pkt[ICMP]
            record["protocol"] = "ICMP"
            record["info"] = f"Type={icmp.type} Code={icmp.code}"
        else:
            record["protocol"] = f"IP({ip.proto})"

    return record


def filter_records(records: list[dict], protocol: str | None = None, ip_addr: str | None = None) -> list[dict]:
    """Filter parsed packets by protocol and/or IP address."""
    result = records
    if protocol:
        proto_upper = protocol.upper()
        result = [r for r in result if r["protocol"] == proto_upper]
    if ip_addr:
        result = [r for r in result if r["src"] == ip_addr or r["dst"] == ip_addr]
    return result


def print_table(records: list[dict]) -> None:
    print("-" * 92)
    for r in records:
        print(f"{r['no']:>3} | {r['protocol']:<5} | {r['src']:<15} -> {r['dst']:<15} | {r['length']:>4}B | {r['info']}")
    print("-" * 92)


def export_results(records: list[dict], json_path: str = "summary.json", csv_path: str = "summary.csv") -> None:
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(records, f, indent=2)

    fieldnames = ["no", "protocol", "src", "dst", "length", "info"]
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(records)


def main():
    parser = argparse.ArgumentParser(description="Kali Linux Live Traffic Analyzer")
    parser.add_argument("-i", "--interface", default=None, help="Network interface (optional; auto-detected if omitted)")
    parser.add_argument("-r", "--read", default=None, help="Read offline .pcap file instead of live sniff")
    parser.add_argument("-f", "--bpf", default=None, help="BPF capture filter (e.g., 'tcp port 443')")
    parser.add_argument("-c", "--count", type=int, default=40, help="Number of packets to capture (0 = until Ctrl+C)")
    parser.add_argument("-p", "--protocol", default=None, help="Display filter by protocol (TCP, UDP, DNS, ICMP, ARP)")
    parser.add_argument("--ip", default=None, help="Display filter by source or destination IP")
    parser.add_argument("-o", "--output", default="my_traffic.pcap", help="Save captured live packets to .pcap")
    parser.add_argument("--sample", action="store_true", help="Generate and analyze sample.pcap")
    args = parser.parse_args()

    raw_packets = []

    if args.sample:
        sample_file = build_sample_pcap("sample.pcap")
        raw_packets = list(rdpcap(sample_file))
    elif args.read:
        raw_packets = list(rdpcap(args.read))
    else:
        iface = pick_interface(args.interface)
        print(f"[+] Available interfaces: {get_if_list()}")
        print(f"[+] Live sniffing on interface: {iface} (Ctrl+C to stop)...")
        try:
            raw_packets = sniff(
                iface=iface,
                filter=args.bpf,
                count=args.count,
            )
        except KeyboardInterrupt:
            print("\n[!] Capture stopped by user.")
        except Exception as exc:
            print(f"[!] Capture error: {exc}")
            return

        if raw_packets:
            wrpcap(args.output, raw_packets)
            print(f"[+] Saved {len(raw_packets)} packets to {args.output}")

    records = [dissect_packet(pkt, i + 1) for i, pkt in enumerate(raw_packets)]
    filtered = filter_records(records, protocol=args.protocol, ip_addr=args.ip)

    print(f"Total packets: {len(records)} | Shown: {len(filtered)}")
    print_table(filtered)
    export_results(filtered)
    print("[+] Exported summary.json and summary.csv")


if __name__ == "__main__":
    main()
