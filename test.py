from scapy.all import sniff, IP, TCP, UDP, DNS, DNSQR, ICMP
import csv
import argparse
import time
from datetime import datetime
import os

proto_map = {6: "TCP", 17: "UDP", 1: "ICMP", 2: "IGMP", 58: "ICMPv6"}

def log_to_csv(data, filename):
    """Log packet data to CSV file"""
    file_exists = os.path.isfile(filename)
    
    with open(filename, 'a', newline='', encoding='utf-8') as csvfile:
        fieldnames = list(data.keys())
        writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
        
        if not file_exists:
            writer.writeheader()
        writer.writerow(data)

def packet_handler(packet):
    """Process each captured packet"""
    if packet.haslayer(IP):
        ip_layer = packet[IP]
        proto = proto_map.get(ip_layer.proto, f"Unknown({ip_layer.proto})")
        
        # Base data for all IP packets
        data = {
            'timestamp': datetime.now().isoformat(),
            'src_ip': ip_layer.src,
            'dst_ip': ip_layer.dst,
            'protocol': proto,
            'size': len(packet),
            'ttl': ip_layer.ttl
        }

        # TCP packets
        if packet.haslayer(TCP):
            tcp = packet[TCP]
            data.update({
                'src_port': tcp.sport,
                'dst_port': tcp.dport,
                'flags': str(tcp.flags),
                'seq': tcp.seq,
                'ack': tcp.ack
            })
            log_to_csv(data, 'tcp_traffic.csv')

        # UDP packets
        elif packet.haslayer(UDP):
            udp = packet[UDP]
            data.update({
                'src_port': udp.sport,
                'dst_port': udp.dport
            })
            
            # DNS queries
            if packet.haslayer(DNSQR):
                try:
                    data['dns_query'] = packet[DNSQR].qname.decode('utf-8', errors='ignore')
                    log_to_csv(data, 'dns_traffic.csv')
                except:
                    data['dns_query'] = 'decode_error'
                    log_to_csv(data, 'dns_traffic.csv')
            else:
                log_to_csv(data, 'udp_traffic.csv')

        # ICMP packets
        elif packet.haslayer(ICMP):
            icmp = packet[ICMP]
            data.update({
                'type': icmp.type,
                'code': icmp.code
            })
            log_to_csv(data, 'icmp_traffic.csv')
        
        # Other IP protocols
        else:
            log_to_csv(data, 'other_traffic.csv')

def main():
    parser = argparse.ArgumentParser(description="Advanced Packet Sniffer with CSV logging")
    parser.add_argument("-i", "--iface", default="wlan0", help="Network interface (default: wlan0)")
    parser.add_argument("-f", "--filter", default="", help="BPF filter (e.g., 'tcp port 80')")
    parser.add_argument("-c", "--count", type=int, default=0, help="Number of packets to capture (0=infinite)")
    
    args = parser.parse_args()

    # Create output directory if it doesn't exist
    os.makedirs('traffic_logs', exist_ok=True)
    
    print(f"Starting Custom Packet Sniffer on interface: {args.iface}")
    if args.filter:
        print(f"Filter: {args.filter}")
    print("Ctrl+C to stop...")
    
    try:
        sniff(
            iface=args.iface, 
            prn=packet_handler, 
            store=0,
            filter=args.filter,
            count=args.count
        )
    except PermissionError:
        print("Error: Need root privileges to capture packets. Run with sudo.")
    except KeyboardInterrupt:
        print("\nSniffing stopped by user")
    except Exception as e:
        print(f"Error: {e}")

if __name__ == "__main__":
    main()