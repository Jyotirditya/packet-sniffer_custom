# Packet Sniffer

Scapy-based packet sniffer that logs TCP, UDP, ICMP, and DNS traffic into CSV files.

#usage
# Basic capture
sudo python3 sniffer.py

# Capture on specific interface
sudo python3 sniffer.py -i eth0

# Capture only HTTP traffic
sudo python3 sniffer.py -f "tcp port 80"

# Capture only DNS traffic
sudo python3 sniffer.py -f "udp port 53"

# Capture 100 packets then stop
sudo python3 sniffer.py -c 100
