from scapy.all import sniff
from scapy.layers.inet import IP, TCP, UDP

def analyze_packet(packet):
    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        protocol = "OTHER"

        if TCP in packet:
            protocol = "TCP"
        elif UDP in packet:
            protocol = "UDP"

        print("\n--- Packet Captured ---")
        print(f"Source IP      : {src_ip}")
        print(f"Destination IP : {dst_ip}")
        print(f"Protocol       : {protocol}")

        if packet.haslayer(TCP) and packet[TCP].payload:
            print(f"Payload        : {bytes(packet[TCP].payload)}")

print("Network Packet Analyzer Started")
print("Educational purpose only. Press Ctrl+C to stop.")

sniff(prn=analyze_packet, store=False)
