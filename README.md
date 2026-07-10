# task1-

from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw
import binascii

def handle_packet(packet):
    """This function is called for every captured packet."""
    
    # 1. Check if the packet has an IP header
    if not IP in packet:
        # Skip non‑IP packets (like ARP) for simplicity
        return
    
    ip = packet[IP]
    src = ip.src
    dst = ip.dst
    protocol_number = ip.proto

    # 2. Translate protocol number to a name
    if protocol_number == 6:
        protocol_name = "TCP"
    elif protocol_number == 17:
        protocol_name = "UDP"
    elif protocol_number == 1:
        protocol_name = "ICMP"
    else:
        protocol_name = f"Other({protocol_number})"

    # 3. Display the basic IP info
    print(f"\n📦 Packet: {src} ➔ {dst}  |  Protocol: {protocol_name}")

    # 4. If TCP or UDP, show source and destination ports
    if TCP in packet:
        tcp = packet[TCP]
        print(f"   └─ TCP ports: {tcp.sport} → {tcp.dport}")
    elif UDP in packet:
        udp = packet[UDP]
        print(f"   └─ UDP ports: {udp.sport} → {udp.dport}")

    # 5. If there is a payload (application data), show a hex and ASCII preview
    if Raw in packet:
        payload = packet[Raw].load
        print(f"   └─ Payload ({len(payload)} bytes) – first 64 bytes:")
        # Hex representation
        hex_part = binascii.hexlify(payload[:64]).decode()
        print(f"      HEX: {hex_part}")
        # ASCII representation (printable characters only)
        ascii_part = ''.join(chr(b) if 32 <= b < 127 else '.' for b in payload[:64])
        print(f"      ASCII: {ascii_part}")
    else:
        print("   └─ No payload")

def main():
    print("🐍 Starting human‑friendly sniffer...")
    print("Press Ctrl+C to stop.\n")
    try:
        # Sniff indefinitely. 'store=0' means we don't keep packets in memory.
        sniff(prn=handle_packet, store=0)
    except KeyboardInterrupt:
        print("\n🛑 Sniffer stopped by user.")

if __name__ == "__main__":
    main()
