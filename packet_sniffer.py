import os
os.environ["SCAPY_CACHE_FOLDER"] = ""

from scapy.all import sniff, IP, TCP, UDP
import requests
from datetime import datetime

SERVER_URL = "http://127.0.0.1:5000/scan_url"

# To avoid sending duplicate IPs repeatedly
seen_ips = set()

def process_packet(packet):
    if packet.haslayer(IP):

        src = packet[IP].src
        dst = packet[IP].dst

        # Avoid localhost traffic
        if dst.startswith("127.") or src.startswith("127."):
            return

        # Avoid duplicate spam
        if dst in seen_ips:
            return

        seen_ips.add(dst)

        # Convert IP to URL format
        url = f"http://{dst}"

        print(f"Captured Packet → {src} → {dst}")

        try:
            requests.post(
                SERVER_URL,
                json={"url": url},
                timeout=2
            )
        except requests.exceptions.RequestException:
            pass


def start_sniffing():
    print("🔍 Starting Packet Capture...")
    
    sniff(
        filter="tcp port 80 or port 443",  # Only web traffic
        prn=process_packet,
        store=False,
        count=50  # Stops automatically after 50 packets
    )

    print("✅ Capture Finished.")


if __name__ == "__main__":
    start_sniffing()