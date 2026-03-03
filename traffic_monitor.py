import json
import time
import socket
from datetime import datetime
from scapy.all import sniff, IP, TCP, get_if_list, get_if_addr
from collections import defaultdict

# ================= SETTINGS =================
PACKET_THRESHOLD = 50
PORT_SCAN_THRESHOLD = 10
TIME_WINDOW = 10
REPORT_FILE = "live_alerts_report.json"
# ============================================

packet_counter = defaultdict(int)
port_tracker = defaultdict(set)
start_time = time.time()
alerts_log = []


# -------- Auto Detect Active Interface --------
def get_active_interface():
    for iface in get_if_list():
        try:
            ip = get_if_addr(iface)

            # Ignore invalid / virtual adapters
            if ip and ip != "0.0.0.0" and not ip.startswith("127.") and not ip.startswith("169.254"):
                print(f"[+] Using Interface: {iface} ({ip})")
                return iface
        except:
            pass

    return None


# -------- Get Device Name --------
def get_device_name(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except:
        return "Unknown"


# -------- Packet Analysis --------
def analyze_packet(packet):
    global start_time

    if packet.haslayer(IP):
        src_ip = packet[IP].src
        packet_counter[src_ip] += 1

        if packet.haslayer(TCP):
            dst_port = packet[TCP].dport
            port_tracker[src_ip].add(dst_port)

    current_time = time.time()

    if current_time - start_time > TIME_WINDOW:

        print("\n=== Traffic Analysis Report ===")

        for ip in packet_counter:

            device = get_device_name(ip)
            count = packet_counter[ip]

            print(f"{ip} ({device}) → {count} packets")

            alert = None

            if count > PACKET_THRESHOLD:
                alert = f"High traffic detected from {ip}"

            if len(port_tracker[ip]) > PORT_SCAN_THRESHOLD:
                alert = f"Possible Port Scanning from {ip}"

            if alert:
                print(f"⚠ ALERT: {alert}")

                alerts_log.append({
                    "timestamp": datetime.now().isoformat(),
                    "ip": ip,
                    "device": device,
                    "packets": count,
                    "alert": alert
                })

        print("================================\n")

        # Save alerts to JSON
        with open(REPORT_FILE, "w") as f:
            json.dump(alerts_log, f, indent=4)

        packet_counter.clear()
        port_tracker.clear()
        start_time = current_time


# -------- Start Monitoring --------
def start_monitoring():

    iface = get_active_interface()

    if not iface:
        print("❌ No active interface found")
        return

    print("[*] Real‑Time Monitoring Started (Press CTRL+C to stop)\n")

    try:
        sniff(
            iface=iface,
            prn=analyze_packet,
            store=False
        )
    except KeyboardInterrupt:
        print("\nMonitoring stopped.")
        print(f"Report saved as {REPORT_FILE}")


if __name__ == "__main__":
    start_monitoring()