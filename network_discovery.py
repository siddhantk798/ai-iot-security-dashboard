import nmap
import json

RISKY_PORTS = {
    21: ("FTP", 5),
    23: ("Telnet", 5),
    445: ("SMB", 5),
    80: ("HTTP", 2),
    22: ("SSH", 3)
}

def calculate_risk(score):
    if score <= 3:
        return "Low"
    elif score <= 7:
        return "Medium"
    elif score <= 12:
        return "High"
    else:
        return "Critical"

def scan_network(network_range):
    nm = nmap.PortScanner()
    print("[*] Discovering live hosts...\n")

    nm.scan(hosts=network_range, arguments='-sn')
    live_hosts = nm.all_hosts()

    all_results = []

    for host in live_hosts:
        print("=" * 50)
        print(f"Scanning Host: {host}")
        print("=" * 50)

        host_data = {
            "ip": host,
            "open_ports": [],
            "risk_score": 0,
            "risk_level": "Low"
        }

        nm.scan(host, arguments='-sS -F')

        if 'tcp' in nm[host]:
            for port in nm[host]['tcp']:
                state = nm[host]['tcp'][port]['state']
                service = nm[host]['tcp'][port]['name']

                if state == "open":
                    host_data["open_ports"].append({
                        "port": port,
                        "service": service
                    })

                    host_data["risk_score"] += 1  # base score

                    if port in RISKY_PORTS:
                        print(f"⚠ Risky Port Detected: {port}")
                        host_data["risk_score"] += RISKY_PORTS[port][1]

        host_data["risk_level"] = calculate_risk(host_data["risk_score"])

        print(f"Risk Score: {host_data['risk_score']}")
        print(f"Risk Level: {host_data['risk_level']}")
        print("\n")

        all_results.append(host_data)

    # Save results to JSON
    with open("scan_results.json", "w") as f:
        json.dump(all_results, f, indent=4)

    print("✔ Scan results saved to scan_results.json")

if __name__ == "__main__":
    network = "192.168.56.0/24"
    scan_network(network)