import requests
import re
import json
from datetime import datetime
import tldextract

SUSPICIOUS_KEYWORDS = [
    "login", "verify", "update", "bank", "secure",
    "account", "password", "confirm", "urgent"
]


def check_url_suspicious(url):
    score = 0
    reasons = []

    # Check for IP address in URL
    if re.search(r'\d+\.\d+\.\d+\.\d+', url):
        score += 2
        reasons.append("URL contains IP address")

    # Check for long URL
    if len(url) > 75:
        score += 1
        reasons.append("URL length is suspicious")

    # Check for suspicious keywords
    for word in SUSPICIOUS_KEYWORDS:
        if word in url.lower():
            score += 1
            reasons.append(f"Contains keyword: {word}")

    # Domain analysis
    ext = tldextract.extract(url)
    domain = ext.domain
    if len(domain) > 20:
        score += 1
        reasons.append("Domain name too long")

    return score, reasons


def generate_report(url, score, reasons):
    report = {
        "url": url,
        "risk_score": score,
        "reasons": reasons,
        "timestamp": str(datetime.now())
    }

    # Save phishing report
    with open("phishing_report.json", "w") as f:
        json.dump(report, f, indent=4)

    print("\n===== PHISHING SCAN RESULT =====")

    if score >= 3:
        risk_level = "HIGH RISK — Possible Phishing Link"
        print("🚨", risk_level)
    elif score == 2:
        risk_level = "MEDIUM RISK — Suspicious Link"
        print("⚠", risk_level)
    else:
        risk_level = "LOW RISK — Likely Safe"
        print("✅", risk_level)

    print("Reasons:", reasons)
    print("Report saved as phishing_report.json")

    # ---------- SEND ALERT TO DASHBOARD ----------
    alert = {
        "alert": risk_level,
        "ip": url,
        "packets": score,
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }

    try:
        with open("live_alerts_report.json", "r") as f:
            data = json.load(f)
    except:
        data = []

    data.append(alert)

    with open("live_alerts_report.json", "w") as f:
        json.dump(data, f, indent=4)


def main():
    url = input("Enter URL to scan: ")
    score, reasons = check_url_suspicious(url)
    generate_report(url, score, reasons)


if __name__ == "__main__":
    main()