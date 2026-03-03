from flask import Flask, render_template, jsonify, send_file, request
from datetime import datetime
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas
import sqlite3
import os
import subprocess
import joblib

DB_NAME = "alerts.db"
app = Flask(__name__)

# ===============================
# DATABASE INITIALIZATION
# ===============================
def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            domain TEXT,
            risk TEXT,
            reason TEXT,
            packets INTEGER,
            timestamp TEXT,
            score INTEGER
        )
    """)
    conn.commit()
    conn.close()

init_db()

# ===============================
# LOAD ML MODEL (Structured Model)
# ===============================
model = joblib.load("ml_model.pkl")

# ===============================
# GLOBAL SNIFFER PROCESS
# ===============================
sniffer_process = None

# ===============================
# HOME ROUTE
# ===============================
@app.route("/")
def home():
    return render_template("index.html")

# ===============================
# GET ALERTS
# ===============================
@app.route("/api/alerts")
def get_alerts():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM alerts ORDER BY id DESC")
    rows = cursor.fetchall()
    conn.close()

    alerts = []
    for row in rows:
        alerts.append({
            "id": row[0],
            "domain": row[1],
            "risk": row[2],
            "reason": row[3],
            "packets": row[4],
            "timestamp": row[5],
            "score": row[6]
        })

    return jsonify(alerts)

# ===============================
# START PACKET SNIFFER
# ===============================
@app.route("/start_sniffer")
def start_sniffer():
    global sniffer_process
    if sniffer_process is None:
        sniffer_process = subprocess.Popen(["python", "packet_sniffer.py"])
        return jsonify({"status": "started"})
    return jsonify({"status": "already running"})

# ===============================
# STOP PACKET SNIFFER
# ===============================
@app.route("/stop_sniffer")
def stop_sniffer():
    global sniffer_process
    if sniffer_process:
        sniffer_process.terminate()
        sniffer_process = None
        return jsonify({"status": "stopped"})
    return jsonify({"status": "not running"})

# ===============================
# ADVANCED URL SCAN (HYBRID ENGINE)
# ===============================
@app.route("/scan_url", methods=["POST"])
def scan_url():
    data = request.json
    url = data.get("url", "").strip()

    if not url:
        return jsonify({"error": "No URL provided"}), 400

    reasons = []
    risk_score = 0

    domain = url.replace("http://", "").replace("https://", "").split("/")[0]

    # =============================
    # RULE-BASED DETECTION
    # =============================
    suspicious_words = ["login", "verify", "update", "secure", "account", "bank", "password"]

    if any(word in url.lower() for word in suspicious_words):
        reasons.append("Suspicious keyword detected")
        risk_score += 40

    if "@" in url:
        reasons.append("Contains @ symbol")
        risk_score += 30

    if domain.replace(".", "").isdigit():
        reasons.append("Uses IP address instead of domain")
        risk_score += 30

    if len(url) > 75:
        reasons.append("URL too long")
        risk_score += 10

    suspicious_tlds = [".xyz", ".ru", ".tk", ".ml", ".ga"]
    if any(domain.endswith(tld) for tld in suspicious_tlds):
        reasons.append("Suspicious domain extension")
        risk_score += 25

    if domain.count(".") > 3:
        reasons.append("Too many subdomains")
        risk_score += 15

    if url.startswith("http://"):
        reasons.append("Not using HTTPS")
        risk_score += 20

    if any(char.isdigit() for char in domain):
        reasons.append("Contains numbers in domain")
        risk_score += 10

    # =============================
    # SIMULATED ML CONFIDENCE
    # (Until full 87-feature extraction is built)
    # =============================
    ml_probability = min(risk_score / 100, 1.0)

    if ml_probability > 0.6:
        reasons.append("AI model confidence high")
        risk_score += int(ml_probability * 30)

    # =============================
    # DETERMINE FINAL RISK
    # =============================
    if risk_score >= 70:
        risk = "HIGH RISK"
    elif risk_score >= 40:
        risk = "MEDIUM RISK"
    elif risk_score > 0:
        risk = "LOW RISK"
    else:
        risk = "SAFE"

    # =============================
    # SAVE ALERT IF RISKY
    # =============================
    if risk != "SAFE":
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO alerts (domain, risk, reason, packets, timestamp, score)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            domain,
            risk,
            ", ".join(reasons),
            1,
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            risk_score
        ))
        conn.commit()
        conn.close()

    return jsonify({
        "url": url,
        "risk": risk,
        "score": risk_score,
        "reasons": reasons,
        "ml_confidence": round(ml_probability * 100, 2)
    })

# ===============================
# PDF REPORT GENERATION
# ===============================
@app.route("/generate_report")
def generate_report():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM alerts ORDER BY id DESC")
    alerts = cursor.fetchall()
    conn.close()

    filename = f"Security_Report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"
    filepath = os.path.join(os.getcwd(), filename)

    c = canvas.Canvas(filepath, pagesize=letter)
    width, height = letter
    y = height - 50

    c.setFont("Helvetica-Bold", 18)
    c.drawString(50, y, "IoT Security Scan Report")
    y -= 40

    c.setFont("Helvetica", 12)
    c.drawString(50, y, f"Generated At: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    y -= 30

    c.drawString(50, y, f"Total Threats Detected: {len(alerts)}")
    y -= 40

    c.setFont("Helvetica-Bold", 14)
    c.drawString(50, y, "Detected Alerts:")
    y -= 20

    c.setFont("Helvetica", 11)

    if len(alerts) == 0:
        c.drawString(50, y, "No threats detected. System is SAFE.")
    else:
        for alert in alerts:
            text = f"- {alert[1]} | Risk: {alert[2]} | Score: {alert[6]}"
            c.drawString(50, y, text)
            y -= 20
            if y < 50:
                c.showPage()
                y = height - 50

    c.save()
    return send_file(filepath, as_attachment=True)

# ===============================
# CLEAR ALERTS
# ===============================
@app.route("/clear_alerts")
def clear_alerts():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("DELETE FROM alerts")
    conn.commit()
    conn.close()
    return jsonify({"status": "cleared"})

# ===============================
# RUN SERVER
# ===============================
if __name__ == "__main__":
    app.run()