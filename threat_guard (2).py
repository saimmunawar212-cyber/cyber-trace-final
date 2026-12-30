# THREAT GUARD - cyber attack detect karne wali app
# Flow: event aata hai -> rules check hote hain -> score barhta hai -> zyada score par IP block
# Yeh sirf defensive app hai: network scan ya attack nahi karti
import csv
import hashlib
import ipaddress
import json
import os
import queue
import random
import secrets
import textwrap
import threading
import time
import tkinter as tk
import urllib.parse
import urllib.request
from datetime import datetime
from pathlib import Path
from tkinter import ttk, filedialog, messagebox

# ===== PART 1: SETTINGS AUR DATA =====
# App ke rang (colors)
BG = "#101B2D"
PANEL = "#1C2D46"

# Jin IPs ko hum pehle se khatarnak maante hain
BLACKLIST = ["185.220.101.5", "45.155.205.9"]

# Attack ki pehchan wale words (SQL Injection, Path Traversal, XSS)
SQL_WORDS = ["' or 1=1", "union select", "drop table"]
PATH_WORDS = ["../", "/etc/passwd"]
XSS_WORDS = ["<script", "javascript:"]
THREAT_NAMES = ["Brute Force", "Account Compromise", "Port Scan", "SQL Injection",
                "Path Traversal", "XSS Attack", "Blacklisted IP"]
RISK_COLORS = {"Low": "#4ADE80", "Medium": "#FFB84D", "High": "#FF8C42", "Critical": "#FF6262"}

# Limits: kitni ghalti par alert aaye aur kis score par block ho
SETTINGS = {"fail_limit": 5, "port_limit": 5, "block_score": 80, "sim_interval_ms": 400,
            "fail_window_sec": 60}

# Password khud save nahi hota, sirf us ka hash (ek tarah ka fingerprint)
USERS = {"admin": "af193731ced743e94f57416eff17c4791aa23079d527f6be949af0c49529ec70",
         "analyst": "9f314eac2e1518f358bfd33b7f4c3b74e946e316691b2ef908c8bc1d7308af09"}
ROLES = {"admin": "Admin", "analyst": "Analyst"}
MAX_ATTEMPTS = 3

# Har threat ka MITRE ATT&CK code (hamle ka tareeqa) aur CWE code (kamzori)
MAPPING = {"Brute Force": ("T1110", "CWE-307"), "Account Compromise": ("T1078", "-"),
           "Port Scan": ("T1046", "-"), "SQL Injection": ("T1190", "CWE-89"),
           "Path Traversal": ("T1190", "CWE-22"), "XSS Attack": ("T1059.007", "CWE-79"),
           "Blacklisted IP": ("-", "-")}
USERS_FILE = Path(__file__).with_name("threat_guard_users.json")
PBKDF2_ROUNDS = 200_000
LOCK_SECONDS = 10

# Login ki ghalat koshishon ka hisaab
login_info = {"attempts": 0, "locked": False}
current_user = {"name": "", "role": ""}

# ip_data: har IP ka record | blocked: block shuda IPs | all_alerts: saare alerts
ip_data = {}
blocked = []
all_alerts = []
alert_times = []
stats = {"events": 0, "alerts": 0, "dropped": 0, "running": False, "start_time": None}

# Demo ke liye farzi (fake) IPs aur web addresses
NORMAL_IPS = ["192.168.1.10", "192.168.1.11", "192.168.1.12", "192.168.1.13"]
ATTACK_IPS = BLACKLIST + ["203.0.113." + str(n) for n in range(1, 16)]
GOOD_URLS = ["/home", "/login", "/products", "/contact"]
BAD_URLS = ["/login?user=' OR 1=1 --", "/files?name=../../etc/passwd", "/search?q=<script>alert(1)</script>"]

# ===== PART 2: DETECTION ENGINE (app ka dimagh) =====
# Ek fake event banata hai: 60% normal user, 40% attacker
def random_event():
    now = datetime.now().strftime("%H:%M:%S")
    if random.random() < 0.6:
        ip = random.choice(NORMAL_IPS)
        number = random.randint(1, 10)
        if number <= 5:
            action, detail = "LOGIN_OK", "user"
        elif number <= 9:
            action, detail = "WEB_REQUEST", random.choice(GOOD_URLS)
        else:
            action, detail = "LOGIN_FAIL", "user"
    else:
        ip = random.choice(ATTACK_IPS)
        action = random.choice(["LOGIN_FAIL", "LOGIN_FAIL", "LOGIN_FAIL", "PORT_PROBE", "WEB_REQUEST", "LOGIN_OK"])
        if action == "PORT_PROBE":
            detail = str(random.choice([21, 22, 23, 25, 80, 443, 3306, 3389, 8080]))
        elif action == "WEB_REQUEST":
            detail = random.choice(BAD_URLS + GOOD_URLS)
        else:
            detail = "admin"
    return {"time": now, "ip": ip, "action": action, "detail": detail}

# IP ka record deta hai, naya IP ho to naya record banata hai
def get_record(ip):
    if ip not in ip_data:
        ip_data[ip] = {"score": 0, "fail_times": [], "ports": [], "alerts": [], "events": [],
                       "points": {}, "false": []}
    return ip_data[ip]

# Score ko level mein badalta hai: 80+ Critical, 50+ High, 30+ Medium
def risk_level(score):
    if score >= 80:
        return "Critical"
    if score >= 50:
        return "High"
    if score >= 30:
        return "Medium"
    return "Low"

# Check karta hai ke text mein koi khatarnak word hai ya nahi
def contains_any(text, words):
    text = text.lower()
    for word in words:
        if word in text:
            return True
    return False

# Event ke time ko seconds mein badalta hai taake farq nikal sakein
def event_seconds(text):
    for pattern in ("%Y-%m-%d %H:%M:%S", "%H:%M:%S"):
        try:
            return datetime.strptime(text, pattern).timestamp()
        except (ValueError, OverflowError, OSError):
            pass
    return time.time()

# Sirf haal ki ghalat login ginta hai (default: pichle 60 seconds)
def recent_fails(record, now):
    window = SETTINGS["fail_window_sec"]
    record["fail_times"] = [t for t in record["fail_times"] if abs(now - t) <= window]
    return len(record["fail_times"])

# Saare detection rules yahan hain. Jo threat mile us ka naam aur points deta hai
def check_rules(event, record):
    found = []
    action = event["action"]
    detail = event["detail"]
    if event["ip"] in BLACKLIST:
        found.append(["Blacklisted IP", 80])
    if action == "LOGIN_FAIL":
        now = event_seconds(event["time"])
        recent_fails(record, now)
        record["fail_times"].append(now)
        if len(record["fail_times"]) >= SETTINGS["fail_limit"]:
            found.append(["Brute Force", 30])
    elif action == "LOGIN_OK":
        if recent_fails(record, event_seconds(event["time"])) >= SETTINGS["fail_limit"]:
            found.append(["Account Compromise", 50])
        record["fail_times"] = []
    elif action == "PORT_PROBE":
        if detail not in record["ports"]:
            record["ports"].append(detail)
        if len(record["ports"]) >= SETTINGS["port_limit"]:
            found.append(["Port Scan", 30])
    elif action == "WEB_REQUEST":
        if contains_any(detail, SQL_WORDS):
            found.append(["SQL Injection", 40])
        if contains_any(detail, PATH_WORDS):
            found.append(["Path Traversal", 40])
        if contains_any(detail, XSS_WORDS):
            found.append(["XSS Attack", 40])
    return found

# Sab se ahem function: har event yahin se guzarta hai
# 1) IP block hai? to traffic drop
# 2) rules check karo
# 3) naya threat ho to score aur alert add karo
# 4) score limit tak pohanche to IP block
def process_event(event):
    ip = event["ip"]
    if ip in blocked:
        stats["dropped"] = stats["dropped"] + 1
        write_log(event["time"] + "  " + ip + "  BLOCKED - traffic dropped")
        update_dashboard()
        return
    stats["events"] = stats["events"] + 1
    record = get_record(ip)
    record["events"].append(event)
    write_log(event["time"] + "  " + ip + "  " + event["action"] + "  " + event["detail"])
    for threat in check_rules(event, record):
        name = threat[0]
        points = threat[1]
        if name in record["alerts"] or name in record["false"]:
            continue
        record["alerts"].append(name)
        record["points"][name] = points
        record["score"] = record["score"] + points
        level = risk_level(record["score"])
        all_alerts.append({"time": event["time"], "ip": ip, "name": name, "score": record["score"],
                           "level": level, "status": "Open"})
        alert_times.append(time.time())
        refresh_alerts_table()
        stats["alerts"] = stats["alerts"] + 1
        if level == "Critical":
            root.bell()
    if record["score"] >= SETTINGS["block_score"]:
        blocked.append(ip)
        write_log("*** " + ip + " AUTO-BLOCKED (score " + str(record["score"]) + ") ***")
    update_dashboard()

# ===== PART 3: DASHBOARD AUR ALERTS =====
# Charts aur report ke liye ginti karta hai
def get_results():
    threat_counts = {}
    for name in THREAT_NAMES:
        threat_counts[name] = 0
    risk_counts = {}
    for level in RISK_COLORS:
        risk_counts[level] = 0
    risky = []
    for ip in ip_data:
        record = ip_data[ip]
        for name in record["alerts"]:
            threat_counts[name] = threat_counts[name] + 1
        level = risk_level(record["score"])
        risk_counts[level] = risk_counts[level] + 1
        if record["score"] > 0:
            risky.append((record["score"], ip))
    risky.sort(reverse=True)
    return threat_counts, risk_counts, risky[:5]

# Canvas par bar chart banata hai
def draw_bars(canvas, rows):
    canvas.delete("all")
    biggest = 0
    for row in rows:
        if row[1] > biggest:
            biggest = row[1]
    if biggest == 0:
        canvas.create_text(220, 55, text="No data yet", fill="#8FA7C2", font=("Arial", 10))
        return
    y = 6
    for label, value, color in rows:
        length = value / biggest * 220
        canvas.create_text(8, y + 8, text=label, anchor="w", fill="white", font=("Arial", 9, "bold"))
        canvas.create_rectangle(140, y, 140 + length, y + 16, fill=color, outline="")
        canvas.create_text(148 + length, y + 8, text=str(value), anchor="w", fill="white", font=("Arial", 9, "bold"))
        y = y + 22

# Upar wale cards, charts aur blocked list ko taza karta hai
def update_dashboard():
    threat_counts, risk_counts, top_ips = get_results()
    top_score = 0
    if len(top_ips) > 0:
        top_score = top_ips[0][0]
    cards["events"].config(text=stats["events"])
    cards["alerts"].config(text=stats["alerts"])
    cards["blocked"].config(text=len(blocked))
    cards["dropped"].config(text=stats["dropped"])
    if top_score == 0:
        cards["level"].config(text="SAFE")
    else:
        cards["level"].config(text=risk_level(top_score).upper())
    threat_rows = []
    for name in THREAT_NAMES:
        threat_rows.append((name, threat_counts[name], "#FFB84D"))
    draw_bars(threat_canvas, threat_rows)
    risk_rows = []
    for level in RISK_COLORS:
        risk_rows.append((level, risk_counts[level], RISK_COLORS[level]))
    draw_bars(risk_canvas, risk_rows)
    top_rows = []
    for score, ip in top_ips:
        top_rows.append((ip, score, RISK_COLORS[risk_level(score)]))
    draw_bars(top_canvas, top_rows)
    blocked_list.delete(0, tk.END)
    for ip in blocked:
        blocked_list.insert(tk.END, ip + "   score " + str(ip_data[ip]["score"]) + "   " + ", ".join(ip_data[ip]["alerts"]))

# Alerts table dobara banata hai, search box ke filter ke saath
def refresh_alerts_table():
    alerts_table.delete(*alerts_table.get_children())
    query = filter_entry.get().strip().lower() if "filter_entry" in globals() else ""
    for index in range(len(all_alerts) - 1, -1, -1):
        alert = all_alerts[index]
        technique = MAPPING[alert["name"]][0]
        searchable = " ".join([alert["ip"], alert["name"], technique, MAPPING[alert["name"]][1],
                               alert["status"]]).lower()
        if query in searchable:
            tag = alert["level"] if alert["status"] == "Open" else "Closed"
            alerts_table.insert("", "end", iid=str(index), tags=(tag,), values=(
                alert["time"], alert["ip"], alert["name"], alert["score"], alert["level"],
                technique, alert["status"]))

# Pichle 60 seconds ko 12 hisson (5-5 sec) mein baant kar alerts dikhata hai
def draw_timeline():
    now = time.time()
    buckets = [0] * 12
    for raised in alert_times:
        age = int((now - raised) // 5)
        if 0 <= age < 12:
            buckets[11 - age] += 1
    timeline_canvas.delete("all")
    biggest = max(max(buckets), 1)
    for i, count in enumerate(buckets):
        x = 14 + i * 35
        height = count / biggest * 40
        timeline_canvas.create_rectangle(x, 54 - height, x + 26, 55, fill="#42B8FF", outline="")
        if count:
            timeline_canvas.create_text(x + 13, 46 - height, text=str(count), fill="white", font=("Arial", 8))
    timeline_canvas.create_text(14, 66, text="60s ago", anchor="w", fill="#8FA7C2", font=("Arial", 8))
    timeline_canvas.create_text(425, 66, text="now", anchor="e", fill="#8FA7C2", font=("Arial", 8))

# Timeline ko har second update karta hai
def tick_timeline():
    draw_timeline()
    root.after(1000, tick_timeline)

# Ghalat alert hatata hai aur us ke points wapas karta hai (sirf Admin)
def mark_false_positive():
    if not is_admin():
        return
    selection = alerts_table.selection()
    if not selection:
        messagebox.showwarning("Selection Required", "Select an alert first.")
        return
    alert = all_alerts[int(selection[0])]
    if alert["status"] != "Open":
        messagebox.showinfo("Already Closed", "This alert is already " + alert["status"] + ".")
        return
    ip, name = alert["ip"], alert["name"]
    record = ip_data[ip]
    alert["status"] = "False Positive"
    record["alerts"].remove(name)
    record["false"].append(name)
    record["score"] = record["score"] - record["points"].pop(name)
    stats["alerts"] = stats["alerts"] - 1
    write_log("*** " + name + " on " + ip + " marked FALSE POSITIVE by " + current_user["name"] + " ***")
    if ip in blocked and record["score"] < SETTINGS["block_score"]:
        blocked.remove(ip)
        write_log("*** " + ip + " unblocked (score now " + str(record["score"]) + ") ***")
    refresh_alerts_table()
    update_dashboard()

# ===== PART 4: REPORTS =====
# Diye gaye threats ke MITRE ya CWE codes nikalta hai
def mapped(names, column):
    return ", ".join(sorted({MAPPING[n][column] for n in names} - {"-"}))

# TXT report
def save_report():
    path = filedialog.asksaveasfilename(defaultextension=".txt", initialfile="threat_report.txt")
    if not path:
        return
    threat_counts, risk_counts, top_ips = get_results()
    lines = ["THREAT GUARD - RESULT REPORT", "Generated: " + datetime.now().strftime("%Y-%m-%d %H:%M:%S"), ""]
    lines.append("Events processed : " + str(stats["events"]))
    lines.append("Threats detected : " + str(stats["alerts"]))
    lines.append("IPs blocked      : " + str(len(blocked)))
    lines.append("Attacks stopped  : " + str(stats["dropped"]))
    lines.append("")
    lines.append("THREATS BY TYPE")
    for name in THREAT_NAMES:
        lines.append("  " + name + " (MITRE " + MAPPING[name][0] + ", " + MAPPING[name][1] + "): " + str(threat_counts[name]))
    lines.append("")
    lines.append("TOP RISKY IPs")
    for score, ip in top_ips:
        lines.append("  " + ip + "  score " + str(score))
    lines.append("")
    lines.append("FALSE POSITIVES")
    for alert in all_alerts:
        if alert["status"] == "False Positive":
            lines.append("  " + alert["ip"] + "  " + alert["name"])
    lines.append("")
    lines.append("BLOCKED IPs")
    for ip in blocked:
        lines.append("  " + ip)
    try:
        with open(path, "w") as file:
            file.write("\n".join(lines) + "\n")
        messagebox.showinfo("Report Saved", "Report saved successfully.")
    except OSError:
        messagebox.showerror("File Error", "Unable to save the report.")

# CSV report (Excel mein khulti hai)
def export_csv():
    path = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV files", "*.csv")],
                                        initialfile="threat_guard_report.csv")
    if not path:
        return
    try:
        with open(path, "w", newline="", encoding="utf-8-sig") as file:
            writer = csv.writer(file)
            writer.writerow(["IP Address", "Risk Score", "Risk Level", "Blocked", "Threats Detected", "MITRE ATT&CK", "CWE", "False Positives"])
            for ip, record in ip_data.items():
                writer.writerow([ip, record["score"], risk_level(record["score"]),
                                 "Yes" if ip in blocked else "No", ", ".join(record["alerts"]),
                                 mapped(record["alerts"], 0), mapped(record["alerts"], 1), ", ".join(record["false"])])
        messagebox.showinfo("CSV Saved", "CSV report saved. It opens directly in Excel.")
    except OSError:
        messagebox.showerror("File Error", "Unable to save the CSV file.")

# PDF report (reportlab library chahiye)
def export_pdf():
    path = filedialog.asksaveasfilename(defaultextension=".pdf", filetypes=[("PDF files", "*.pdf")],
                                        initialfile="threat_guard_report.pdf")
    if not path:
        return
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.pdfgen import canvas as pdf_canvas
        doc = pdf_canvas.Canvas(path, pagesize=A4)
        width, height = A4
        y = height - 50
        doc.setFont("Helvetica-Bold", 16)
        doc.drawString(40, y, "THREAT GUARD - INCIDENT REPORT")
        y -= 22
        doc.setFont("Helvetica", 10)
        doc.drawString(40, y, "Generated: " + datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
        y -= 30
        doc.setFont("Helvetica-Bold", 11)
        doc.drawString(40, y, "IP Address | Score | Risk | Status | Threats")
        y -= 18
        doc.setFont("Helvetica", 9)
        for ip, record in ip_data.items():
            status = "BLOCKED" if ip in blocked else "active"
            line = ip + " | " + str(record["score"]) + " | " + risk_level(record["score"]) + \
                " | " + status + " | " + ", ".join(record["alerts"]) + \
                " | MITRE: " + mapped(record["alerts"], 0) + " | CWE: " + mapped(record["alerts"], 1)
            for part in textwrap.wrap(line, 100):
                if y < 50:
                    doc.showPage()
                    doc.setFont("Helvetica", 9)
                    y = height - 50
                doc.drawString(40, y, part)
                y -= 15
        doc.save()
        messagebox.showinfo("PDF Saved", "PDF report created successfully.")
    except ImportError:
        messagebox.showerror("Missing Library", "Install it first: pip install reportlab")
    except Exception as exc:
        messagebox.showerror("PDF Error", str(exc))

# ===== PART 5: INPUT =====
# User ka likha hua event check karke engine ko deta hai
def analyze_manual_event():
    ip = ip_entry.get().strip()
    action = action_box.get()
    detail = detail_entry.get().strip()
    try:
        ipaddress.IPv4Address(ip)
    except ValueError:
        messagebox.showerror("Invalid IP", "Enter a valid IPv4 address.")
        return
    if detail == "":
        messagebox.showwarning("Missing Information", "Enter a detail (user name, port or URL).")
        return
    try:
        times = int(times_entry.get())
        if times < 1 or times > 50:
            raise ValueError
    except ValueError:
        messagebox.showerror("Invalid Input", "Repeat must be a number from 1 to 50.")
        return
    alerts_before = stats["alerts"]
    now = datetime.now().strftime("%H:%M:%S")
    for i in range(times):
        process_event({"time": now, "ip": ip, "action": action, "detail": detail})
    new_alerts = stats["alerts"] - alerts_before
    if new_alerts > 0:
        message = str(new_alerts) + " threat(s) detected from " + ip
        color = "#FF6262"
        if ip in blocked:
            message = message + " - IP BLOCKED"
    elif ip in blocked:
        message = ip + " is blocked. Traffic dropped."
        color = "#FFB84D"
    else:
        message = "No threat detected."
        color = "#4ADE80"
    result_label.config(text=message, fg=color)

# Chal rahe timers ki ID, taake Stop par inhein band kar sakein
loops = {"sim": None, "timer": None}

# Ek fake event chalata hai aur agla schedule karta hai
def simulation_step():
    if stats["running"]:
        process_event(random_event())
        loops["sim"] = root.after(SETTINGS["sim_interval_ms"], simulation_step)

# Start / Stop Monitoring button
def toggle_monitoring():
    stats["running"] = not stats["running"]
    if stats["running"]:
        start_button.config(text="Stop Monitoring")
        stats["start_time"] = time.time()
        simulation_step()
        tick_timer()
    else:
        start_button.config(text="Start Monitoring")
        stats["start_time"] = None
        for key, job in loops.items():
            if job is not None:
                root.after_cancel(job)
                loops[key] = None
        timer_label.config(text="")

# "Monitoring for Xs" wali ghari
def tick_timer():
    if stats["running"] and stats["start_time"] is not None:
        elapsed = int(time.time() - stats["start_time"])
        timer_label.config(text="Monitoring for " + str(elapsed) + "s")
        loops["timer"] = root.after(1000, tick_timer)

# File se events padhta hai, har line: time,ip,action,detail
def load_log_file():
    path = filedialog.askopenfilename(filetypes=[("Log files", "*.csv *.log *.txt")])
    if not path:
        return
    imported = 0
    skipped = 0
    try:
        with open(path, "r", encoding="utf-8-sig", errors="replace") as file:
            for line in file:
                parts = line.strip().split(",", 3)
                ok = len(parts) == 4
                if ok:
                    try:
                        ipaddress.IPv4Address(parts[1].strip())
                    except ValueError:
                        ok = False
                if ok:
                    process_event({"time": parts[0].strip(), "ip": parts[1].strip(),
                                  "action": parts[2].strip().upper(), "detail": parts[3].strip()})
                    imported = imported + 1
                else:
                    skipped = skipped + 1
    except OSError:
        messagebox.showerror("File Error", "Unable to read the log file.")
        return
    messagebox.showinfo("Import Complete",
                        "Imported " + str(imported) + " events.\nSkipped " + str(skipped) + " invalid lines.")

# Sab data saaf
def reset_all():
    stats["events"] = 0
    stats["alerts"] = 0
    stats["dropped"] = 0
    ip_data.clear()
    del blocked[:]
    del all_alerts[:]
    del alert_times[:]
    draw_timeline()
    alerts_table.delete(*alerts_table.get_children())
    live_log.delete(0, tk.END)
    result_label.config(text="")
    update_dashboard()

# ===== PART 6: ADMIN KE KAAM =====
# Role check: kuch kaam sirf Admin kar sakta hai
def is_admin():
    if current_user["role"] == "Admin":
        return True
    messagebox.showwarning("Access Denied", "Only an Admin account can do this.")
    return False

# IP unblock karta hai aur us ka score zero karta hai
def unblock_selected():
    if not is_admin():
        return
    selection = blocked_list.curselection()
    if not selection:
        messagebox.showwarning("Select IP", "Select a blocked IP from the list first.")
        return
    ip = blocked_list.get(selection[0]).split()[0]
    if ip in blocked:
        blocked.remove(ip)
        record = ip_data[ip]
        record.update(score=0, fail_times=[], ports=[], alerts=[], points={})
        for alert in all_alerts:
            if alert["ip"] == ip and alert["status"] == "Open":
                alert["status"] = "Released"
        refresh_alerts_table()
        write_log("*** " + ip + " UNBLOCKED by " + current_user["name"] + " ***")
        update_dashboard()

# Detection ki limits badalne wali window
def open_settings():
    if not is_admin():
        return
    window = tk.Toplevel(root)
    window.title("Settings")
    window.configure(bg=PANEL)
    window.geometry("380x340")
    entries = {}

    def add_field(row, label_text, key):
        tk.Label(window, text=label_text, font=("Arial", 9, "bold"), fg="white", bg=PANEL).grid(
            row=row, column=0, sticky="w", padx=14, pady=8)
        entry = tk.Entry(window, width=10)
        entry.insert(0, str(SETTINGS[key]))
        entry.grid(row=row, column=1, padx=14)
        entries[key] = entry

    add_field(0, "Logins failed -> Brute Force", "fail_limit")
    add_field(1, "Ports probed -> Port Scan", "port_limit")
    add_field(2, "Score that triggers Auto-Block", "block_score")
    add_field(3, "Simulation speed (ms per event)", "sim_interval_ms")

    add_field(4, "Failed-login time window (seconds)", "fail_window_sec")

    def save_settings():
        try:
            values = {key: int(entry.get()) for key, entry in entries.items()}
            if values["fail_limit"] < 1 or values["port_limit"] < 1:
                raise ValueError
            if not (0 < values["block_score"] <= 200):
                raise ValueError
            if not (50 <= values["sim_interval_ms"] <= 5000):
                raise ValueError
            if not (10 <= values["fail_window_sec"] <= 3600):
                raise ValueError
            SETTINGS.update(values)
            messagebox.showinfo("Saved", "Settings updated.")
            window.destroy()
        except ValueError:
            messagebox.showerror("Invalid Value", "Enter whole numbers within the allowed ranges.")

    create_button(window, "Save Settings", save_settings, "#147DCA").grid(
        row=5, column=0, columnspan=2, pady=18, padx=14, sticky="ew")

# Chune hue IP ki poori history dikhata hai
def trace_ip(event=None):
    selected = alerts_table.selection()
    if not selected:
        messagebox.showwarning("Selection Required", "Select an alert to trace its IP.")
        return
    ip = alerts_table.item(selected[0], "values")[1]
    record = ip_data[ip]
    status = "BLOCKED" if ip in blocked else "Active"
    lines = ["IP Address : " + ip]
    lines.append("Risk Score : " + str(record["score"]) + " (" + risk_level(record["score"]) + ")")
    lines.append("Status     : " + status)
    lines.append("Threats    : " + ", ".join(record["alerts"]))
    lines.append("MITRE      : " + mapped(record["alerts"], 0))
    lines.append("CWE        : " + mapped(record["alerts"], 1))
    lines.append("")
    lines.append("ACTIVITY TIMELINE")
    for e in record["events"]:
        lines.append(e["time"] + "  " + e["action"] + "  " + e["detail"])
    window = tk.Toplevel(root)
    window.title("Trace - " + ip)
    window.geometry("650x460")
    window.configure(bg=BG)
    text = tk.Text(window, font=("Consolas", 10))
    text.pack(fill="both", expand=True)
    text.insert("1.0", "\n".join(lines))
    text.config(state="disabled")
    geo_bar = tk.Frame(window, bg=BG)
    geo_bar.pack(fill="x", padx=8, pady=8)
    geo_label = tk.Label(geo_bar, text="Location not looked up yet.", font=("Arial", 9),
                         fg="#B7C9DF", bg=BG, wraplength=600, justify="left")
    geo_label.pack(side="left")
    create_button(geo_bar, "Lookup Real Location", lambda: start_geolocation(ip, geo_label, window),
                  "#7255B7").pack(side="right")

# IP ki location online pata karta hai. Alag thread mein, taake app atke nahi
def start_geolocation(ip, geo_label, window):
    geo_label.config(text="Looking up location...")

    results = queue.Queue()

    def poll():
        if not window.winfo_exists():
            return
        try:
            geo_label.config(text=results.get_nowait())
        except queue.Empty:
            root.after(200, poll)

    def worker():
        try:
            if not ipaddress.ip_address(ip).is_global:
                raise ValueError("Location lookup only works for a public IP address "
                                 "(this one is private/reserved).")
            url = "https://ipwho.is/" + urllib.parse.quote(ip)
            request = urllib.request.Request(url, headers={"User-Agent": "ThreatGuard-Lab/1.0"})
            with urllib.request.urlopen(request, timeout=8) as response:
                data = json.loads(response.read().decode("utf-8", errors="replace"))
            if not data.get("success", False):
                raise ValueError(data.get("message", "Lookup failed"))
            country = data.get("country") or "Unknown"
            city = data.get("city") or "Unknown"
            isp = (data.get("connection") or {}).get("isp") or "Unknown"
            text = "Country: " + country + "   City: " + city + "   ISP: " + isp
        except Exception as exc:
            text = "Lookup failed: " + str(exc)
        results.put(text)

    threading.Thread(target=worker, daemon=True).start()
    poll()

# Live log mein ek line add karta hai (zyada se zyada 200)
def write_log(text):
    live_log.insert(tk.END, text)
    live_log.see(tk.END)
    if live_log.size() > 200:
        live_log.delete(0)

# ===== PART 7: SCREENS AUR LOGIN =====
def open_dashboard():
    welcome_frame.pack_forget()
    main_frame.pack(fill="both", expand=True)

def go_home():
    if stats["running"]:
        toggle_monitoring()
    main_frame.pack_forget()
    welcome_frame.pack(fill="both", expand=True)

def logout():
    if stats["running"]:
        toggle_monitoring()
    for child in root.winfo_children():
        if isinstance(child, tk.Toplevel):
            child.destroy()
    current_user["name"] = ""
    current_user["role"] = ""
    main_frame.pack_forget()
    welcome_frame.pack_forget()
    login_frame.pack(fill="both", expand=True)

# Password ka salted hash banata hai. Salt = random value, PBKDF2 = baar baar hashing
def hash_password(password, salt=None):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), PBKDF2_ROUNDS)
    return "pbkdf2$" + salt + "$" + digest.hex()

# Likha hua password saved hash se milata hai
def verify_password(password, stored):
    try:
        if stored.startswith("pbkdf2$"):
            actual = hash_password(password, stored.split("$")[1])
        else:
            actual = hashlib.sha256(password.encode()).hexdigest()
        return secrets.compare_digest(actual, stored)
    except (IndexError, ValueError, TypeError):
        return False

# Badle hue passwords file se load karta hai
def load_users():
    try:
        saved = json.loads(USERS_FILE.read_text(encoding="utf-8"))
        for name, value in saved.items():
            if name in USERS and isinstance(value, str):
                USERS[name] = value
    except FileNotFoundError:
        pass
    except (OSError, ValueError, AttributeError):
        messagebox.showwarning("Users File", "Could not read saved passwords. Using the built-in ones.")

# Naya password file mein save karta hai
def set_password(username, new_password):
    updated = dict(USERS)
    updated[username] = hash_password(new_password)
    temporary = USERS_FILE.with_suffix(".tmp")
    temporary.write_text(json.dumps(updated), encoding="utf-8")
    os.replace(temporary, USERS_FILE)
    USERS.update(updated)

# Password badalne wali window
def open_password_window():
    window = tk.Toplevel(root)
    window.title("Change Password")
    window.configure(bg=PANEL, padx=20, pady=12)
    entries = []
    for label in ("Current password", "New password (8+ characters)", "Confirm new password"):
        tk.Label(window, text=label, font=("Arial", 9, "bold"), fg="white", bg=PANEL).pack(anchor="w", pady=(6, 2))
        entry = tk.Entry(window, width=30, show="*")
        entry.pack()
        entries.append(entry)

    def save():
        old, new, confirm = [entry.get() for entry in entries]
        if not verify_password(old, USERS[current_user["name"]]):
            error = "Current password is wrong."
        elif len(new) < 8:
            error = "New password needs at least 8 characters."
        elif new != confirm:
            error = "New passwords do not match."
        elif new == old:
            error = "New password must be different."
        else:
            try:
                set_password(current_user["name"], new)
            except OSError:
                error = "Could not save the new password."
            else:
                messagebox.showinfo("Saved", "Password changed.", parent=window)
                window.destroy()
                return
        messagebox.showerror("Password", error, parent=window)

    create_button(window, "Change Password", save, "#147DCA").pack(fill="x", pady=(14, 4))

# Login check karta hai, 3 ghalat koshish par lock
def try_login(event=None):
    if login_info["locked"]:
        return
    username = user_entry.get().strip()
    password = password_entry.get()
    if username == "" or password == "":
        login_message.config(text="Enter username and password.", fg="#FFB84D")
        return
    if username in USERS and verify_password(password, USERS[username]):
        login_info["attempts"] = 0
        user_entry.delete(0, tk.END)
        password_entry.delete(0, tk.END)
        login_message.config(text="")
        current_user["name"] = username
        current_user["role"] = ROLES.get(username, "Analyst")
        user_label.config(text="Logged in as: " + username + " (" + current_user["role"] + ")")
        settings_button.config(state="normal" if current_user["role"] == "Admin" else "disabled")
        login_frame.pack_forget()
        welcome_frame.pack(fill="both", expand=True)
        return
    login_info["attempts"] = login_info["attempts"] + 1
    left = MAX_ATTEMPTS - login_info["attempts"]
    if left <= 0:
        lock_login()
    else:
        login_message.config(text="Wrong username or password. Attempts left: " + str(left), fg="#FF6262")
    password_entry.delete(0, tk.END)

# Login button kuch seconds ke liye band
def lock_login():
    login_info["locked"] = True
    login_button.config(state="disabled")
    login_message.config(text="Too many wrong attempts. Try again in " + str(LOCK_SECONDS) + " seconds.", fg="#FF6262")
    root.after(LOCK_SECONDS * 1000, unlock_login)

def unlock_login():
    login_info["locked"] = False
    login_info["attempts"] = 0
    login_button.config(state="normal")
    login_message.config(text="")

def toggle_password():
    if show_password.get():
        password_entry.config(show="")
    else:
        password_entry.config(show="*")

# ===== PART 8: DESIGN KE CHHOTE HELPERS =====
def create_button(parent, text, command, color):
    return tk.Button(parent, text=text, command=command, bg=color, fg="white",
                     font=("Arial", 10, "bold"), relief="flat", padx=12, pady=7, cursor="hand2")

def create_card(title, key, color):
    card = tk.Frame(card_row, bg=PANEL, height=64)
    card.pack(side="left", fill="both", expand=True, padx=5)
    card.pack_propagate(False)
    tk.Label(card, text=title, font=("Arial", 9, "bold"), fg="#B7C9DF", bg=PANEL).pack(pady=(8, 0))
    cards[key] = tk.Label(card, text="0", font=("Arial", 18, "bold"), fg=color, bg=PANEL)
    cards[key].pack()

def create_chart(title, height):
    panel = tk.Frame(dash_frame, bg=PANEL)
    panel.pack(fill="x", pady=(0, 8))
    tk.Label(panel, text=title, font=("Arial", 9, "bold"), fg="#B7C9DF", bg=PANEL).pack(anchor="w", padx=10, pady=(8, 2))
    canvas = tk.Canvas(panel, width=440, height=height, bg=PANEL, highlightthickness=0)
    canvas.pack(padx=8, pady=(0, 6))
    return canvas

def input_label(text):
    tk.Label(input_frame, text=text, font=("Arial", 9, "bold"), fg="white", bg=PANEL).pack(anchor="w", padx=15, pady=(8, 2))

def small_title(parent, text):
    tk.Label(parent, text=text, font=("Arial", 10, "bold"), fg="#B7C9DF", bg=BG).pack(anchor="w", pady=(6, 2))

# ===== PART 9: WINDOW BANANA (Tkinter) =====
# Screen 1: Login
root = tk.Tk()
root.title("Cyber Trace & Threat Guard")
root.geometry("1280x760")
root.configure(bg=BG)
root.minsize(1200, 700)
login_frame = tk.Frame(root, bg=BG)
login_frame.pack(fill="both", expand=True)
login_box = tk.Frame(login_frame, bg=PANEL, padx=40, pady=30)
login_box.place(relx=0.5, rely=0.5, anchor="center")
tk.Label(login_box, text="THREAT GUARD", font=("Arial", 28, "bold"), fg="#42B8FF", bg=PANEL).pack()
tk.Label(login_box, text="Secure Login", font=("Arial", 12), fg="white", bg=PANEL).pack(pady=(0, 20))
tk.Label(login_box, text="Username", font=("Arial", 10, "bold"), fg="white", bg=PANEL).pack(anchor="w")
user_entry = tk.Entry(login_box, width=32, font=("Arial", 11))
user_entry.pack(pady=(2, 12), ipady=4)
tk.Label(login_box, text="Password", font=("Arial", 10, "bold"), fg="white", bg=PANEL).pack(anchor="w")
password_entry = tk.Entry(login_box, width=32, font=("Arial", 11), show="*")
password_entry.pack(pady=(2, 6), ipady=4)
show_password = tk.BooleanVar()
tk.Checkbutton(login_box, text="Show password", variable=show_password, command=toggle_password, fg="white",
               bg=PANEL, selectcolor=BG, activebackground=PANEL, activeforeground="white").pack(anchor="w")
login_button = tk.Button(login_box, text="LOGIN", command=try_login, bg="#147DCA", fg="white",
                         font=("Arial", 11, "bold"), relief="flat", pady=8, cursor="hand2")
login_button.pack(fill="x", pady=(15, 8))
login_message = tk.Label(login_box, text="", font=("Arial", 9, "bold"), bg=PANEL, wraplength=280)
login_message.pack()
user_entry.bind("<Return>", try_login)
password_entry.bind("<Return>", try_login)
user_entry.focus_set()

# Screen 2: Start screen
welcome_frame = tk.Frame(root, bg=BG)
center = tk.Frame(welcome_frame, bg=BG)
center.place(relx=0.5, rely=0.5, anchor="center")
tk.Label(center, text="THREAT GUARD", font=("Arial", 42, "bold"), fg="#42B8FF", bg=BG).pack()
tk.Label(center, text="Cyber Trace & Threat Detection System", font=("Arial", 14), fg="white", bg=BG).pack(pady=(0, 25))
tk.Label(center, text="INPUT      enter events, load log files or start live monitoring",
         font=("Arial", 11), fg="#B7C9DF", bg=BG).pack(anchor="w", padx=60)
tk.Label(center, text="DASHBOARD      see charts and results of the analysis",
         font=("Arial", 11), fg="#B7C9DF", bg=BG).pack(anchor="w", padx=60, pady=4)
tk.Label(center, text="OUTPUT      view detected threats, trace IPs and blocked list",
         font=("Arial", 11), fg="#B7C9DF", bg=BG).pack(anchor="w", padx=60)
tk.Button(center, text="OPEN DASHBOARD", command=open_dashboard, bg="#147DCA", fg="white",
          font=("Arial", 15, "bold"), relief="flat", padx=45, pady=14, cursor="hand2").pack(pady=35)

# Screen 3: Input | Dashboard | Output
main_frame = tk.Frame(root, bg=BG)
header = tk.Frame(main_frame, bg="#172A45", height=55)
header.grid(row=0, column=0, columnspan=3, sticky="ew")
header.pack_propagate(False)
tk.Label(header, text="THREAT GUARD", font=("Arial", 20, "bold"), fg="#42B8FF", bg="#172A45").pack(side="left", padx=25)
tk.Button(header, text="Logout", command=logout, bg="#B33A3A", fg="white", font=("Arial", 10, "bold"),
          relief="flat", padx=14, cursor="hand2").pack(side="right", padx=(6, 20), pady=10)
tk.Button(header, text="Home", command=go_home, bg="#475B75", fg="white", font=("Arial", 10, "bold"),
          relief="flat", padx=14, cursor="hand2").pack(side="right", padx=6, pady=10)
settings_button = tk.Button(header, text="Settings", command=open_settings, bg="#475B75", fg="white",
                            font=("Arial", 10, "bold"), relief="flat", padx=14, cursor="hand2", state="disabled")
settings_button.pack(side="right", padx=6, pady=10)
tk.Button(header, text="Password", command=open_password_window, bg="#475B75", fg="white",
          font=("Arial", 10, "bold"), relief="flat", padx=14, cursor="hand2").pack(side="right", padx=6, pady=10)
user_label = tk.Label(header, text="", font=("Arial", 10, "bold"), fg="#B7C9DF", bg="#172A45")
user_label.pack(side="right", padx=15)
cards = {}
card_row = tk.Frame(main_frame, bg=BG)
card_row.grid(row=1, column=0, columnspan=3, sticky="ew", padx=8, pady=(8, 2))
create_card("EVENTS PROCESSED", "events", "#42B8FF")
create_card("THREATS DETECTED", "alerts", "#FFB84D")
create_card("IPs BLOCKED", "blocked", "#FF6262")
create_card("ATTACKS STOPPED", "dropped", "#C084FC")
create_card("THREAT LEVEL", "level", "#4ADE80")
titles = ["INPUT", "DASHBOARD", "OUTPUT"]
for i in range(3):
    tk.Label(main_frame, text=titles[i], font=("Arial", 11, "bold"), fg="#42B8FF", bg=BG).grid(row=2, column=i, sticky="w", padx=14, pady=(6, 0))
input_frame = tk.Frame(main_frame, bg=PANEL, width=290)
input_frame.grid(row=3, column=0, sticky="ns", padx=(10, 6), pady=6)
input_frame.pack_propagate(False)
dash_frame = tk.Frame(main_frame, bg=BG)
dash_frame.grid(row=3, column=1, sticky="n", padx=6, pady=6)
output_frame = tk.Frame(main_frame, bg=BG)
output_frame.grid(row=3, column=2, sticky="nsew", padx=(6, 10), pady=6)
main_frame.columnconfigure(2, weight=1)
main_frame.rowconfigure(3, weight=1)
tk.Label(input_frame, text="Manual Event Entry", font=("Arial", 11, "bold"), fg="white", bg=PANEL).pack(pady=(12, 0))
input_label("Source IP Address")
ip_entry = tk.Entry(input_frame, width=32)
ip_entry.pack(padx=15, anchor="w")
input_label("Action Type")
action_box = ttk.Combobox(input_frame, values=["LOGIN_FAIL", "LOGIN_OK", "PORT_PROBE", "WEB_REQUEST"], state="readonly", width=29)
action_box.pack(padx=15, anchor="w")
action_box.current(0)
input_label("Detail (user name / port / URL)")
detail_entry = tk.Entry(input_frame, width=32)
detail_entry.pack(padx=15, anchor="w")
input_label("Repeat (times)")
times_entry = tk.Entry(input_frame, width=32)
times_entry.pack(padx=15, anchor="w")
times_entry.insert(0, "1")
create_button(input_frame, "ANALYZE EVENT", analyze_manual_event, "#147DCA").pack(fill="x", padx=15, pady=(14, 4))
result_label = tk.Label(input_frame, text="", font=("Arial", 9, "bold"), bg=PANEL, wraplength=255, justify="left")
result_label.pack(anchor="w", padx=15)
tk.Label(input_frame, text="Tip: LOGIN_FAIL repeated 5 times = Brute Force", font=("Arial", 8), fg="#8FA7C2", bg=PANEL).pack(anchor="w", padx=15, pady=(2, 0))
tk.Label(input_frame, text="Automatic Input", font=("Arial", 11, "bold"), fg="white", bg=PANEL).pack(pady=(18, 4))
start_button = create_button(input_frame, "Start Monitoring", toggle_monitoring, "#178B68")
start_button.pack(fill="x", padx=15, pady=3)
timer_label = tk.Label(input_frame, text="", font=("Arial", 8), fg="#8FA7C2", bg=PANEL)
timer_label.pack(anchor="w", padx=15)
create_button(input_frame, "Load Log File", load_log_file, "#147DCA").pack(fill="x", padx=15, pady=3)
create_button(input_frame, "Reset Everything", reset_all, "#475B75").pack(fill="x", padx=15, pady=(14, 3))
threat_canvas = create_chart("THREATS BY TYPE", 160)
risk_canvas = create_chart("IPs BY RISK LEVEL", 94)
top_canvas = create_chart("TOP RISKY IPs (RISK SCORE)", 116)
timeline_canvas = create_chart("LIVE ATTACK TIMELINE", 76)
small_title(output_frame, "Detected Threats (double-click to trace)")
filter_bar = tk.Frame(output_frame, bg=BG)
filter_bar.pack(fill="x", pady=(0, 4))
tk.Label(filter_bar, text="Filter (IP, threat, MITRE, status):", font=("Arial", 9), fg="#B7C9DF", bg=BG).pack(side="left")
filter_entry = tk.Entry(filter_bar, width=24)
filter_entry.pack(side="left", padx=6)
filter_entry.bind("<KeyRelease>", lambda e: refresh_alerts_table())
columns = ("Time", "IP Address", "Threat", "Score", "Risk", "MITRE", "Status")
widths = (60, 95, 115, 40, 55, 65, 80)
alerts_table = ttk.Treeview(output_frame, columns=columns, show="headings", height=7)
for i in range(len(columns)):
    alerts_table.heading(columns[i], text=columns[i])
    alerts_table.column(columns[i], width=widths[i], anchor="center")
alerts_table.tag_configure("Critical", foreground="#D62828")
alerts_table.tag_configure("High", foreground="#E76F00")
alerts_table.tag_configure("Medium", foreground="#B08900")
alerts_table.tag_configure("Closed", foreground="#808080")
alerts_table.bind("<Double-1>", trace_ip)
alerts_table.pack(fill="x")
button_row = tk.Frame(output_frame, bg=BG)
button_row.pack(fill="x", pady=6)
create_button(button_row, "Trace Selected IP", trace_ip, "#7255B7").pack(side="left", padx=(0, 6))
create_button(button_row, "False Positive", mark_false_positive, "#475B75").pack(side="left")
export_row = tk.Frame(output_frame, bg=BG)
export_row.pack(fill="x", pady=(0, 4))
create_button(export_row, "Save TXT", save_report, "#178B68").pack(side="left", padx=(0, 6))
create_button(export_row, "Export CSV", export_csv, "#178B68").pack(side="left", padx=(0, 6))
create_button(export_row, "Export PDF", export_pdf, "#178B68").pack(side="left")
small_title(output_frame, "Live Traffic Log")
live_log = tk.Listbox(output_frame, height=6, bg="#0A1220", fg="#7CFC9A", font=("Consolas", 9), borderwidth=0, highlightthickness=0)
live_log.pack(fill="x")
blocked_title_row = tk.Frame(output_frame, bg=BG)
blocked_title_row.pack(fill="x", pady=(6, 2))
tk.Label(blocked_title_row, text="Blocked IPs", font=("Arial", 10, "bold"), fg="#B7C9DF", bg=BG).pack(side="left")
create_button(blocked_title_row, "Unblock Selected", unblock_selected, "#475B75").pack(side="right")
blocked_list = tk.Listbox(output_frame, height=4, bg="#0A1220", fg="#FF9B9B", font=("Consolas", 9), borderwidth=0, highlightthickness=0)
blocked_list.pack(fill="x")

# App shuru: passwords load, dashboard tayyar, phir window chalti rehti hai
load_users()
update_dashboard()
tick_timeline()
root.mainloop()
