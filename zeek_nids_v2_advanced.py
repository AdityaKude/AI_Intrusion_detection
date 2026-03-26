import os
import json
import time
import threading
import sqlite3
from collections import deque
import pandas as pd
import numpy as np
import joblib
from flask import Flask, render_template, jsonify, request

app = Flask(__name__)

# ==========================================
# 1. DATABASE SETUP (Permanent Threat Hunting)
# ==========================================
DB_NAME = "database/nids_logs.db"

def init_db():
    conn = sqlite3.connect(DB_NAME)
    c = conn.cursor()
    # Permanent Traffic Log Table
    c.execute('''CREATE TABLE IF NOT EXISTS traffic_logs
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  timestamp TEXT, source TEXT, destination TEXT, 
                  protocol TEXT, length INTEGER, prediction TEXT, is_attack BOOLEAN)''')
    
    # Active Firewall Blocks Table
    c.execute('''CREATE TABLE IF NOT EXISTS active_blocks
                 (ip TEXT PRIMARY KEY, reason TEXT, timestamp TEXT)''')
    
    conn.commit()
    conn.close()

init_db()

# ==========================================
# 2. MACHINE LEARNING ENGINE
# ==========================================
print("[*] Loading Advanced V2 Zeek Models...")
scaler = joblib.load("scaler_multi.pkl")
encoder = joblib.load("encoder_multi.pkl")
rf_model = joblib.load("rf_model_multi.pkl")

# Scikit-Learn version compatibility patch
if not hasattr(rf_model, 'monotonic_cst'):
    rf_model.monotonic_cst = None
for est in rf_model.estimators_:
    if getattr(est, 'monotonic_cst', 'missing') == 'missing':
        est.monotonic_cst = None

# Live Data Storage for fast UI
live_logs = deque(maxlen=100)
stats = {
    "total_captured": 0, "normal_traffic": 0, "attacks_detected": 0,
    "ips_blocked": 0, "protocol_distribution": {"tcp": 0, "udp": 0, "icmp": 0},
}

# ==========================================
# 3. ACTIVE PREVENTION & ALERTING (IPS & Webhooks)
# ==========================================
blocked_ips_cache = set()
attack_counts_per_ip = {} # Track repeated attacks from IPs

def trigger_webhook_alert(source_ip, attack_type):
    """
    Automated Alerting System placeholder.
    This function could make a requests.post() to Slack/Discord/Twilio SMS.
    """
    alert_msg = f"[CRITICAL SECURITY ALERT] Multiple {attack_type} attacks detected from {source_ip}! Engaging IPS..."
    print(f"\n{alert_msg}\n")
    
    # Writing to a dedicated critical alerts file
    with open("security_alerts.log", "a") as f:
        f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} - {alert_msg}\n")

def block_attacker_ip(ip, reason):
    """
    Active Intrusion Prevention System (IPS).
    Automatically blocks an IP if it acts maliciously too many times.
    """
    if ip in blocked_ips_cache:
        return # Already blocked
    
    blocked_ips_cache.add(ip)
    stats["ips_blocked"] += 1
    
    # Save block to permanent database
    conn = sqlite3.connect(DB_NAME)
    c = conn.cursor()
    c.execute("INSERT OR IGNORE INTO active_blocks (ip, reason, timestamp) VALUES (?, ?, ?)", 
              (ip, reason, time.strftime('%H:%M:%S')))
    conn.commit()
    conn.close()
    
    # Natively trigger the webhook alert
    trigger_webhook_alert(ip, reason)
    
    # Windows Firewall / Linux iptables Placeholder!
    print(f"[FW-IPS] Successfully blacklisted {ip} at the Firewall level for: {reason}")
    print(f"[FW-IPS] Simulated Execution: iptables -A INPUT -s {ip} -j DROP")

# ==========================================
# 4. ZEEK STATEFUL FEATURE ENGINE
# ==========================================
class ZeekStatefulExtractor:
    def __init__(self, time_window=2.0):
        self.time_window = time_window
        self.history = deque()

    def extract(self, ts, src_ip, dst_ip, src_port, dst_port, state, basic_features):
        self.history.append((float(ts), src_ip, dst_ip, src_port, dst_port, state))
        while self.history and (float(ts) - self.history[0][0]) > self.time_window:
            self.history.popleft()
            
        same_host = [x for x in self.history if x[2] == dst_ip]
        same_srv = [x for x in same_host if x[4] == dst_port]
        
        count = max(1, len(same_host))
        srv_count = max(1, len(same_srv))
        
        syn_errors = len([x for x in same_host if x[5] in ['S0', 'S1', 'S2', 'S3']])
        srv_syn_errors = len([x for x in same_srv if x[5] in ['S0', 'S1', 'S2', 'S3']])
        rej_errors = len([x for x in same_host if x[5] == 'REJ'])
        srv_rej_errors = len([x for x in same_srv if x[5] == 'REJ'])
        
        serror_rate = syn_errors / count
        srv_serror_rate = srv_syn_errors / srv_count
        rerror_rate = rej_errors / count
        srv_rerror_rate = srv_rej_errors / srv_count
        
        same_srv_rate = srv_count / count
        diff_srv_rate = (count - srv_count) / count
        
        distinct_hosts_srv = len(set(x[1] for x in same_srv))
        srv_diff_host_rate = (distinct_hosts_srv - 1) / srv_count if srv_count > 0 else 0.0
        
        basic_features.update({
            'count': count, 'srv_count': srv_count, 'serror_rate': serror_rate,
            'srv_serror_rate': srv_serror_rate, 'rerror_rate': rerror_rate,
            'srv_rerror_rate': srv_rerror_rate, 'same_srv_rate': same_srv_rate,
            'diff_srv_rate': diff_srv_rate, 'srv_diff_host_rate': srv_diff_host_rate,
            'dst_host_count': min(255, count * 10), 'dst_host_srv_count': min(255, srv_count * 10),
            'dst_host_same_srv_rate': same_srv_rate, 'dst_host_diff_srv_rate': diff_srv_rate,
            'dst_host_same_src_port_rate': 0.0, 'dst_host_srv_diff_host_rate': srv_diff_host_rate,
            'dst_host_serror_rate': serror_rate, 'dst_host_srv_serror_rate': srv_serror_rate,
            'dst_host_rerror_rate': rerror_rate, 'dst_host_srv_rerror_rate': srv_rerror_rate,
        })
        return basic_features

def live_preprocess(dataframe):
    cat_cols = ['protocol_type', 'service', 'flag']
    num_cols = [col for col in dataframe.columns if col not in cat_cols + ['outcome', 'level']]
    encoded = pd.DataFrame(encoder.transform(dataframe[cat_cols]))
    encoded.columns = encoder.get_feature_names_out(cat_cols)
    dataframe = dataframe.drop(cat_cols, axis=1).reset_index(drop=True)
    dataframe = pd.concat([dataframe, encoded], axis=1)
    dataframe[num_cols] = scaler.transform(dataframe[num_cols])
    return dataframe

def follow_zeek_log(log_file):
    with open(log_file, 'r') as f:
        f.seek(0, os.SEEK_END)
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.05)
                continue
            if line.startswith("#"): continue
            yield line

def check_threat_intelligence(ip):
    """
    Threat Intelligence API Integration (CTI).
    In production, you would run requested.get("https://api.abuseipdb.com/api/v2/check"...).
    Here we simulate checking an internal blacklist cache.
    """
    known_bad_subnets = ["192.168.1.999"] # Mock example
    if ip in known_bad_subnets:
        return True
    return False

def zeek_listener():
    log_path = "conn.log"
    if not os.path.exists(log_path):
        open(log_path, 'a').close()
    
    print(f"\n[*] Started Advanced V2 Zeek Live Core on {log_path}...")
    print("[*] IPS Engine Online | Database Logging Online | Threat Intel Caching Online\n")
    
    extractor = ZeekStatefulExtractor(time_window=2.0)
    valid_services = list(encoder.categories_[1]) 
    valid_flags = list(encoder.categories_[2])

    for line in follow_zeek_log(log_path):
        fields = line.strip().split('\t')
        if len(fields) < 12: continue
        
        ts, uid, src, sport, dst, dport, proto, service, dur, orig_bytes, resp_bytes, state = fields[:12]
        
        # 4. THREAT INTEL CHECK BEFORE ML PROCESSING
        if check_threat_intelligence(src) or src in blocked_ips_cache:
            # Drop the packet immediately, do not waste GPU/CPU calculating ML models!
            continue
            
        try:
            ts = float(ts)
            dur = float(dur) if dur != '-' else 0.0
            src_bytes = int(orig_bytes) if orig_bytes != '-' else 0
            dst_bytes = int(resp_bytes) if resp_bytes != '-' else 0
        except ValueError: continue
            
        service = service if service != '-' else "private"
        if service not in valid_services: service = "private" 
        if state not in valid_flags: state = "SF"
        proto = proto if proto in ['tcp', 'udp', 'icmp'] else 'tcp'

        basic_features = {
            'duration': dur, 'protocol_type': proto, 'service': service, 'flag': state,
            'src_bytes': src_bytes, 'dst_bytes': dst_bytes, 'land': 1 if src == dst and sport == dport else 0,
            'wrong_fragment': 0, 'urgent': 0, 'hot': 0, 'num_failed_logins': 0, 
            'logged_in': 1 if service in ['http', 'https'] else 0,
            'num_compromised': 0, 'root_shell': 0, 'su_attempted': 0, 'num_root': 0,
            'num_file_creations': 0, 'num_shells': 0, 'num_access_files': 0, 'num_outbound_cmds': 0,
            'is_host_login': 0, 'is_guest_login': 0,
        }
        
        full_features = extractor.extract(ts, src, dst, sport, dport, state, basic_features)
        
        proto_safe = proto.lower()
        if proto_safe in stats["protocol_distribution"]:
            stats["protocol_distribution"][proto_safe] += 1
        stats["total_captured"] += 1
        
        # INFERENCE
        df = pd.DataFrame([full_features])
        try:
            processed_df = live_preprocess(df)
            prediction = rf_model.predict(processed_df)[0]
        except Exception as e: 
            print(f"Prediction Error: {e}")
            continue
            
        result_label = prediction
        is_attack = bool(result_label != "Normal")
        
        if not is_attack:
            stats["normal_traffic"] += 1
        else:
            stats["attacks_detected"] += 1
            # 3. IPS LOGIC: Track multiple attacks from same IP
            attack_counts_per_ip[src] = attack_counts_per_ip.get(src, 0) + 1
            if attack_counts_per_ip[src] >= 3:
                # If they attack 3 times, black-list them immediately!
                block_attacker_ip(src, result_label)

        timestamp = time.strftime('%H:%M:%S')
        log_entry = {
            "timestamp": timestamp, "source": src, "destination": dst,
            "protocol": proto.upper(), "length": src_bytes + dst_bytes,
            "prediction": result_label, "is_attack": is_attack
        }
        live_logs.appendleft(log_entry)
        
        # 1. DATABASE LOGGING
        conn = sqlite3.connect(DB_NAME)
        c = conn.cursor()
        c.execute("INSERT INTO traffic_logs (timestamp, source, destination, protocol, length, prediction, is_attack) VALUES (?, ?, ?, ?, ?, ?, ?)",
                  (timestamp, src, dst, proto.upper(), src_bytes + dst_bytes, result_label, is_attack))
        conn.commit()
        conn.close()

# ================================
# ROUTES
# ================================
capture_active = True

@app.route("/", methods=["GET"])
def dashboard():
    return render_template("index.html")

@app.route("/api/live_stats", methods=["GET"])
def get_live_stats():
    return jsonify({
        "stats": stats,
        "recent_logs": list(live_logs)[:20] if capture_active else [] 
    })

@app.route("/api/toggle_capture", methods=["POST"])
def toggle_capture():
    global capture_active
    data = request.json
    capture_active = data.get("active", False)
    return jsonify({"status": "success", "capture_active": capture_active})

if __name__ == "__main__":
    t = threading.Thread(target=zeek_listener, daemon=True)
    t.start()
    app.run(host="0.0.0.0", port=5000, debug=True, use_reloader=False)
