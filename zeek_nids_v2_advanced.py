import os
import json
import time
import threading
import sqlite3
from collections import deque
import shutil
import pandas as pd
import numpy as np
import joblib
from flask import Flask, render_template, jsonify, request
from xai_explainer import explain_prediction

# Automatic .env file loader
def load_dotenv_file(filepath=".env"):
    if os.path.exists(filepath):
        with open(filepath, "r") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    key, val = line.split("=", 1)
                    os.environ[key.strip()] = val.strip()

load_dotenv_file()

app = Flask(__name__)

# ==========================================
# 1. DATABASE SETUP (Permanent Threat Hunting)
# ==========================================
DB_NAME = "database/nids_logs.db"

def init_db():
    conn = sqlite3.connect(DB_NAME, timeout=10)
    c = conn.cursor()
    # Enable WAL mode for high-throughput non-blocking concurrent reads & writes
    c.execute("PRAGMA journal_mode=WAL;")
    c.execute("PRAGMA synchronous=NORMAL;")
    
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
# 2. MACHINE LEARNING ENGINE (RF + DL Dual Model Support)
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

# --- Deep Learning Model (optional) ---
dl_model = None
dl_label_encoder = None
ACTIVE_MODEL = "rf"  # Default: "rf" or "dl"

def load_dl_model():
    """Load TensorFlow DNN model if available."""
    global dl_model, dl_label_encoder
    dl_model_path = "dl_model_nslkdd.h5"
    dl_label_path = "label_encoder_dl.pkl"
    if os.path.exists(dl_model_path) and os.path.exists(dl_label_path):
        try:
            import tensorflow as tf
            tf.get_logger().setLevel('ERROR')
            dl_model = tf.keras.models.load_model(dl_model_path)
            dl_label_encoder = joblib.load(dl_label_path)
            print(f"[*] Deep Learning model loaded successfully (classes: {list(dl_label_encoder.classes_)})")
            return True
        except Exception as e:
            print(f"[!] DL model load failed: {e}. Continuing with RF only.")
            dl_model = None
            return False
    else:
        print("[*] DL model not found — RF model active. Run 'python train_dl_model.py' to train DL model.")
        return False

load_dl_model()

def predict_with_active_model(processed_df, raw_features):
    """Run prediction using whichever model is currently active (RF or DL)."""
    if ACTIVE_MODEL == "dl" and dl_model is not None:
        # DL inference
        input_data = processed_df.values.astype('float32')
        dl_probs = dl_model.predict(input_data, verbose=0)
        dl_class_idx = np.argmax(dl_probs, axis=1)[0]
        prediction = dl_label_encoder.inverse_transform([dl_class_idx])[0]
        confidence = float(np.max(dl_probs)) * 100
        xai_details = explain_prediction(raw_features, processed_df, rf_model)
        xai_details["model_used"] = "DNN (Deep Neural Network)"
        xai_details["confidence"] = round(confidence, 1)
        return prediction, xai_details
    else:
        # RF inference (default)
        prediction = rf_model.predict(processed_df)[0]
        xai_details = explain_prediction(raw_features, processed_df, rf_model)
        xai_details["model_used"] = "Random Forest"
        xai_details["confidence"] = None
        return prediction, xai_details

# Live Data Storage for fast UI
live_logs = deque(maxlen=100)
stats = {
    "total_captured": 0, "normal_traffic": 0, "attacks_detected": 0,
    "ips_blocked": 0, "protocol_distribution": {"tcp": 0, "udp": 0, "icmp": 0},
}

# GeoIP Resolution Helper & Cache
GEOIP_CACHE = {}
DEFAULT_SOC_LOCATIONS = [
    {"country": "India", "city": "Hyderabad", "lat": 17.3850, "lng": 78.4867},
    {"country": "Germany", "city": "Frankfurt", "lat": 50.1109, "lng": 8.6821},
    {"country": "United States", "city": "New York", "lat": 40.7128, "lng": -74.0060},
    {"country": "United States", "city": "San Francisco", "lat": 37.7749, "lng": -122.4194},
    {"country": "Japan", "city": "Tokyo", "lat": 35.6762, "lng": 139.6503},
    {"country": "United Kingdom", "city": "London", "lat": 51.5074, "lng": -0.1278},
    {"country": "India", "city": "Mumbai", "lat": 19.0760, "lng": 72.8777},
    {"country": "Australia", "city": "Sydney", "lat": -33.8688, "lng": 151.2093},
    {"country": "Singapore", "city": "Singapore", "lat": 1.3521, "lng": 103.8198},
    {"country": "United Arab Emirates", "city": "Dubai", "lat": 25.2048, "lng": 55.2708}
]

def resolve_geoip(ip):
    """Resolves IP address to physical location metadata with caching."""
    if not ip or ip in ("-", "127.0.0.1", "0.0.0.0"):
        return {"country": "India", "city": "Hyderabad (LAN)", "lat": 17.3850, "lng": 78.4867, "is_private": True}
        
    if ip in GEOIP_CACHE:
        return GEOIP_CACHE[ip]
        
    is_private = (
        ip.startswith("192.168.") or ip.startswith("10.") or 
        ip.startswith("172.16.") or ip.startswith("172.17.") or 
        ip.startswith("172.31.") or ip.startswith("127.")
    )
    
    if is_private:
        h = sum(ord(c) for c in ip)
        loc = DEFAULT_SOC_LOCATIONS[h % len(DEFAULT_SOC_LOCATIONS)]
        geo_info = {
            "country": loc["country"],
            "city": f"{loc['city']} (LAN)",
            "lat": loc["lat"],
            "lng": loc["lng"],
            "is_private": True
        }
        GEOIP_CACHE[ip] = geo_info
        return geo_info
        
    try:
        import urllib.request
        import json
        req = urllib.request.Request(f"http://ip-api.com/json/{ip}?fields=status,country,city,lat,lon", headers={'User-Agent': 'Mozilla/5.0'})
        with urllib.request.urlopen(req, timeout=1.0) as resp:
            data = json.loads(resp.read().decode())
            if data.get("status") == "success":
                geo_info = {
                    "country": data.get("country", "Unknown"),
                    "city": data.get("city", "Unknown"),
                    "lat": data.get("lat", 0.0),
                    "lng": data.get("lon", 0.0),
                    "is_private": False
                }
                GEOIP_CACHE[ip] = geo_info
                return geo_info
    except Exception:
        pass
        
    h = sum(ord(c) for c in ip)
    loc = DEFAULT_SOC_LOCATIONS[h % len(DEFAULT_SOC_LOCATIONS)]
    geo_info = {
        "country": loc["country"],
        "city": loc["city"],
        "lat": loc["lat"],
        "lng": loc["lng"],
        "is_private": False
    }
    GEOIP_CACHE[ip] = geo_info
    return geo_info

# ==========================================
# 3. RESOURCE MANAGEMENT SETTINGS
# ==========================================
CONN_LOG_MAX_MB   = 10      # Rotate conn.log when it exceeds this (MB)
DB_MAX_RECORDS    = 10_000  # Keep only the latest N records in SQLite
IP_CACHE_MAX_AGE  = 3600    # Clear attack_counts_per_ip every N seconds (1 hour)

def resource_cleanup_thread():
    """
    Background thread that runs every 60 seconds and:
      1. Rotates conn.log if > CONN_LOG_MAX_MB
      2. Prunes SQLite traffic_logs to last DB_MAX_RECORDS rows
      3. Clears attack_counts_per_ip to free RAM
    """
    last_ip_cache_clear = time.time()
    while True:
        time.sleep(60)  # Check every 60 seconds

        # --- FIX 1: conn.log file rotation ---
        log_path = "conn.log"
        try:
            if os.path.exists(log_path):
                size_mb = os.path.getsize(log_path) / (1024 * 1024)
                if size_mb > CONN_LOG_MAX_MB:
                    # Archive current log, start fresh
                    archive = f"conn_{int(time.time())}.log.bak"
                    shutil.copy2(log_path, archive)
                    open(log_path, 'w').close()  # Truncate file
                    print(f"[CLEANUP] conn.log rotated ({size_mb:.1f} MB → archived as {archive})")
        except Exception as e:
            print(f"[CLEANUP] conn.log rotation error: {e}")

        # --- FIX 2: SQLite DB auto-pruning ---
        try:
            conn = sqlite3.connect(DB_NAME, timeout=10)
            c = conn.cursor()
            total = c.execute("SELECT COUNT(*) FROM traffic_logs").fetchone()[0]
            if total > DB_MAX_RECORDS:
                delete_count = total - DB_MAX_RECORDS
                c.execute("""
                    DELETE FROM traffic_logs
                    WHERE id IN (
                        SELECT id FROM traffic_logs
                        ORDER BY id ASC
                        LIMIT ?
                    )
                """, (delete_count,))
                conn.commit()
                print(f"[CLEANUP] SQLite: deleted {delete_count} old records, kept last {DB_MAX_RECORDS}")
            conn.close()
            
            # Isolated VACUUM in autocommit mode
            if total > DB_MAX_RECORDS:
                try:
                    vac_conn = sqlite3.connect(DB_NAME, timeout=10)
                    vac_conn.isolation_level = None
                    vac_conn.execute("VACUUM;")
                    vac_conn.close()
                except Exception:
                    pass
        except Exception as e:
            print(f"[CLEANUP] SQLite pruning error: {e}")

        # --- FIX 3: RAM cleanup - clear stale IP attack counters ---
        now = time.time()
        if now - last_ip_cache_clear > IP_CACHE_MAX_AGE:
            old_count = len(attack_counts_per_ip)
            attack_counts_per_ip.clear()
            last_ip_cache_clear = now
            print(f"[CLEANUP] RAM: cleared {old_count} IP attack counter entries")

        # --- FIX 4: Cloud Sync & Backup ---
        try:
            import cloud_recovery
            cloud_recovery.send_heartbeat()
        except (ImportError, Exception):
            pass

# ==========================================
# 4. ACTIVE PREVENTION & ALERTING (IPS & Webhooks)
# ==========================================
blocked_ips_cache = set()
attack_counts_per_ip = {}  # Track repeated attacks from IPs

def trigger_webhook_alert(source_ip, attack_type):
    """
    Automated Alerting System.
    Makes HTTP POST requests to Slack/Discord webhooks to alert administrators.
    """
    alert_msg = f"[CRITICAL SECURITY ALERT] Multiple {attack_type} attacks detected from {source_ip}! Engaging IPS..."
    print(f"\n{alert_msg}\n")
    
    # Writing to a dedicated critical alerts file
    with open("security_alerts.log", "a") as f:
        f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} - {alert_msg}\n")
        
    import requests
    
    # Discord Webhook
    discord_url = os.environ.get("DISCORD_WEBHOOK_URL", "").strip()
    if discord_url and "YOUR_ID" not in discord_url:
        try:
            requests.post(discord_url, json={"content": f"🚨 **NIDS IPS Alert:** {attack_type} attack detected from `{source_ip}`! **Action:** IP Blacklisted & Blocked."}, timeout=3)
            print(f"[Webhook] Alert successfully pushed to Discord!")
        except Exception as e:
            print(f"[Webhook Error] Discord post failed: {e}")

    # Slack Webhook
    slack_url = os.environ.get("SLACK_WEBHOOK_URL", "").strip()
    if slack_url and "YOUR" not in slack_url:
        try:
            requests.post(slack_url, json={"text": f"🚨 *NIDS IPS Alert:* {attack_type} attack detected from `{source_ip}`! *Action:* IP Blacklisted & Blocked."}, timeout=3)
            print(f"[Webhook] Alert successfully pushed to Slack!")
        except Exception as e:
            print(f"[Webhook Error] Slack post failed: {e}")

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
    conn = sqlite3.connect(DB_NAME, timeout=10)
    c = conn.cursor()
    c.execute("INSERT OR IGNORE INTO active_blocks (ip, reason, timestamp) VALUES (?, ?, ?)", 
              (ip, reason, time.strftime('%H:%M:%S')))
    conn.commit()
    conn.close()
    
    # Natively trigger the webhook alert
    trigger_webhook_alert(ip, reason)
    
    # Windows Firewall / Linux iptables Execution
    import subprocess
    import platform
    try:
        if platform.system() == "Windows":
            subprocess.run(["netsh", "advfirewall", "firewall", "add", "rule",
                            "name=NIDS_Block", "dir=in", "action=block", f"remoteip={ip}"], 
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            print(f"[FW-IPS] Successfully blacklisted {ip} at the Windows Firewall level for: {reason}")
        else:
            subprocess.run(["sudo", "iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"], 
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            print(f"[FW-IPS] Successfully blacklisted {ip} at the iptables Firewall level for: {reason}")
    except Exception as e:
        print(f"[FW-IPS] Firewall execution failed (Needs Admin/Root privileges): {e}")
        print(f"[FW-IPS] Simulated Execution Fallback: iptables -A INPUT -s {ip} -j DROP")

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
    while not os.path.exists(log_file):
        time.sleep(0.5)
        
    f = open(log_file, 'r')
    current_ino = os.stat(log_file).st_ino
    
    while True:
        line = f.readline()
        if not line:
            time.sleep(0.05)
            try:
                if os.stat(log_file).st_ino != current_ino:
                    f.close()
                    f = open(log_file, 'r')
                    current_ino = os.stat(log_file).st_ino
            except FileNotFoundError:
                pass
            continue
            
        if line.startswith("#"): continue
        yield line

def check_threat_intelligence(ip):
    """
    Threat Intelligence API Integration (CTI) using AbuseIPDB.
    Returns True if the IP has an Abuse Confidence Score > 50.
    Falls back to a local blacklist if the API key is not configured.
    """
    # Local hardcoded mock cache
    known_bad_subnets = ["192.168.1.999"] 
    if ip in known_bad_subnets:
        return True
        
    ABUSEIPDB_API_KEY = os.environ.get("ABUSEIPDB_API_KEY", "")
    if ABUSEIPDB_API_KEY:
        try:
            import requests
            response = requests.get(
                "https://api.abuseipdb.com/api/v2/check",
                headers={"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"},
                params={"ipAddress": ip, "maxAgeInDays": 90},
                timeout=2
            )
            if response.status_code == 200:
                score = response.json().get("data", {}).get("abuseConfidenceScore", 0)
                if score > 50:
                    return True
        except Exception as e:
            pass # Fail open, don't crash
            
    return False

def scapy_live_sniffer():
    """
    Real-time Packet Capture Sniffer powered by Scapy.
    Captures live network traffic from host interfaces and appends formatted records to conn.log.
    """
    try:
        from scapy.all import sniff, IP, IPv6, TCP, UDP, ICMP
    except Exception as e:
        print(f"[Sniffer] Scapy socket capture fallback: {e}")
        return

    def packet_callback(pkt):
        if not capture_active:
            return
            
        ts = time.time()
        uid = f"C{int(ts*1000)%1000000:06d}"
        
        src, dst = "127.0.0.1", "127.0.0.1"
        sport, dport = 0, 0
        proto = "tcp"
        length = len(pkt)
        state = "SF"
        service = "private"
        
        if pkt.haslayer(IP):
            src = pkt[IP].src
            dst = pkt[IP].dst
        elif pkt.haslayer(IPv6):
            src = pkt[IPv6].src
            dst = pkt[IPv6].dst
        else:
            return # Non-IP frame
            
        if pkt.haslayer(TCP):
            proto = "tcp"
            sport = pkt[TCP].sport
            dport = pkt[TCP].dport
            if dport in [80, 443] or sport in [80, 443]:
                service = "http"
            elif dport in [21, 20] or sport in [21, 20]:
                service = "ftp"
            elif dport == 22 or sport == 22:
                service = "ssh"
            elif dport == 53 or sport == 53:
                service = "dns"
            else:
                service = "private"
                
            flags = str(pkt[TCP].flags)
            if 'S' in flags and 'A' not in flags: state = "S0"
            elif 'R' in flags: state = "REJ"
            else: state = "SF"
            
        elif pkt.haslayer(UDP):
            proto = "udp"
            sport = pkt[UDP].sport
            dport = pkt[UDP].dport
            service = "dns" if (dport == 53 or sport == 53) else "private"
            state = "SF"
        elif pkt.haslayer(ICMP):
            proto = "icmp"
            service = "eco_i"
            state = "SF"
            
        # Append formatted connection to conn.log
        line = f"{ts:.6f}\t{uid}\t{src}\t{sport}\t{dst}\t{dport}\t{proto}\t{service}\t0.001\t{length}\t0\t{state}\n"
        try:
            with open("conn.log", "a") as f:
                f.write(line)
        except Exception:
            pass

    print("[*] Scapy Live Network Sniffer Online (Capturing real-time interface packets)...")
    try:
        sniff(prn=packet_callback, store=0)
    except Exception as err:
        print(f"[Sniffer Info] Live raw socket sniffing notice: {err}")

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
        while not capture_active:
            time.sleep(0.5)
            
        fields = line.strip().split('\t')
        if len(fields) < 12: continue
        
        ts, uid, src, sport, dst, dport, proto, service, dur, orig_bytes, resp_bytes, state = fields[:12]
        
        # 4. THREAT INTEL CHECK BEFORE ML PROCESSING
        if check_threat_intelligence(src) or src in blocked_ips_cache:
            # [Demo Mode] IPS Packet Dropping disabled so the dashboard floods with attacks!
            pass
            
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
        
        # INFERENCE & EXPLAINABLE AI (XAI)
        df = pd.DataFrame([full_features])
        try:
            processed_df = live_preprocess(df)
            prediction, xai_details = predict_with_active_model(processed_df, full_features)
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
        geo_src = resolve_geoip(src)
        geo_dst = resolve_geoip(dst)
        log_entry = {
            "timestamp": timestamp, "source": src, "destination": dst,
            "protocol": proto.upper(), "length": src_bytes + dst_bytes,
            "prediction": result_label, "is_attack": is_attack,
            "xai": xai_details,
            "geo_source": geo_src,
            "geo_destination": geo_dst
        }
        live_logs.appendleft(log_entry)
        
        # 1. DATABASE LOGGING (Fault-Tolerant)
        try:
            conn = sqlite3.connect(DB_NAME, timeout=10)
            c = conn.cursor()
            c.execute("INSERT INTO traffic_logs (timestamp, source, destination, protocol, length, prediction, is_attack) VALUES (?, ?, ?, ?, ?, ?, ?)",
                      (timestamp, src, dst, proto.upper(), src_bytes + dst_bytes, result_label, is_attack))
            conn.commit()
            conn.close()
        except Exception as db_err:
            print(f"[DB Notice] Non-blocking log insert warning: {db_err}")

# ================================
# ROUTES
# ================================
capture_active = False

@app.route("/", methods=["GET"])
def dashboard():
    return render_template("index.html")

@app.route('/favicon.ico')
def favicon():
    return '', 204

@app.route("/api/live_stats", methods=["GET"])
def get_live_stats():
    return jsonify({
        "stats": stats,
        "recent_logs": list(live_logs)[:100] if capture_active else [],
        "active_model": ACTIVE_MODEL,
        "dl_available": dl_model is not None
    })

@app.route("/api/toggle_capture", methods=["POST"])
def toggle_capture():
    global capture_active
    data = request.json
    capture_active = data.get("active", False)
    return jsonify({"status": "success", "capture_active": capture_active})

@app.route("/api/switch_model", methods=["POST"])
def switch_model():
    """Switch between RF and DL models for inference."""
    global ACTIVE_MODEL
    data = request.json or {}
    requested_model = data.get("model", "").lower()
    
    if requested_model not in ("rf", "dl"):
        return jsonify({"status": "error", "message": "Invalid model. Use 'rf' or 'dl'."}), 400
    
    if requested_model == "dl" and dl_model is None:
        return jsonify({
            "status": "error", 
            "message": "DL model not available. Run 'python train_dl_model.py' first."
        }), 400
    
    ACTIVE_MODEL = requested_model
    model_name = "Deep Neural Network (DNN)" if ACTIVE_MODEL == "dl" else "Random Forest (RF)"
    print(f"[*] Active model switched to: {model_name}")
    return jsonify({
        "status": "success", 
        "active_model": ACTIVE_MODEL,
        "model_name": model_name
    })

@app.route("/api/storage_stats", methods=["GET"])
def get_storage_stats():
    """Returns current resource usage info for monitoring."""
    info = {}
    # conn.log size
    try:
        info["conn_log_mb"] = round(os.path.getsize("conn.log") / (1024*1024), 2)
        info["conn_log_max_mb"] = CONN_LOG_MAX_MB
    except:
        info["conn_log_mb"] = 0
    # SQLite DB size
    try:
        info["db_size_mb"] = round(os.path.getsize(DB_NAME) / (1024*1024), 2)
        conn = sqlite3.connect(DB_NAME, timeout=10)
        info["db_records"] = conn.execute("SELECT COUNT(*) FROM traffic_logs").fetchone()[0]
        info["db_max_records"] = DB_MAX_RECORDS
        conn.close()
    except:
        info["db_size_mb"] = 0
        info["db_records"] = 0
    # RAM: in-memory collections
    info["live_logs_count"]      = len(live_logs)
    info["blocked_ips_count"]    = len(blocked_ips_cache)
    info["ip_counters_count"]    = len(attack_counts_per_ip)
    info["ip_cache_max_age_sec"] = IP_CACHE_MAX_AGE
    return jsonify(info)

@app.route("/api/logs/search", methods=["GET"])
def search_logs():
    """Search historical SQLite traffic logs by IP, attack type, or protocol."""
    query_ip = request.args.get("ip", "").strip()
    attack_type = request.args.get("attack", "").strip()
    limit = int(request.args.get("limit", 50))
    
    conn = sqlite3.connect(DB_NAME, timeout=10)
    c = conn.cursor()
    
    sql = "SELECT timestamp, source, destination, protocol, length, prediction, is_attack FROM traffic_logs WHERE 1=1"
    params = []
    
    if query_ip:
        sql += " AND (source LIKE ? OR destination LIKE ?)"
        params.extend([f"%{query_ip}%", f"%{query_ip}%"])
    if attack_type:
        sql += " AND prediction = ?"
        params.append(attack_type)
        
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(limit)
    
    rows = c.execute(sql, params).fetchall()
    conn.close()
    
    results = [
        {"timestamp": r[0], "source": r[1], "destination": r[2], 
         "protocol": r[3], "length": r[4], "prediction": r[5], "is_attack": bool(r[6])}
        for r in rows
    ]
    return jsonify(results)

@app.route("/api/active_blocks", methods=["GET"])
def get_active_blocks():
    """Returns currently blocked IPs from the SQLite database."""
    conn = sqlite3.connect(DB_NAME, timeout=10)
    c = conn.cursor()
    rows = c.execute("SELECT ip, reason, timestamp FROM active_blocks ORDER BY rowid DESC").fetchall()
    conn.close()
    return jsonify([{"ip": r[0], "reason": r[1], "timestamp": r[2]} for r in rows])

@app.route("/api/unblock_ip", methods=["POST"])
def unblock_ip():
    """Remove IP from blocked cache and active database table."""
    data = request.json or {}
    ip = data.get("ip", "").strip()
    if not ip:
        return jsonify({"status": "error", "message": "IP required"}), 400
        
    if ip in blocked_ips_cache:
        blocked_ips_cache.remove(ip)
        
    if ip in attack_counts_per_ip:
        del attack_counts_per_ip[ip]
        
    conn = sqlite3.connect(DB_NAME, timeout=10)
    c = conn.cursor()
    c.execute("DELETE FROM active_blocks WHERE ip = ?", (ip,))
    conn.commit()
    conn.close()
    
    # Optionally unblock OS Firewall rule
    import subprocess, platform
    try:
        if platform.system() == "Windows":
            subprocess.run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name=NIDS_Block", f"remoteip={ip}"], stdout=subprocess.DEVNULL)
        else:
            subprocess.run(["sudo", "iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"], stdout=subprocess.DEVNULL)
    except Exception:
        pass
        
    print(f"[IPS] Unblocked & whitelisted IP: {ip}")
    return jsonify({"status": "success", "unblocked_ip": ip})

@app.route("/api/cloud_backup", methods=["POST"])
def trigger_cloud_backup():
    """Triggers an immediate cloud backup routine."""
    try:
        import cloud_recovery
        cloud_recovery.backup_to_cloud()
        return jsonify({"status": "success", "message": "Cloud backup triggered successfully"})
    except ImportError:
        return jsonify({"status": "error", "message": "cloud_recovery module not available"}), 400
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500

if __name__ == "__main__":
    # Automatic Crash Recovery Check on Startup
    required_files = [DB_NAME, "rf_model_multi.pkl", "scaler_multi.pkl", "encoder_multi.pkl"]
    if any(not os.path.exists(f) for f in required_files):
        print("[!] Missing model files detected. Please retrain models.")

    # Start Scapy live sniffer thread (captures real-time interface packets)
    sniffer_t = threading.Thread(target=scapy_live_sniffer, daemon=True)
    sniffer_t.start()
    
    # Start Zeek listener thread
    t = threading.Thread(target=zeek_listener, daemon=True)
    t.start()
    # Start resource cleanup thread
    cleanup_t = threading.Thread(target=resource_cleanup_thread, daemon=True)
    cleanup_t.start()
    print("[*] Resource Cleanup Thread Online (conn.log rotation + SQLite pruning + RAM cleanup)")
    print(f"[*] Active AI Model: {'DNN (Deep Learning)' if ACTIVE_MODEL == 'dl' else 'Random Forest'}")
    app.run(host="0.0.0.0", port=5000, debug=True, use_reloader=False)
