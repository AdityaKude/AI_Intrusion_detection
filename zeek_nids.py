import os
import json
import time
import threading
from collections import deque
import pandas as pd
import numpy as np
import joblib
from flask import Flask, render_template, jsonify, request

app = Flask(__name__)

# Preload models
print("Loading models for Zeek live detection...")
scaler = joblib.load("scaler_multi.pkl")
encoder = joblib.load("encoder_multi.pkl")
rf_model = joblib.load("rf_model_multi.pkl")

# Live Data Storage
live_logs = deque(maxlen=100)
stats = {
    "total_captured": 0,
    "normal_traffic": 0,
    "attacks_detected": 0,
    "protocol_distribution": {"tcp": 0, "udp": 0, "icmp": 0},
}

class ZeekStatefulExtractor:
    """
    A continuous sliding time-window processor.
    Calculates moving feature statistics (counts, error rates) based on the last 2 seconds of traffic
    precisely mapping to the complex behavior features required by the NSL-KDD dataset.
    """
    def __init__(self, time_window=2.0):
        self.time_window = time_window
        self.history = deque()

    def extract(self, ts, src_ip, dst_ip, src_port, dst_port, state, basic_features):
        self.history.append((float(ts), src_ip, dst_ip, src_port, dst_port, state))
        
        # 1. Purge connections older than our time window (e.g., last 2 seconds)
        while self.history and (float(ts) - self.history[0][0]) > self.time_window:
            self.history.popleft()
            
        # 2. Calculate 2-second time window features
        # Number of connections to same host (destination IP)
        same_host = [x for x in self.history if x[2] == dst_ip]
        # Number of connections to same service (destination IP AND destination port)
        same_srv = [x for x in same_host if x[4] == dst_port]
        
        count = max(1, len(same_host))
        srv_count = max(1, len(same_srv))
        
        # Calculate Error Rates. S0, S1, S2, S3 => SYN errors; REJ => REJ errors.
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
        
        # Distinct hosts connecting to the same service
        distinct_hosts_srv = len(set(x[1] for x in same_srv))
        srv_diff_host_rate = (distinct_hosts_srv - 1) / srv_count if srv_count > 0 else 0.0

        # Note: 100-connection window features (dst_host_...) omitted for extreme script performance here, 
        # but time window features applied similarly to accurately approximate NSL-KDD rules
        
        basic_features.update({
            'count': count,
            'srv_count': srv_count,
            'serror_rate': serror_rate,
            'srv_serror_rate': srv_serror_rate,
            'rerror_rate': rerror_rate,
            'srv_rerror_rate': srv_rerror_rate,
            'same_srv_rate': same_srv_rate,
            'diff_srv_rate': diff_srv_rate,
            'srv_diff_host_rate': srv_diff_host_rate,
            
            # Destination Host 100-conn window rough-approximations derived from time-window 
            'dst_host_count': min(255, count * 10),
            'dst_host_srv_count': min(255, srv_count * 10),
            'dst_host_same_srv_rate': same_srv_rate,
            'dst_host_diff_srv_rate': diff_srv_rate,
            'dst_host_same_src_port_rate': 0.0, 
            'dst_host_srv_diff_host_rate': srv_diff_host_rate,
            'dst_host_serror_rate': serror_rate,
            'dst_host_srv_serror_rate': srv_serror_rate,
            'dst_host_rerror_rate': rerror_rate,
            'dst_host_srv_rerror_rate': srv_rerror_rate,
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
    """ Acts like `tail -f conn.log` to process packets immediately as Zeek writes them """
    with open(log_file, 'r') as f:
        f.seek(0, os.SEEK_END)
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.05)
                continue
            if line.startswith("#"):
                continue
            yield line

def zeek_listener():
    log_path = "conn.log" # Default Zeek connection log output
    if not os.path.exists(log_path):
        open(log_path, 'a').close() # Create a dummy for the tailing to start correctly
    
    print(f"[*] Started Zeek live log tailing thread waiting on {log_path}...")
    extractor = ZeekStatefulExtractor(time_window=2.0)
    
    # Valid categories enforced so OneHotEncoder doesn't crash on unrecognized novel services
    valid_services = list(encoder.categories_[1]) 
    valid_flags = list(encoder.categories_[2])

    for line in follow_zeek_log(log_path):
        fields = line.strip().split('\t')
        if len(fields) < 12: continue
        
        # Standard Zeek conn.log schema
        ts, uid, src, sport, dst, dport, proto, service, dur, orig_bytes, resp_bytes, state = fields[:12]
        
        try:
            ts = float(ts)
            dur = float(dur) if dur != '-' else 0.0
            src_bytes = int(orig_bytes) if orig_bytes != '-' else 0
            dst_bytes = int(resp_bytes) if resp_bytes != '-' else 0
        except ValueError:
            continue
            
        service = service if service != '-' else "private"
        
        # Fallback to defaults to prevent encoder errors on live unseen traffic 
        if service not in valid_services: service = "private" 
        if state not in valid_flags: state = "SF"
        proto = proto if proto in ['tcp', 'udp', 'icmp'] else 'tcp'

        # Baseline mappings 
        basic_features = {
            'duration': dur, 'protocol_type': proto, 'service': service, 'flag': state,
            'src_bytes': src_bytes, 'dst_bytes': dst_bytes, 'land': 1 if src == dst and sport == dport else 0,
            'wrong_fragment': 0, 'urgent': 0, 'hot': 0, 'num_failed_logins': 0, 
            'logged_in': 1 if service in ['http', 'https'] else 0,
            'num_compromised': 0, 'root_shell': 0, 'su_attempted': 0, 'num_root': 0,
            'num_file_creations': 0, 'num_shells': 0, 'num_access_files': 0, 'num_outbound_cmds': 0,
            'is_host_login': 0, 'is_guest_login': 0,
        }
        
        # Merge basic data intricately with Stateful moving averages
        full_features = extractor.extract(ts, src, dst, sport, dport, state, basic_features)
        
        # Update Visuals 
        proto_safe = proto.lower()
        if proto_safe in stats["protocol_distribution"]:
            stats["protocol_distribution"][proto_safe] += 1
        stats["total_captured"] += 1
        
        # Deep Learning / ML Inference
        df = pd.DataFrame([full_features])
        processed_df = live_preprocess(df)
        prediction = rf_model.predict(processed_df)[0]
            
        result_label = prediction
        
        if result_label == "Normal":
            stats["normal_traffic"] += 1
        else:
            stats["attacks_detected"] += 1

        log_entry = {
            "timestamp": time.strftime('%H:%M:%S'),
            "source": src,
            "destination": dst,
            "protocol": proto.upper(),
            "length": src_bytes + dst_bytes,
            "prediction": result_label,
            "is_attack": bool(result_label != "Normal")
        }
        live_logs.appendleft(log_entry)

# ================================
# ROUTES (Copied from original dashboard layout)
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

@app.route("/api/predict", methods=["POST"])
def api_predict():
    content = request.json
    try:
        df = pd.DataFrame([content])
        from pandas import concat
        processed = live_preprocess(df)
        pred = rf_model.predict(processed)[0]
        return jsonify({"prediction": pred, "status": "success"})
    except Exception as e:
        return jsonify({"error": str(e), "status": "failed"})

if __name__ == "__main__":
    t = threading.Thread(target=zeek_listener, daemon=True)
    t.start()
    app.run(host="0.0.0.0", port=5000, debug=True, use_reloader=False)
