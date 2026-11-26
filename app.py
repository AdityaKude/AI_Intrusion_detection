import os
import json
import time
import threading
from collections import deque
import pandas as pd
import numpy as np
import joblib
from flask import Flask, render_template, jsonify, request
from scapy.all import sniff, IP, TCP, UDP, ICMP
from xai_explainer import explain_prediction

app = Flask(__name__)

# Preload models for speed
print("Loading models for live detection...")
scaler = joblib.load("scaler_multi.pkl")
encoder = joblib.load("encoder_multi.pkl")
rf_model = joblib.load("rf_model_multi.pkl")

# --- Deep Learning Model (optional) ---
dl_model = None
dl_label_encoder = None
ACTIVE_MODEL = "rf"  # Default: "rf" or "dl"

def load_dl_model():
    """Load TensorFlow DNN model if available."""
    global dl_model, dl_label_encoder
    if os.path.exists("dl_model_nslkdd.h5") and os.path.exists("label_encoder_dl.pkl"):
        try:
            import tensorflow as tf
            tf.get_logger().setLevel('ERROR')
            dl_model = tf.keras.models.load_model("dl_model_nslkdd.h5")
            dl_label_encoder = joblib.load("label_encoder_dl.pkl")
            print(f"[*] DL model loaded (classes: {list(dl_label_encoder.classes_)})")
            return True
        except Exception as e:
            print(f"[!] DL model load failed: {e}")
            return False
    else:
        print("[*] DL model not found — RF active. Run 'python train_dl_model.py' to train.")
        return False

load_dl_model()

def predict_with_active_model(processed_df, raw_features):
    """Run prediction using whichever model is currently active."""
    if ACTIVE_MODEL == "dl" and dl_model is not None:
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
        prediction = rf_model.predict(processed_df)[0]
        xai_details = explain_prediction(raw_features, processed_df, rf_model)
        xai_details["model_used"] = "Random Forest"
        xai_details["confidence"] = None
        return prediction, xai_details

# Live Data Storage
live_logs = deque(maxlen=100)
stats = {
    "total_captured": 0,
    "normal_traffic": 0,
    "attacks_detected": 0,
    "protocol_distribution": {"tcp": 0, "udp": 0, "icmp": 0},
}

capture_active = False

def live_preprocess(dataframe):
    cat_cols = ['protocol_type', 'service', 'flag']
    num_cols = [col for col in dataframe.columns if col not in cat_cols + ['outcome', 'level']]
    
    encoded = pd.DataFrame(encoder.transform(dataframe[cat_cols]))
    encoded.columns = encoder.get_feature_names_out(cat_cols)
    dataframe = dataframe.drop(cat_cols, axis=1).reset_index(drop=True)
    dataframe = pd.concat([dataframe, encoded], axis=1)
    
    dataframe[num_cols] = scaler.transform(dataframe[num_cols])
    return dataframe

def extract_features(packet):
    """
    Extract synthetic flow features mapped approximately to NSL-KDD
    based on individual packet for real-time demonstration purposes.
    """
    protocol_type = "tcp"
    service = "private"
    flag = "SF"
    src_bytes = 0
    dst_bytes = 0
    
    if IP in packet:
        src_bytes = len(packet[IP])
        if TCP in packet:
            protocol_type = "tcp"
            dport = packet[TCP].dport
            sport = packet[TCP].sport
            # simple service mapping
            if dport == 80 or sport == 80: service = "http"
            elif dport == 443 or sport == 443: service = "https"
            elif dport == 21 or sport == 21: service = "ftp"
            elif dport == 22 or sport == 22: service = "ssh"
            elif dport == 25 or sport == 25: service = "smtp"
            
            # flag mapping
            flags = packet[TCP].flags
            if 'S' in flags and 'A' not in flags: flag = "S0"
            elif 'R' in flags: flag = "REJ"
            elif 'F' in flags: flag = "RSTR"
                
        elif UDP in packet:
            protocol_type = "udp"
            service = "private"
            
        elif ICMP in packet:
            protocol_type = "icmp"
            service = "eco_i"
    
    # 41 features conforming precisely to NSL-KDD
    features = {
        'duration': 0, 'protocol_type': protocol_type, 'service': service, 'flag': flag, 
        'src_bytes': src_bytes, 'dst_bytes': dst_bytes, 'land': 0, 'wrong_fragment': 0, 'urgent': 0,
        'hot': 0, 'num_failed_logins': 0, 'logged_in': 0, 'num_compromised': 0, 'root_shell': 0, 
        'su_attempted': 0, 'num_root': 0, 'num_file_creations': 0, 'num_shells': 0, 
        'num_access_files': 0, 'num_outbound_cmds': 0, 'is_host_login': 0, 'is_guest_login': 0, 
        'count': 1, 'srv_count': 1, 'serror_rate': 0.0, 'srv_serror_rate': 0.0, 'rerror_rate': 0.0,
        'srv_rerror_rate': 0.0, 'same_srv_rate': 1.0, 'diff_srv_rate': 0.0, 'srv_diff_host_rate': 0.0,
        'dst_host_count': 1, 'dst_host_srv_count': 1, 'dst_host_same_srv_rate': 1.0, 
        'dst_host_diff_srv_rate': 0.0, 'dst_host_same_src_port_rate': 1.0, 
        'dst_host_srv_diff_host_rate': 0.0, 'dst_host_serror_rate': 0.0, 
        'dst_host_srv_serror_rate': 0.0, 'dst_host_rerror_rate': 0.0, 
        'dst_host_srv_rerror_rate': 0.0
    }
    
    # Basic stat update
    stats["protocol_distribution"][protocol_type] += 1
    stats["total_captured"] += 1
    
    info = {
        "src": packet[IP].src if IP in packet else "Unknown",
        "dst": packet[IP].dst if IP in packet else "Unknown",
        "protocol": protocol_type,
        "length": len(packet)
    }
    
    return features, info

def packet_callback(packet):
    if not capture_active:
        return
    
    if IP not in packet:
        return

    features, info = extract_features(packet)
    df = pd.DataFrame([features])
    processed_df = live_preprocess(df)
    
    prediction, xai_details = predict_with_active_model(processed_df, features)
    result_label = prediction
    
    if result_label == "Normal":
        stats["normal_traffic"] += 1
    else:
        stats["attacks_detected"] += 1

    log_entry = {
        "timestamp": time.strftime('%H:%M:%S'),
        "source": info["src"],
        "destination": info["dst"],
        "protocol": info["protocol"].upper(),
        "length": info["length"],
        "prediction": result_label,
        "is_attack": bool(result_label != "Normal"),
        "xai": xai_details
    }
    live_logs.appendleft(log_entry)

import random

def simulate_packet():
    protocols = ["tcp", "udp", "icmp"]
    protocol = random.choices(protocols, weights=[0.7, 0.2, 0.1])[0]
    
    services = ["http", "https", "private", "ftp", "ssh", "eco_i"]
    service = random.choice(services)
    
    flags_list = ["SF", "S0", "REJ", "RSTR", "SH"]
    flag = random.choices(flags_list, weights=[0.6, 0.2, 0.1, 0.05, 0.05])[0]

    src_bytes = int(random.expovariate(1/500))
    dst_bytes = int(random.expovariate(1/1000))
    
    # 5% chance of being an attack
    is_attack_sim = random.random() < 0.05
    if is_attack_sim:
        flag = "S0"
        service = "private"
        src_bytes = 0
        dst_bytes = 0
        
    features = {
        'duration': 0, 'protocol_type': protocol, 'service': service, 'flag': flag, 
        'src_bytes': src_bytes, 'dst_bytes': dst_bytes, 'land': 0, 'wrong_fragment': 0, 'urgent': 0,
        'hot': 0, 'num_failed_logins': 0, 'logged_in': 1 if service in ['http', 'https'] else 0,
        'num_compromised': 0, 'root_shell': 0, 
        'su_attempted': 0, 'num_root': 0, 'num_file_creations': 0, 'num_shells': 0, 
        'num_access_files': 0, 'num_outbound_cmds': 0, 'is_host_login': 0, 'is_guest_login': 0, 
        'count': random.randint(100, 200) if is_attack_sim else random.randint(1, 10), 
        'srv_count': random.randint(100, 200) if is_attack_sim else random.randint(1, 10), 
        'serror_rate': 1.0 if is_attack_sim else 0.0, 
        'srv_serror_rate': 1.0 if is_attack_sim else 0.0, 
        'rerror_rate': 0.0,
        'srv_rerror_rate': 0.0, 'same_srv_rate': 0.05 if is_attack_sim else 1.0, 
        'diff_srv_rate': 0.9 if is_attack_sim else 0.0, 
        'srv_diff_host_rate': 0.0,
        'dst_host_count': 255 if is_attack_sim else random.randint(1, 100), 
        'dst_host_srv_count': 10 if is_attack_sim else random.randint(10, 255), 
        'dst_host_same_srv_rate': 0.05 if is_attack_sim else 1.0, 
        'dst_host_diff_srv_rate': 0.9 if is_attack_sim else 0.0, 
        'dst_host_same_src_port_rate': 1.0 if is_attack_sim else random.uniform(0, 0.2), 
        'dst_host_srv_diff_host_rate': 0.0, 
        'dst_host_serror_rate': 1.0 if is_attack_sim else 0.0, 
        'dst_host_srv_serror_rate': 1.0 if is_attack_sim else 0.0, 
        'dst_host_rerror_rate': 0.0, 
        'dst_host_srv_rerror_rate': 0.0
    }
    
    info = {
        "src": f"192.168.1.{random.randint(1, 254)}",
        "dst": f"10.0.0.{random.randint(1, 254)}",
        "protocol": protocol,
        "length": src_bytes + dst_bytes + 54
    }
    
    # Process
    stats["protocol_distribution"][info["protocol"]] += 1
    stats["total_captured"] += 1

    df = pd.DataFrame([features])
    processed_df = live_preprocess(df)
    
    prediction, xai_details = predict_with_active_model(processed_df, features)
    result_label = prediction
    
    if result_label == "Normal":
        stats["normal_traffic"] += 1
    else:
        stats["attacks_detected"] += 1

    log_entry = {
        "timestamp": time.strftime('%H:%M:%S'),
        "source": info["src"],
        "destination": info["dst"],
        "protocol": info["protocol"].upper(),
        "length": info["length"],
        "prediction": result_label,
        "is_attack": bool(result_label != "Normal"),
        "xai": xai_details
    }
    live_logs.appendleft(log_entry)


def start_sniffing():
    global capture_active
    print("Started packet capturing thread (waiting for UI Start button)...")
    try:
        sniff(prn=packet_callback, store=0)
    except Exception as e:
        print(f"Scapy native sniffing failed: {e}. Falling back to Traffic Simulator...")
        while True:
            if capture_active:
                simulate_packet()
            time.sleep(random.uniform(0.1, 1.0))

# ================================
# ROUTES
# ================================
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
        "recent_logs": list(live_logs)[:20],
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
    """Switch between RF and DL models."""
    global ACTIVE_MODEL
    data = request.json or {}
    requested_model = data.get("model", "").lower()
    if requested_model not in ("rf", "dl"):
        return jsonify({"status": "error", "message": "Invalid model. Use 'rf' or 'dl'."}), 400
    if requested_model == "dl" and dl_model is None:
        return jsonify({"status": "error", "message": "DL model not available. Run 'python train_dl_model.py' first."}), 400
    ACTIVE_MODEL = requested_model
    model_name = "Deep Neural Network (DNN)" if ACTIVE_MODEL == "dl" else "Random Forest (RF)"
    return jsonify({"status": "success", "active_model": ACTIVE_MODEL, "model_name": model_name})

@app.route("/api/predict", methods=["POST"])
def api_predict():
    content = request.json
    try:
        df = pd.DataFrame([content])
        processed = live_preprocess(df)
        pred = rf_model.predict(processed)[0]
        return jsonify({"prediction": pred, "status": "success"})
    except Exception as e:
        return jsonify({"error": str(e), "status": "failed"})

if __name__ == "__main__":
    t = threading.Thread(target=start_sniffing, daemon=True)
    t.start()
    app.run(host="0.0.0.0", port=5000, debug=True, use_reloader=False)
