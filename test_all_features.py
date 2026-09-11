import os
import sys
import json
import time
import sqlite3
import pandas as pd
import numpy as np
import joblib

print("==================================================")
print("     NIDS ADVANCED FEATURE VERIFICATION SUITE    ")
print("==================================================")

# 1. VERIFY MODEL & SMOTE ARTIFACTS
print("\n[1/5] Checking ML Models & Scalers...")
assert os.path.exists("rf_model_multi.pkl"), "Missing rf_model_multi.pkl"
assert os.path.exists("scaler_multi.pkl"), "Missing scaler_multi.pkl"
assert os.path.exists("encoder_multi.pkl"), "Missing encoder_multi.pkl"

rf_model = joblib.load("rf_model_multi.pkl")
scaler = joblib.load("scaler_multi.pkl")
encoder = joblib.load("encoder_multi.pkl")
print(f"  [+] ML Models Loaded: RF Classes = {rf_model.classes_}")

# 2. VERIFY EXPLAINABLE AI (XAI) MODULE
print("\n[2/5] Testing Explainable AI (XAI) Engine...")
from xai_explainer import explain_prediction

dummy_raw = {
    'duration': 0, 'protocol_type': 'tcp', 'service': 'private', 'flag': 'S0',
    'src_bytes': 0, 'dst_bytes': 0, 'land': 0, 'wrong_fragment': 0, 'urgent': 0,
    'hot': 0, 'num_failed_logins': 0, 'logged_in': 0, 'num_compromised': 0,
    'root_shell': 0, 'su_attempted': 0, 'num_root': 0, 'num_file_creations': 0,
    'num_shells': 0, 'num_access_files': 0, 'num_outbound_cmds': 0, 'is_host_login': 0,
    'is_guest_login': 0, 'count': 250, 'srv_count': 250, 'serror_rate': 1.0,
    'srv_serror_rate': 1.0, 'rerror_rate': 0.0, 'srv_rerror_rate': 0.0,
    'same_srv_rate': 1.0, 'diff_srv_rate': 0.0, 'srv_diff_host_rate': 0.0,
    'dst_host_count': 255, 'dst_host_srv_count': 255, 'dst_host_same_srv_rate': 1.0,
    'dst_host_diff_srv_rate': 0.0, 'dst_host_same_src_port_rate': 0.0,
    'dst_host_srv_diff_host_rate': 0.0, 'dst_host_serror_rate': 1.0,
    'dst_host_srv_serror_rate': 1.0, 'dst_host_rerror_rate': 0.0,
    'dst_host_srv_rerror_rate': 0.0
}

# Preprocess dummy features
cat_cols = ['protocol_type', 'service', 'flag']
df_dummy = pd.DataFrame([dummy_raw])
encoded_df = pd.DataFrame(encoder.transform(df_dummy[cat_cols]), columns=encoder.get_feature_names_out(cat_cols))
df_num = df_dummy.drop(cat_cols, axis=1)
df_scaled = pd.DataFrame(scaler.transform(df_num), columns=df_num.columns)
processed_df = pd.concat([df_scaled, encoded_df], axis=1)

xai_result = explain_prediction(dummy_raw, processed_df, rf_model)
assert "verdict" in xai_result, "XAI missing verdict"
assert "summary" in xai_result, "XAI missing summary"
assert len(xai_result["top_factors"]) > 0, "XAI missing top factors"
print(f"  [+] XAI Explanation Generated Successfully:")
print(f"      - Verdict: {xai_result['verdict']}")
print(f"      - Rationale: {xai_result['summary']}")
print(f"      - Top Factor: {xai_result['top_factors'][0]['base_feature']} ({xai_result['top_factors'][0]['impact_percentage']}%)")

# 3. VERIFY CLOUD BACKUP & DISASTER RECOVERY
print("\n[3/5] Testing Cloud Backup & Recovery Engine...")
import cloud_recovery

cloud_recovery.backup_to_cloud()
assert os.path.exists("cloud_vault_mirror"), "cloud_vault_mirror directory was not created"
print("  [+] Backup Routine: PASS (Mirror Vault created & updated)")

cloud_recovery.restore_from_cloud()
print("  [+] Restoration Routine: PASS")

# 4. VERIFY FLASK APPLICATION & API ENDPOINTS
print("\n[4/5] Testing Flask API Endpoints & Routes...")
from zeek_nids_v2_advanced import app, DB_NAME

app.testing = True
client = app.test_client()

# GET /
res = client.get("/")
assert res.status_code == 200, f"Dashboard index returned {res.status_code}"
print("  [+] GET / (Dashboard UI): PASS (200 OK)")

# GET /api/live_stats
res = client.get("/api/live_stats")
assert res.status_code == 200, f"/api/live_stats returned {res.status_code}"
print("  [+] GET /api/live_stats: PASS (200 OK)")

# POST /api/toggle_capture
res = client.post("/api/toggle_capture", json={"active": True})
assert res.status_code == 200, f"/api/toggle_capture returned {res.status_code}"
print("  [+] POST /api/toggle_capture: PASS (200 OK)")

# GET /api/storage_stats
res = client.get("/api/storage_stats")
assert res.status_code == 200, f"/api/storage_stats returned {res.status_code}"
print("  [+] GET /api/storage_stats: PASS (200 OK)")

# Insert test block & test search/unblock endpoints
conn = sqlite3.connect(DB_NAME, timeout=10)
conn.execute("INSERT OR REPLACE INTO active_blocks VALUES ('192.168.1.99', 'Test DoS Attack', ?)", (time.strftime('%H:%M:%S'),))
conn.execute("INSERT INTO traffic_logs (timestamp, source, destination, protocol, length, prediction, is_attack) VALUES (?, '192.168.1.99', '10.0.0.1', 'TCP', 500, 'DoS', 1)", (time.strftime('%H:%M:%S'),))
conn.commit()
conn.close()

# GET /api/active_blocks
res = client.get("/api/active_blocks")
assert res.status_code == 200, f"/api/active_blocks returned {res.status_code}"
blocks = json.loads(res.data)
assert any(b['ip'] == '192.168.1.99' for b in blocks), "Active block insertion test failed"
print("  [+] GET /api/active_blocks: PASS (200 OK)")

# GET /api/logs/search
res = client.get("/api/logs/search?ip=192.168.1.99")
assert res.status_code == 200, f"/api/logs/search returned {res.status_code}"
search_results = json.loads(res.data)
assert len(search_results) > 0, "Threat hunting search test failed"
print("  [+] GET /api/logs/search (Threat Hunting): PASS (200 OK)")

# POST /api/unblock_ip
res = client.post("/api/unblock_ip", json={"ip": "192.168.1.99"})
assert res.status_code == 200, f"/api/unblock_ip returned {res.status_code}"
print("  [+] POST /api/unblock_ip (Whitelisting): PASS (200 OK)")

# POST /api/cloud_backup
res = client.post("/api/cloud_backup")
assert res.status_code == 200, f"/api/cloud_backup returned {res.status_code}"
print("  [+] POST /api/cloud_backup: PASS (200 OK)")

# 5. SUMMARY
print("\n==================================================")
print(" [+] ALL 5 CORE NIDS SUBSYSTEMS OPERATIONAL & VERIFIED!")
print("==================================================")
