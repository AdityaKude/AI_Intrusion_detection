# 🛠️ NIDS/IPS Advanced Features & Cloud Recovery Implementation Guide

This guide provides step-by-step instructions and production-ready code modules to implement **Class Rebalancing (SMOTE)**, **Dashboard Threat Hunting UI**, and the **Cloud Recovery & Backup System** for your AI-Based Network Intrusion Detection & Prevention System.

---

## Table of Contents
1. [Phase 1: Model Improvements (SMOTE Class Rebalancing)](#phase-1-model-improvements-smote-class-rebalancing)
2. [Phase 2: Dashboard Threat-Hunting & Whitelist UI](#phase-2-dashboard-threat-hunting--whitelist-ui)
3. [Phase 3: Cloud Backup & Recovery System](#phase-3-cloud-backup--recovery-system)
4. [Verification & Testing Workflow](#verification--testing-workflow)

---

## Phase 1: Model Improvements (SMOTE Class Rebalancing)

### Objective
Fix the low detection rates for rare attacks (such as **R2L**, **U2R**, **Worms**, and **Backdoors**) by synthetically oversampling minority classes during model training.

### Step 1.1: Install Dependencies
Open PowerShell/Terminal in your project virtual environment:
```powershell
pip install imbalanced-learn
```

### Step 1.2: Code Implementation (`train_multiclass_smote.py`)
Create a new file `train_multiclass_smote.py` to re-train the Random Forest model using SMOTE:

```python
import pandas as pd
import numpy as np
import joblib
from imblearn.over_sampling import SMOTE
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, accuracy_score
from sklearn.preprocessing import OneHotEncoder, RobustScaler

print("[*] Loading NSL-KDD Dataset...")
train_df = pd.read_csv("nsl-kdd/KDDTrain+.txt", header=None)
test_df = pd.read_csv("nsl-kdd/KDDTest+.txt", header=None)

# Standard NSL-KDD Column Names
columns = [
    'duration', 'protocol_type', 'service', 'flag', 'src_bytes', 'dst_bytes',
    'land', 'wrong_fragment', 'urgent', 'hot', 'num_failed_logins', 'logged_in',
    'num_compromised', 'root_shell', 'su_attempted', 'num_root', 'num_file_creations',
    'num_shells', 'num_access_files', 'num_outbound_cmds', 'is_host_login',
    'is_guest_login', 'count', 'srv_count', 'serror_rate', 'srv_serror_rate',
    'rerror_rate', 'srv_rerror_rate', 'same_srv_rate', 'diff_srv_rate',
    'srv_diff_host_rate', 'dst_host_count', 'dst_host_srv_count',
    'dst_host_same_srv_rate', 'dst_host_diff_srv_rate', 'dst_host_same_src_port_rate',
    'dst_host_srv_diff_host_rate', 'dst_host_serror_rate', 'dst_host_srv_serror_rate',
    'dst_host_rerror_rate', 'dst_host_srv_rerror_rate', 'outcome', 'level'
]

train_df.columns = columns
test_df.columns = columns

# Map 41 raw attacks into 5 primary classes
attack_mapping = {
    'normal': 'Normal',
    'neptune': 'DoS', 'back': 'DoS', 'land': 'DoS', 'pod': 'DoS', 'smurf': 'DoS',
    'teardrop': 'DoS', 'mailbomb': 'DoS', 'apache2': 'DoS', 'processtable': 'DoS',
    'udpstorm': 'DoS', 'worm': 'DoS',
    'ipsweep': 'Probe', 'nmap': 'Probe', 'portsweep': 'Probe', 'satan': 'Probe',
    'mscan': 'Probe', 'saint': 'Probe',
    'ftp_write': 'R2L', 'guess_passwd': 'R2L', 'httptunnel': 'R2L', 'imap': 'R2L',
    'multihop': 'R2L', 'named': 'R2L', 'phf': 'R2L', 'sendmail': 'R2L',
    'snmpgetattack': 'R2L', 'snmpguess': 'R2L', 'spy': 'R2L', 'warezclient': 'R2L',
    'warezmaster': 'R2L', 'xlock': 'R2L', 'xsnoop': 'R2L',
    'buffer_overflow': 'U2R', 'loadmodule': 'U2R', 'perl': 'U2R', 'ps': 'U2R',
    'rootkit': 'U2R', 'sqlattack': 'U2R', 'xterm': 'U2R'
}

train_df['outcome'] = train_df['outcome'].map(attack_mapping).fillna('DoS')
test_df['outcome'] = test_df['outcome'].map(attack_mapping).fillna('DoS')

cat_cols = ['protocol_type', 'service', 'flag']
num_cols = [col for col in columns if col not in cat_cols + ['outcome', 'level']]

# Preprocessing
encoder = OneHotEncoder(handle_unknown='ignore', sparse_output=False)
scaler = RobustScaler()

encoded_train = pd.DataFrame(encoder.fit_transform(train_df[cat_cols]))
encoded_train.columns = encoder.get_feature_names_out(cat_cols)

encoded_test = pd.DataFrame(encoder.transform(test_df[cat_cols]))
encoded_test.columns = encoder.get_feature_names_out(cat_cols)

X_train = pd.concat([train_df[num_cols].reset_index(drop=True), encoded_train], axis=1)
X_test = pd.concat([test_df[num_cols].reset_index(drop=True), encoded_test], axis=1)

X_train[num_cols] = scaler.fit_transform(X_train[num_cols])
X_test[num_cols] = scaler.transform(X_test[num_cols])

y_train = train_df['outcome']
y_test = test_df['outcome']

# APPLY SMOTE OVERSAMPLING
print("[*] Applying SMOTE Oversampling on minority classes (R2L, U2R)...")
smote = SMOTE(random_state=42, k_neighbors=3)
X_train_res, y_train_res = smote.fit_resample(X_train, y_train)

print(f"[*] Resampled Class Distribution:\n{y_train_res.value_counts()}")

# Train Random Forest Classifier
print("[*] Training Random Forest Classifier on SMOTE Dataset...")
rf = RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1)
rf.fit(X_train_res, y_train_res)

# Evaluation
y_pred = rf.predict(X_test)
print(f"[*] Test Accuracy: {accuracy_score(y_test, y_pred)*100:.2f}%")
print("\nClassification Report:")
print(classification_report(y_test, y_pred))

# Save Retrained Model & Transformers
joblib.dump(scaler, "scaler_multi.pkl")
joblib.dump(encoder, "encoder_multi.pkl")
joblib.dump(rf, "rf_model_multi.pkl")
print("[+] Retrained model successfully saved to disk!")
```

---

## Phase 2: Dashboard Threat-Hunting & Whitelist UI

### Objective
Expose REST API endpoints and UI elements to allow administrators to **search historical logs** and **unblock/whitelist IP addresses** directly from the web dashboard.

### Step 2.1: Add API Endpoints to `zeek_nids_v2_advanced.py`
Add these two new routes to your main Python backend (`zeek_nids_v2_advanced.py`):

```python
@app.route("/api/logs/search", methods=["GET"])
def search_logs():
    """Search historical SQLite traffic logs by IP, attack type, or protocol."""
    query_ip = request.args.get("ip", "")
    attack_type = request.args.get("attack", "")
    limit = int(request.args.get("limit", 50))
    
    conn = sqlite3.connect(DB_NAME)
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

@app.route("/api/unblock_ip", methods=["POST"])
def unblock_ip():
    """Remove IP from blocked cache and active database table."""
    data = request.json or {}
    ip = data.get("ip")
    if not ip:
        return jsonify({"status": "error", "message": "IP required"}), 400
        
    if ip in blocked_ips_cache:
        blocked_ips_cache.remove(ip)
        
    if ip in attack_counts_per_ip:
        del attack_counts_per_ip[ip]
        
    conn = sqlite3.connect(DB_NAME)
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
```

---

## Phase 3: Cloud Backup & Recovery System

### Objective
Build a standalone module (`cloud_recovery.py`) that syncs local DB snapshots, model artifacts, and threat alerts to cloud storage (AWS S3 or Local Fallback Cloud Mirror), with automated restoration capabilities.

### Step 3.1: Create `cloud_recovery.py`

```python
import os
import time
import shutil
import sqlite3
import argparse

# S3 / Cloud Configuration
AWS_BUCKET_NAME = os.environ.get("NIDS_CLOUD_BUCKET", "nids-disaster-recovery-vault")
AWS_REGION      = os.environ.get("AWS_DEFAULT_REGION", "us-east-1")

FILES_TO_BACKUP = [
    "database/nids_logs.db",
    "rf_model_multi.pkl",
    "scaler_multi.pkl",
    "encoder_multi.pkl",
    "security_alerts.log"
]

LOCAL_CLOUD_MIRROR_DIR = "cloud_vault_mirror"

def init_cloud_client():
    """Initializes AWS S3 client if boto3 is installed and credentials exist."""
    try:
        import boto3
        s3 = boto3.client('s3', region_name=AWS_REGION)
        return s3
    except Exception as e:
        print(f"[Cloud Recovery] S3 Client unavailable ({e}). Using Local Mirror mode.")
        return None

def backup_to_cloud():
    """Uploads local state files and database snapshot to Cloud Storage."""
    print("\n[*] Starting Cloud Backup Routine...")
    os.makedirs(LOCAL_CLOUD_MIRROR_DIR, exist_ok=True)
    s3 = init_cloud_client()
    
    timestamp = time.strftime('%Y%m%d_%H%M%S')
    
    for filepath in FILES_TO_BACKUP:
        if os.path.exists(filepath):
            filename = os.path.basename(filepath)
            mirror_path = os.path.join(LOCAL_CLOUD_MIRROR_DIR, f"{timestamp}_{filename}")
            
            # Local Mirror Backup
            shutil.copy2(filepath, mirror_path)
            # Latest snapshot reference
            latest_path = os.path.join(LOCAL_CLOUD_MIRROR_DIR, f"latest_{filename}")
            shutil.copy2(filepath, latest_path)
            print(f" [+] [Local Mirror] Synced: {filename}")
            
            # AWS S3 Upload (If configured)
            if s3:
                try:
                    s3.upload_file(filepath, AWS_BUCKET_NAME, f"backups/{timestamp}_{filename}")
                    s3.upload_file(filepath, AWS_BUCKET_NAME, f"latest/{filename}")
                    print(f" [+] [AWS S3] Uploaded to s3://{AWS_BUCKET_NAME}/latest/{filename}")
                except Exception as err:
                    print(f" [!] S3 Upload Error for {filename}: {err}")
        else:
            print(f" [-] Warning: File {filepath} not found. Skipping.")

def restore_from_cloud():
    """Restores database and model artifacts from the cloud snapshot."""
    print("\n[*] Starting Disaster Recovery & Restoration Routine...")
    s3 = init_cloud_client()
    
    os.makedirs("database", exist_ok=True)
    
    for filepath in FILES_TO_BACKUP:
        filename = os.path.basename(filepath)
        restored = False
        
        # 1. Attempt AWS S3 Download
        if s3:
            try:
                s3.download_file(AWS_BUCKET_NAME, f"latest/{filename}", filepath)
                print(f" [+] [AWS S3] Restored: {filename}")
                restored = True
            except Exception as err:
                print(f" [!] S3 Download failed for {filename}: {err}")
                
        # 2. Fallback to Local Cloud Mirror
        if not restored:
            latest_mirror = os.path.join(LOCAL_CLOUD_MIRROR_DIR, f"latest_{filename}")
            if os.path.exists(latest_mirror):
                shutil.copy2(latest_mirror, filepath)
                print(f" [+] [Local Mirror] Restored: {filename}")
                restored = True
                
        if not restored:
            print(f" [-] Could not restore {filename}. File must be generated fresh.")

def send_heartbeat():
    """Sends periodic health status to remote supervisor service."""
    heartbeat_url = os.environ.get("NIDS_HEARTBEAT_URL", "")
    if heartbeat_url:
        try:
            import requests
            payload = {
                "status": "ONLINE",
                "timestamp": time.time(),
                "node_id": "NIDS_SENSOR_MAIN"
            }
            requests.post(heartbeat_url, json=payload, timeout=3)
        except Exception:
            pass

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="NIDS Cloud Backup & Disaster Recovery Engine")
    parser.add_argument("--backup", action="store_true", help="Execute immediate Cloud Backup")
    parser.add_argument("--restore", action="store_true", help="Execute Cloud Disaster Recovery")
    args = parser.parse_args()
    
    if args.backup:
        backup_to_cloud()
    elif args.restore:
        restore_from_cloud()
    else:
        parser.print_help()
```

### Step 3.2: Integrate Cloud Backup Thread into `zeek_nids_v2_advanced.py`
Add periodic cloud backup to the existing resource thread in `zeek_nids_v2_advanced.py`:

```python
# Import cloud recovery module
import cloud_recovery

def resource_cleanup_thread():
    """
    Enhanced Background thread running every 60 seconds:
      1. Rotates conn.log if > 10 MB
      2. Prunes SQLite traffic_logs
      3. Clears RAM cache
      4. Synchronizes state to Cloud (Every 15 minutes)
    """
    last_cloud_sync = time.time()
    CLOUD_SYNC_INTERVAL = 900  # 15 minutes
    
    while True:
        time.sleep(60)
        now = time.time()
        
        # --- Existing Log Rotation & Pruning ---
        # ... (Existing cleanup logic) ...
        
        # --- NEW: Periodic Cloud Sync ---
        if now - last_cloud_sync > CLOUD_SYNC_INTERVAL:
            try:
                cloud_recovery.backup_to_cloud()
                last_cloud_sync = now
            except Exception as e:
                print(f"[CLEANUP] Cloud backup sync failed: {e}")
```

---

## Verification & Testing Workflow

### 1. Test SMOTE Rebalancing Model
Run the SMOTE training script:
```powershell
python train_multiclass_smote.py
```
*Verify*: Ensure precision and recall for **R2L** and **U2R** are significantly improved.

### 2. Test Cloud Backup
Trigger an immediate cloud backup:
```powershell
python cloud_recovery.py --backup
```
*Verify*: Check that the `cloud_vault_mirror/` directory is populated with timestamped snapshots of `nids_logs.db`, models, and logs.

### 3. Test Disaster Recovery
Simulate system failure by removing your local database:
```powershell
Remove-Item database/nids_logs.db
python cloud_recovery.py --restore
```
*Verify*: Check that `database/nids_logs.db` is restored seamlessly.

### 4. Run Upgraded System
Start your advanced NIDS engine:
```powershell
python zeek_nids_v2_advanced.py
```
