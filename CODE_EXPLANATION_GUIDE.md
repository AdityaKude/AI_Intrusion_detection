# 🧠 Master Code Explanation Guide (V2 Engine)

This document provides a line-by-line conceptual breakdown of exactly how your core system (`zeek_nids_v2_advanced.py`, `xai_explainer.py`, `cloud_recovery.py`) operates. You can use this guide to confidently explain your code during project presentations or academic defenses.

---

### 1. Database Initialization (`init_db`)
```python
def init_db():
    # ... connects to sqlite3 ...
```
**How it works:** When the script boots, it immediately creates or connects to a local SQLite database (`nids_logs.db`). It ensures two tables exist: `traffic_logs` (to record every packet's AI prediction) and `active_blocks` (to record hackers intercepted by the IPS). This guarantees that even if you close the terminal, your threat-hunting history is permanently saved.

### 2. Loading the AI Models & Patching
```python
scaler = joblib.load("scaler_multi.pkl")
encoder = joblib.load("encoder_multi.pkl")
rf_model = joblib.load("rf_model_multi.pkl")

if not hasattr(rf_model, 'monotonic_cst'):
    rf_model.monotonic_cst = None
```
**How it works:** We load your pre-trained Random Forest model, the Data Scaler, and the One-Hot Encoder from disk into RAM for zero-latency access. 
*The Patch:* Because you trained the model on an older version of Python/Scikit-Learn but are running it on a modern version, the script actively "monkey-patches" (injects) a missing mathematical attribute called `monotonic_cst` into every Decision Tree so that the modern library doesn't crash when running `.predict()`.

### 3. The Active IPS Engine (`block_attacker_ip`)
```python
def block_attacker_ip(ip, reason):
    blocked_ips_cache.add(ip)
    # ... logs to DB and triggers alerts ...
```
**How it works:** This is your Intrusion Prevention System. The engine secretly tracks how many times a specific IP address has thrown an anomalous packet (like a `DoS` or `Probe`). Once an IP strikes 3 times, this function is triggered. It adds the IP to a high-speed RAM blacklist (`blocked_ips_cache`) to drop future packets instantly, writes the threat to the database, and triggers an automated Webhook/Security Alert file.

### 4. The KDD Mathematics (`ZeekStatefulExtractor`)
```python
class ZeekStatefulExtractor:
    def __init__(self, time_window=2.0):
        self.time_window = time_window
        self.history = deque()
```
**How it works:** The NSL-KDD dataset requires complex mathematical features like `"How many times did this IP connect in the last 2 seconds?"`. Zeek cannot provide this natively. 
This class maintains a high-speed `deque` (a sliding memory queue) representing exactly the last 2 seconds of network time. Every time a new packet arrives, it deletes expired packets from the queue, then loops through the active queue to calculate advanced statistics like `serror_rate` (SYN error rate) and `srv_count` perfectly mirroring the KDD dataset structure.

### 5. Translating for the AI (`live_preprocess`)
```python
def live_preprocess(dataframe):
    # ... applies encoder and scaler ...
```
**How it works:** Artificial Intelligence cannot understand words like "TCP" or "HTTP". This function takes the raw packet details and pushes them through the `encoder` (turning words into binary 1s and 0s) and the `scaler` (shrinking massive payload numbers like 65,000 bytes into decimals between 0.0 and 1.0) so the Random Forest doesn't get mathematically overwhelmed.

### 6. The Sniffer Loop (`follow_zeek_log` & `zeek_listener`)
```python
def follow_zeek_log(log_file):
    f.seek(0, os.SEEK_END)
    # ... yields new lines ...
```
**How it works:** This acts identically to the Linux `tail -f` command. It scrolls to the absolute bottom of Zeek's `conn.log` file and waits in an infinite loop. The exact millisecond Zeek finishes inspecting a packet and writes a new line to the file, this function grabs it and drops it into the `zeek_listener` function for the AI to process.

### 7. The Flask API & Live Dashboard
```python
@app.route("/api/live_stats", methods=["GET"])
```
**How it works:** While the massive background Thread runs the AI, the main Python application runs a Flask Web Server on port 5000. It opens a data pipe at `/api/live_stats`. The Javascript running inside `index.html` on your browser secretly pings this URL multiple times a second. Flask responds with a JSON dictionary containing the last 20 network connections, which the browser instantly paints onto your screen (turning red if the `is_attack` flag is true). 

### 8. Explainable AI (XAI) Engine (`explain_prediction`)
```python
def explain_prediction(raw_features, processed_df, rf_model):
    # ... computes tree feature importances ...
```
**How it works:** To eliminate the "black box" nature of AI decisions, the XAI engine calculates decision-path contributions across the Random Forest trees. It extracts the top mathematical factors driving an attack verdict (e.g. `srv_count 85.8%`) and generates a plain-English explanation of why the packet was classified as an anomaly.

### 9. Dual-Tier Cloud Recovery Engine (`cloud_recovery.py`)
```python
def backup_to_cloud():
    # ... backups to AWS S3 and local mirror ...
```
**How it works:** Maintains an automated backup and disaster recovery vault for SQLite logs, trained Random Forest `.pkl` models, feature scalers, and encoders. When AWS credentials exist in `.env`, it uploads timestamped snapshots directly to your **AWS S3 Bucket** (`nids-cloud-aditya-2026`). If operating offline, it seamlessly falls back to [cloud_vault_mirror/](file:///c:/Users/kudea/OneDrive/Desktop/Major/AI-Based-Network-IDS_ML-DL/cloud_vault_mirror). On startup, it auto-detects missing state and heals itself before launching.

### 10. Native Scapy Packet Capture (`scapy_live_sniffer`)
```python
def scapy_live_sniffer():
    from scapy.all import sniff, IP, TCP, UDP
```
**How it works:** Uses Scapy and Npcap raw network drivers on Windows to sniff real packets from your physical Wi-Fi / Ethernet interface in real time. It extracts source/destination IPs, ports, payload sizes, and TCP state flags (`SF`, `S0`, `REJ`) and feeds them into `conn.log`.

### 11. CTI & Webhook Alerting (`check_threat_intelligence` & `trigger_webhook_alert`)
```python
def trigger_webhook_alert(source_ip, attack_type):
    # ... sends HTTP POST to Discord & Slack webhooks ...
```
**How it works:** When an attacker IP is blocked by the IPS, this function makes asynchronous HTTP POST calls to your configured **Discord** and **Slack** webhooks, pushing real-time security alerts to administrator chat channels while querying AbuseIPDB for external threat reputation scores.
