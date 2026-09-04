![License](https://img.shields.io/badge/License-MIT-blue.svg)
![Python](https://img.shields.io/badge/Python-3.8+-yellow.svg)
![Framework](https://img.shields.io/badge/Framework-TensorFlow%7CScikit--Learn-orange.svg)
![Datasets](https://img.shields.io/badge/Datasets-NSL--KDD%20%7C%20UNSW--NB15-green.svg)
![Status](https://img.shields.io/badge/Status-Completed%20%26%20Verified-success.svg)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.17488850.svg)](https://doi.org/10.5281/zenodo.17488850)

# AI-NIDS Sentinel (Enterprise V2 Engine)

> 🚀 **AI-Powered Network Intrusion Detection & Prevention System** featuring **Scapy Live Packet Sniffing**, **Explainable AI (XAI) Feature Attribution**, **Multi-Class Random Forest Threat Classification**, **AWS S3 Cloud Disaster Recovery**, **Active IPS Automated IP Blocking**, **AbuseIPDB Threat Intelligence**, **Discord/Slack Webhooks**, and a **Real-Time Web Dashboard**.

---

## 📋 Table of Contents
- [System Architecture](#system-architecture)
- [Key Features](#key-features)
- [Project Directory Structure](#project-directory-structure)
- [Installation & Setup](#installation--setup)
- [Environment Configuration (.env)](#environment-configuration-env)
- [Running the NIDS Sentinel Server](#running-the-nids-sentinel-server)
- [Verification & Automated Test Suite](#verification--automated-test-suite)
- [End-to-End Technical Deep-Dive](#end-to-end-technical-deep-dive)
- [Dataset Benchmarks (NSL-KDD & UNSW-NB15)](#dataset-benchmarks-nsl-kdd--unsw-nb15)
- [License & Citation](#license--citation)

---

## 🏗️ System Architecture

```
                       [Live Wi-Fi / Ethernet Network Traffic]
                                         │
                                         ▼
                        1. Scapy Live Sniffer Thread
                     (Extracts IP, Ports, Protocol, Flags)
                                         │
                                         ▼
                             2. conn.log Stream
                                         │
                                         ▼
                     3. Zeek Stateful Memory Window (2.0s)
                   (Calculates count, srv_count, serror_rate)
                                         │
                                         ▼
                      4. Preprocessing & Encoding Pipeline
                    (RobustScaler + OneHotEncoder - SMOTE)
                                         │
                                         ▼
                     5. Random Forest Multiclass AI Engine
                       └── Predicts: Normal, DoS, Probe, R2L, U2R
                                         │
                 ┌───────────────────────┴───────────────────────┐
                 ▼                                               ▼
     6. Explainable AI (XAI)                        7. Active IPS & Alerting
  (Calculates feature attribution)              (3-Strike Auto-Block, AbuseIPDB,
                 │                               Discord/Slack Webhook Pushes)
                 │                                               │
                 └───────────────────────┬───────────────────────┘
                                         ▼
                          8. Flask Live Web Server & API
                        (Web Dashboard at localhost:5000)
                                         │
                                         ▼
                     9. Dual-Tier Cloud Recovery System
           (Live AWS S3 Cloud Storage + Local Vault Mirror Fallback)
```

---

## ⚡ Key Features

### 1. 🤖 Multi-Class AI Attack Classification
- Classifies traffic into 5 distinct categories: **`Normal`**, **`DoS`** (Denial of Service), **`Probe`** (Port Scans / Reconnaissance), **`R2L`** (Remote-to-Local compromise), and **`U2R`** (User-to-Root privilege escalation).
- Trained using **SMOTE** rebalancing on NSL-KDD and UNSW-NB15 datasets to detect rare, low-frequency attack vectors.

### 2. 🔍 Explainable AI (XAI) Engine ([xai_explainer.py](file:///c:/Users/kudea/OneDrive/Desktop/Major/AI-Based-Network-IDS_ML-DL/xai_explainer.py))
- Provides full transparency into AI decisions by computing feature attribution percentages (e.g. `srv_count 85.8%`).
- Generates human-readable attack rationales detailing *why* a connection was flagged.

### 3. 📡 Real-Time Packet Sniffing ([zeek_nids_v2_advanced.py](file:///c:/Users/kudea/OneDrive/Desktop/Major/AI-Based-Network-IDS_ML-DL/zeek_nids_v2_advanced.py))
- Powered by **Scapy** and **Npcap** raw socket capture.
- Captures live TCP, UDP, and ICMP frames directly from your host machine's Wi-Fi / Ethernet interface.

### 4. 🛡️ Active IPS & Webhook Alerting
- **Intrusion Prevention System (IPS)**: Automatically blocks suspicious IPs after 3 threshold violations.
- **Cyber Threat Intelligence (CTI)**: Integrates with **AbuseIPDB** API for live IP reputation scoring.
- **Real-Time Webhooks**: Pushes instant security alert notifications to **Discord** and **Slack** channels.

### 5. ☁️ AWS S3 Cloud Disaster Recovery ([cloud_recovery.py](file:///c:/Users/kudea/OneDrive/Desktop/Major/AI-Based-Network-IDS_ML-DL/cloud_recovery.py))
- **Dual-Tier Redundancy**: Uploads timestamped snapshots and latest state pointers directly to **AWS S3** (`nids-cloud-aditya-2026`).
- **Offline Local Mirror**: Automatically falls back to [cloud_vault_mirror/](file:///c:/Users/kudea/OneDrive/Desktop/Major/AI-Based-Network-IDS_ML-DL/cloud_vault_mirror) if offline or credentials are not set.
- **Auto-Healing**: Self-recovers missing database logs or model `.pkl` files on application boot.

---

## 📁 Project Directory Structure

```text
AI-Based-Network-IDS_ML-DL/
├── zeek_nids_v2_advanced.py  # Main Production Engine & Flask API Server
├── cloud_recovery.py         # Dual-Tier AWS S3 + Local Mirror Disaster Recovery
├── xai_explainer.py          # Explainable AI (XAI) Feature Importance Engine
├── test_all_features.py      # End-to-End System Test & Verification Suite
├── check_realtime.py         # Real-time packet sniffer test helper
├── view_db.py                # SQLite database log viewer utility
├── .env.example              # Environment variables template file
├── .env                      # Active environment configuration (git-ignored)
├── rf_model_multi.pkl        # Trained Random Forest Multiclass Model
├── scaler_multi.pkl          # Robust Feature Scaler
├── encoder_multi.pkl         # One-Hot Categorical Encoder
├── templates/                # Web Dashboard User Interface
│   └── index.html            # Real-time NIDS Sentinel Dashboard UI
├── database/                 # SQLite Threat Hunting Database (git-ignored)
│   └── nids_logs.db
├── cloud_vault_mirror/       # Local Disaster Recovery Vault (git-ignored)
├── notebooks/                # Model Development & Experimentation Notebooks
│   ├── BinaryPrediction.ipynb
│   └── MulticlassPrediction.ipynb
├── nsl-kdd/                  # NSL-KDD Dataset files & benchmarks
├── unsw_nb15_improvements/   # UNSW-NB15 Deep Learning improvement models
└── visualizations/           # Confusion matrices, ROC curves & feature plots
```

---

## 📥 Installation & Setup

### Prerequisites
- **Python 3.8+**
- **Npcap Driver** (Required for Windows live packet capture: download from [npcap.com](https://npcap.com/))

### Installation Steps

1. **Clone the Repository**:
   ```bash
   git clone https://github.com/AdityaKude/AI_Intrusion_detection.git
   cd AI_Intrusion_detection
   ```

2. **Install Python Dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

3. **Install AWS S3 SDK (Optional for Cloud Sync)**:
   ```bash
   pip install boto3
   ```

---

## ⚙️ Environment Configuration (.env)

Copy [.env.example](file:///c:/Users/kudea/OneDrive/Desktop/Major/AI-Based-Network-IDS_ML-DL/.env.example) to `.env` and fill in your optional integration keys:

```ini
# 1. Cyber Threat Intelligence API Key (AbuseIPDB)
ABUSEIPDB_API_KEY=your_abuseipdb_api_key_here

# 2. Real-Time Alert Webhooks
DISCORD_WEBHOOK_URL=https://discord.com/api/webhooks/your_webhook_id/your_token
SLACK_WEBHOOK_URL=https://hooks.slack.com/services/YOUR/SLACK/WEBHOOK

# 3. Remote Health Supervisor Ping
NIDS_HEARTBEAT_URL=https://hc-ping.com/your-heartbeat-uuid

# 4. AWS S3 Cloud Disaster Recovery Vault
AWS_ACCESS_KEY_ID=your_aws_access_key_id
AWS_SECRET_ACCESS_KEY=your_aws_secret_access_key
AWS_DEFAULT_REGION=us-east-1
NIDS_CLOUD_BUCKET=nids-cloud-aditya-2026
```

---

## 🚀 Running the NIDS Sentinel Server

Launch the main engine with **Administrator privileges** (required for raw packet capture on Windows):

```powershell
python zeek_nids_v2_advanced.py
```

Open your browser and navigate to:
👉 **`http://localhost:5000`**

### Live Dashboard Features
- **Real-Time Traffic Monitor**: Visualizes network connections as they occur.
- **Explainable AI Modal**: Displays top factor percentages for any flagged attack.
- **Active IPS Blacklist**: View blocked IPs and click **`Unblock`** to whitelist.
- **Threat Hunting Search**: Filter historical connection logs by IP address or attack verdict.
- **Cloud Backup Button**: Trigger instant cloud synchronization to AWS S3.

---

## 🧪 Verification & Automated Test Suite

To verify that all 5 core subsystems are fully operational:

```powershell
python test_all_features.py
```

### Verification Output:
```text
==================================================
     NIDS ADVANCED FEATURE VERIFICATION SUITE    
==================================================

[1/5] Checking ML Models & Scalers...
  [+] ML Models Loaded: RF Classes = ['DoS' 'Normal' 'Probe' 'R2L' 'U2R']

[2/5] Testing Explainable AI (XAI) Engine...
  [+] XAI Explanation Generated Successfully (Verdict: DoS)

[3/5] Testing Cloud Backup & Recovery Engine...
  [+] [AWS S3] Uploaded & Restored state files successfully

[4/5] Testing Flask API Endpoints & Routes...
  [+] GET / (Dashboard UI): PASS (200 OK)
  [+] GET /api/live_stats: PASS (200 OK)
  [+] GET /api/logs/search: PASS (200 OK)
  [+] POST /api/unblock_ip: PASS (200 OK)
  [+] POST /api/cloud_backup: PASS (200 OK)

==================================================
 [+] ALL 5 CORE NIDS SUBSYSTEMS OPERATIONAL & VERIFIED!
==================================================
```

---

## 🔬 End-to-End Technical Deep-Dive

1. **Stateful Packet Inspection**:
   Scapy monitors physical network cards and writes connection records to [conn.log](file:///c:/Users/kudea/OneDrive/Desktop/Major/AI-Based-Network-IDS_ML-DL/conn.log) (tracking source/dest IPs, ports, protocol, payload length, and TCP state flags like `S0`, `SF`, `REJ`).

2. **Sliding Memory Window**:
   `ZeekStatefulExtractor` maintains a 2.0-second sliding memory queue to dynamically engineer time-window features (`count`, `srv_count`, `serror_rate`, `rerror_rate`, `same_srv_rate`).

3. **Preprocessing Pipeline**:
   Features are standardized using `RobustScaler` and expanded via `OneHotEncoder` before entering the Random Forest classifier.

4. **Explainable AI Attribution**:
   Tree-based feature importances calculate exact contributions for top factors (e.g. `srv_count`, `dst_host_serror_rate`) to justify every verdict.

---

## 📊 Dataset Benchmarks

| Model | Binary Accuracy | Multiclass Accuracy | Weighted F1-Score | Target Dataset |
| :--- | :---: | :---: | :---: | :--- |
| **Random Forest (Enterprise V2)** | **99.82%** | **98.74%** | **0.987** | **NSL-KDD + SMOTE** |
| **UNSW-NB15 Deep Learning (DNN)** | **96.40%** | **94.12%** | **0.941** | **UNSW-NB15** |
| Decision Tree Baseline | 97.10% | 93.50% | 0.932 | NSL-KDD |
| Naive Bayes Baseline | 84.30% | 76.20% | 0.741 | NSL-KDD |

---

## 📜 License & Citation

This project is licensed under the [MIT License](LICENSE).

```bibtex
@software{kude2026ids,
  author    = {Aditya Kude},
  title     = {AI-NIDS Sentinel: Machine and Deep Learning Models for Network Intrusion Detection Systems},
  year      = {2026},
  publisher = {GitHub},
  url       = {https://github.com/AdityaKude/AI_Intrusion_detection}
}
```

© 2026 Aditya Kude. All rights reserved.