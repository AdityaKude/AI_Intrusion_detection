# 🚀 AI-NIDS V2 Startup Guide

This document contains the exact steps and commands required to launch the complete Zeek-Integrated Network Intrusion Detection & Prevention System. You will need to open **three separate terminal windows** to run the system authentically.

---

### 🟢 Terminal 1: Start the Python AI Engine (Windows PowerShell)
This script loads the Machine Learning models, listens for incoming packets, hosts the Web Dashboard, and logs threats to the SQLite database.

1. Open **Windows PowerShell**.
2. Navigate to your project folder (if not already there):
   ```powershell
   cd C:\Users\kudea\OneDrive\Desktop\Major\AI-Based-Network-IDS_ML-DL
   ```
3. Activate your virtual environment and run the V2 script:
   ```powershell
   .\venv\Scripts\Activate.ps1
   python zeek_nids_v2_advanced.py
   ```
*(Leave this terminal running in the background).*

---

### 🟢 Terminal 2: Start the Stateful Sniffer (Ubuntu / WSL)
This script actively tracks the entire network state across your physical network card and hands the packets directly to Python.

1. Open your **Ubuntu (Linux)** terminal.
2. Navigate directly into the shared Windows project folder:
   ```bash
   cd /mnt/c/Users/kudea/OneDrive\Desktop\Major\AI-Based-Network-IDS_ML-DL
   ```
3. Start the Zeek engine (requires your Linux password). The `-C` flag forces it to accept traffic natively without checksum errors:
   ```bash
   sudo /opt/zeek/bin/zeek -C -i eth0
   ```
*(Leave this terminal running. Zeek is now successfully dumping live traffic into `conn.log`).*

---

### 🟢 The Live Dashboard
Now that both backend engines are feeding each other, you can visually monitor the network. Simply open your web browser to:
**http://127.0.0.1:5000**

---

### 🟢 Terminal 3: The Threat-Hunting Database (Windows PowerShell)
If you close the browser and want to historically verify exactly what IP addresses attacked you (or see which IPs were automatically banned by the IPS Firewall), you can query your permanent logs at any time.

1. Open a **new Windows PowerShell tab**.
2. Navigate to the project folder (if not already there):
   ```powershell
   cd C:\Users\kudea\OneDrive\Desktop\Major\AI-Based-Network-IDS_ML-DL
   ```
3. Run the Database Viewer:
   ```powershell
   python view_db.py
   ```
*(This instantly outputs incredibly clean Pandas dataframes detailing every tracked attack!)*

---
### 🛠️ Optional: How to Simulate an Attack for Demos
If you are doing a presentation and want to mathematically prove the system catches anomalies:

1. Open a **second Ubuntu terminal**.
2. To test the `Probe` AI Classification (A massive Nmap port sweep):
   ```bash
   sudo nmap -sS -p 1-1000 127.0.0.1
   ```
3. To test the `DoS` AI Classification (A massive Ping Flood):
   ```bash
   sudo ping -f -s 65000 -c 1000 127.0.0.1
   ```
*(Note to catch `127.0.0.1` internal attacks exactly like these, you must change your command in Terminal 2 to `sudo /opt/zeek/bin/zeek -C -i lo`, because `eth0` ignores internal traffic!).*
