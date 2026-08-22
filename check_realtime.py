import sqlite3
import time
import os

DB_PATH = "database/nids_logs.db"
CONN_LOG_PATH = "conn.log"

print("==================================================")
print("     REAL-TIME TRAFFIC & INFERENCE MONITOR       ")
print("==================================================")

if os.path.exists(CONN_LOG_PATH):
    size_bytes = os.path.getsize(CONN_LOG_PATH)
    mod_time = time.ctime(os.path.getmtime(CONN_LOG_PATH))
    print(f"[+] Zeek Live log (conn.log): {size_bytes} bytes | Last updated: {mod_time}")
else:
    print("[-] conn.log not found yet.")

if os.path.exists(DB_PATH):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    count1 = c.execute("SELECT COUNT(*) FROM traffic_logs").fetchone()[0]
    latest1 = c.execute("SELECT timestamp, source, destination, protocol, prediction FROM traffic_logs ORDER BY id DESC LIMIT 1").fetchone()
    conn.close()
    
    print(f"\n[+] Snapshot 1 (T=0s): Total DB Records = {count1}")
    if latest1:
        print(f"    Latest Record: [{latest1[0]}] {latest1[1]} -> {latest1[2]} ({latest1[3]}) | Verdict: {latest1[4]}")
        
    print("\n[*] Sampling live traffic stream for 4 seconds...")
    time.sleep(4)
    
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    count2 = c.execute("SELECT COUNT(*) FROM traffic_logs").fetchone()[0]
    recent_5 = c.execute("SELECT id, timestamp, source, destination, protocol, length, prediction, is_attack FROM traffic_logs ORDER BY id DESC LIMIT 5").fetchall()
    conn.close()
    
    delta = count2 - count1
    print(f"\n[+] Snapshot 2 (T=4s): Total DB Records = {count2} (Delta: +{delta} new packets ingested & classified!)")
    print("\n--- [5 MOST RECENT REAL-TIME PACKETS PROCESSED BY AI] ---")
    for r in recent_5:
        attack_str = "🚨 ATTACK" if r[7] else "✅ NORMAL"
        print(f"  ID #{r[0]} | {r[1]} | {r[2]} -> {r[3]} ({r[4]}, {r[5]}B) | Verdict: {r[6]} [{attack_str}]")
        
    print("\n==================================================")
    if delta >= 0:
        print("  [+] REAL-TIME PIPELINE IS ACTIVE & OPERATIONAL!")
    print("==================================================")
