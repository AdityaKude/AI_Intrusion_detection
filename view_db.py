import sqlite3
import pandas as pd
import os

DB_PATH = "database/nids_logs.db"

if not os.path.exists(DB_PATH):
    print(f"Error: Could not find database file at '{DB_PATH}'")
    exit()

print("=========================================")
print("🛡️ NIDS Local Threat-Hunting Database Viewer")
print("=========================================")

# Connect to the SQLite Database
conn = sqlite3.connect(DB_PATH)

try:
    # 1. Show Network Traffic Logs
    print("\n[📊 PREVIEW: ALL RECENT NETWORK TRAFFIC LOGS]")
    traffic_df = pd.read_sql_query("SELECT * FROM traffic_logs ORDER BY id DESC LIMIT 50", conn)
    
    if traffic_df.empty:
        print(">> No connections recorded yet. Make sure Zeek and V2 script are running!")
    else:
        # Format printing slightly cleaner
        print(traffic_df.to_string(index=False))

    print("\n-----------------------------------------")
    
    # 2. Show Active Firewall Blocks
    print("\n[🚨 PREVIEW: ACTIVE IPS FIREWALL BLOCKS]")
    blocks_df = pd.read_sql_query("SELECT * FROM active_blocks", conn)
    
    if blocks_df.empty:
        print(">> Good News: No IP Addresses have been blocked by the IPS yet.")
    else:
        print("CRITICAL: The following IPs were natively blocked by your V2 Engine:")
        print(blocks_df.to_string(index=False))

except Exception as e:
    print(f"Error reading database: {e}")

finally:
    conn.close()

print("\n(Note: Showing maximum of 50 recent traffic logs to keep terminal clean.)")
