import os
import time
import shutil
import sqlite3
import argparse

# Configuration
def load_dotenv(filepath=".env"):
    if os.path.exists(filepath):
        with open(filepath, "r") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    key, val = line.split("=", 1)
                    os.environ[key.strip()] = val.strip()

load_dotenv()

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
        print(f"[Cloud Recovery] S3 Client unavailable ({e}). Operating in Local Mirror mode.")
        return None

def backup_to_cloud():
    """Uploads local state files and database snapshot to Cloud Storage / Mirror."""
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
            print(f"  [+] [Local Mirror] Synced: {filename}")
            
            # AWS S3 Upload (If configured)
            if s3:
                try:
                    s3.upload_file(filepath, AWS_BUCKET_NAME, f"backups/{timestamp}_{filename}")
                    s3.upload_file(filepath, AWS_BUCKET_NAME, f"latest/{filename}")
                    print(f"  [+] [AWS S3] Uploaded to s3://{AWS_BUCKET_NAME}/latest/{filename}")
                except Exception as err:
                    print(f"  [!] S3 Upload Error for {filename}: {err}")
        else:
            print(f"  [-] Warning: File '{filepath}' not found. Skipping.")

def restore_from_cloud():
    """Restores database and model artifacts from the cloud/mirror snapshot."""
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
                print(f"  [+] [AWS S3] Restored: {filename}")
                restored = True
            except Exception as err:
                print(f"  [!] S3 Download failed for {filename}: {err}")
                
        # 2. Fallback to Local Cloud Mirror
        if not restored:
            latest_mirror = os.path.join(LOCAL_CLOUD_MIRROR_DIR, f"latest_{filename}")
            if os.path.exists(latest_mirror):
                shutil.copy2(latest_mirror, filepath)
                print(f"  [+] [Local Mirror] Restored: {filename}")
                restored = True
                
        if not restored:
            print(f"  [-] Could not restore {filename}. Local copy remains unchanged.")

def send_heartbeat():
    """Sends periodic health status to remote supervisor service if configured."""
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
