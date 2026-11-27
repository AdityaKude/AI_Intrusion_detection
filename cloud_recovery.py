"""
Cloud Recovery & Backup Module (Stub)
Provides local backup functionality for the NIDS database and models.
Cloud providers (AWS S3, GCP, Azure) can be configured via environment variables.
"""
import os
import shutil
import time

BACKUP_DIR = "backups"
os.makedirs(BACKUP_DIR, exist_ok=True)

def send_heartbeat():
    """Periodic heartbeat — logs system alive status."""
    pass  # Silent no-op for background thread

def backup_to_cloud():
    """
    Create a local backup of the database and model files.
    Copies critical files to the backups/ directory with a timestamp.
    """
    timestamp = time.strftime('%Y%m%d_%H%M%S')
    files_to_backup = [
        "database/nids_logs.db",
        "rf_model_multi.pkl",
        "scaler_multi.pkl",
        "encoder_multi.pkl",
    ]

    backed_up = []
    for src in files_to_backup:
        if os.path.exists(src):
            dest = os.path.join(BACKUP_DIR, f"{timestamp}_{os.path.basename(src)}")
            shutil.copy2(src, dest)
            backed_up.append(os.path.basename(src))

    if backed_up:
        print(f"[Backup] Local backup created: {', '.join(backed_up)} → {BACKUP_DIR}/")
    else:
        print("[Backup] No files found to back up.")

    return {"backed_up": backed_up, "timestamp": timestamp}
