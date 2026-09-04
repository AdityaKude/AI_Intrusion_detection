# Security Policy

## Supported Versions

The following versions of the AI-Based Network Intrusion Detection & Prevention System (AI-NIDS Sentinel) are currently supported with security updates and feature maintenance:

| Version | Supported          |
| ------- | ------------------ |
| 2.x (Enterprise V2 Engine) | :white_check_mark: |
| 1.x (Legacy Baseline)       | :x:                |

---

## Security Architecture & Best Practices

1. **Credential Isolation (`.env`)**:
   - Never commit sensitive API keys, AWS credentials, or Webhook URLs to Git repository tracking.
   - All secret keys must reside in [.env](file:///c:/Users/kudea/OneDrive/Desktop/Major/AI-Based-Network-IDS_ML-DL/.env) (which is explicitly ignored in [.gitignore](file:///c:/Users/kudea/OneDrive/Desktop/Major/AI-Based-Network-IDS_ML-DL/.gitignore)).

2. **Least Privilege Network Access**:
   - Packet capture via Scapy raw sockets requires Administrator / root privileges. Run server instances under restricted service accounts where possible in production deployments.

3. **Cloud Vault Security**:
   - AWS S3 Buckets used for disaster recovery (`nids-cloud-aditya-2026`) should have server-side encryption (SSE-S3 or SSE-KMS) enabled and public access blocked.

---

## Reporting a Vulnerability

If you discover a potential security vulnerability or credential leak within this repository:

1. **Do not open a public GitHub issue**.
2. Contact the maintainer directly via email or security channels.
3. Provide detailed steps to reproduce the vulnerability.
4. Vulnerabilities will be addressed and patched within 48-72 hours.
