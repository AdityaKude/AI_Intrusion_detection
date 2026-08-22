# 💰 AI-NIDS Expenditure & Scalability Guide

This document outlines the financial expenditure of the AI-Based Network Intrusion Detection System (NIDS). It is divided into two sections: the cost of the current academic prototype, and the projected cost if the system were deployed at an industrial enterprise scale.

---

## 1. Current Prototype Expenditure (Academic / Research)
**Total Cost: ₹0 / $0**

The system was specifically engineered to be highly cost-effective and resource-efficient by leveraging powerful open-source technologies, free-tier APIs, and existing local hardware.

| Component | Technology Used | Cost | Justification |
| :--- | :--- | :--- | :--- |
| **Core Engine** | Python, Flask | **$0** | 100% Open-source and free to use. |
| **Machine Learning** | Scikit-Learn, XGBoost, TensorFlow | **$0** | Open-source libraries; trained on existing local hardware without renting cloud GPUs. |
| **Packet Processing** | Zeek, Scapy | **$0** | Industry-standard open-source network analysis frameworks. |
| **Datasets** | NSL-KDD, UNSW-NB15 | **$0** | Publicly available datasets for academic cybersecurity research. |
| **Threat Intel (CTI)** | AbuseIPDB API | **$0** | Utilized the Developer Free Tier (1,000 checks/day limit). |
| **Alerting** | Discord / Slack Webhooks | **$0** | Native webhook integrations are free of charge. |
| **Disaster Recovery** | AWS S3 / Backblaze B2 (Proposed) | **$0** | Fits entirely within the AWS 5GB 12-month free tier or Backblaze 10GB permanent free tier. |

---

## 2. Industrial / Enterprise Scale Projection
If this AI-NIDS were deployed in a real corporate environment (e.g., a data center analyzing gigabits of traffic per second), the architecture would need to be scaled up. 

**Estimated Monthly Cost: $2,000 - $5,000+** *(Depending on traffic volume)*

| Enterprise Requirement | Industrial Solution | Estimated Monthly Cost |
| :--- | :--- | :--- |
| **High-Compute Infrastructure** | Dedicated Cloud Servers (e.g., AWS EC2 Compute-Optimized `c6g.4xlarge`) to process thousands of packets per second without bottlenecking. | **$500 – $1,500** |
| **High-Speed Logging (SIEM)** | Replacing SQLite with Elasticsearch or Splunk to handle terabytes of traffic logs securely. | **$300 – $1,000** |
| **Commercial API Licenses** | Upgrading AbuseIPDB or VirusTotal to an Enterprise license to handle millions of IP lookups per day. | **$500 – $2,000** |
| **Continuous ML Retraining** | Renting Cloud GPUs (AWS SageMaker, NVIDIA A100s) periodically to train models on newly discovered zero-day attacks. | **$150 – $400** |
| **High Availability (HA)** | Redundant servers, load balancers, and multi-region cloud backups to ensure the security system never goes offline. | **$300 – $500** |

### 🏆 Conclusion
While deploying an AI-NIDS at an industrial scale incurs a monthly operational cost of a few thousand dollars, **it is still vastly more cost-effective than purchasing proprietary hardware firewalls** from companies like Cisco or Palo Alto, which often require upfront investments exceeding $50,000+ alongside expensive yearly software licenses.
