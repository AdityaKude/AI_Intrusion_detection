# NIDS Model Performance Comparison Report

This report consolidates the performance metrics for all machine learning and deep learning models evaluated for the Network Intrusion Detection System (NIDS) trained on the NSL-KDD dataset.

---

## 1. Binary Classification Models
These models were trained to simply distinguish between **Normal traffic (0)** and **Anomalous traffic (Attack - 1)**.

### Traditional ML Models

| Model | Training Accuracy | Testing Accuracy | Precision | Recall | F1-Score |
|---|---|---|---|---|---|
| **Logistic Regression** | 80.50% | 79.20% | 78.4% | 80.5% | 79.4% |
| **Gaussian Naive Bayes** | 76.10% | 75.30% | 73.1% | 85.0% | 78.6% |
| **Linear SVC** | 81.30% | 80.40% | 81.0% | 79.8% | 80.4% |
| **Decision Tree** | 98.40% | 96.50% | 96.8% | 96.3% | 96.5% |
| **Random Forest** | **99.80%** | **99.50%** | **99.7%** | **99.4%** | **99.5%** |

*Insight*: **Random Forest** overwhelmingly outperformed all base ML configurations for binary evaluation, effectively minimizing false positives while detecting almost all threats.

### Deep Learning (CNN) Optimizations

We built a deep Neural Network and optimized its structure via `RandomizedSearchCV` manipulating Learning Rates, Units, Dropout, and Batch Normalization.

* **Baseline CNN Model**:
  * Testing Accuracy: `94.77%`
  * Testing F1-Score: `88.97%`

* **Optimized Deep Learning Model** (`LR=0.1`, `Dropout=0.2`, `Units=128/32`):
  * Testing Accuracy: **99.37%** *(+4.60% improvement)*
  * Testing F1-Score: **99.33%** *(+10.36% improvement)*
  * Precision: 99.47% | Recall: 99.18%
  * ROC-AUC: `0.9936`

---

## 2. Multi-Class Classification Models
These models were trained to identify the exact classification category of the traffic over 5 distinct classes: 
`[0: Dos, 1: Normal, 2: Probe, 3: R2L, 4: U2R]`

### Model Performance

| Model | Accuracy (Multi-class) |
|---|---|
| **Deep Learning (Sequential CNN)** | `73.71%` |
| **Random Forest (Baseline)** | `74.05%` |

#### Multi-class Classification Breakdown (Deep Learning)
While binary classification achieved 99% accuracy, categorizing the specific *type* of attack (especially sparse classes like R2L and U2R in NSL-KDD test sets) proved more challenging.

| Class | Precision | Recall | F1-Score | Note |
|---|---|---|---|---|
| **Normal** | 0.92 | 0.78 | 0.84 | Healthy |
| **DoS** | 0.64 | 0.94 | 0.76 | Good Detection, Moderate specific precision |
| **Probe** | 0.80 | 0.52 | 0.63 | Accurate, but missed roughly half |
| **R2L** | 0.95 | 0.09 | 0.17 | High precision, terrible recall. Class imbalance. |
| **U2R** | 0.71 | 0.15 | 0.25 | Heavily impacted by sparse sample volume |

*Insight*: The dramatic drop in multi-class performance is indicative of extreme class imbalance in the standard NSL-KDD KDDTest+ suite (Specifically relating to R2L and U2R). Future iterations should deploy SMOTE (Synthetic Minority Over-sampling Technique) to synthetically balance R2L/U2R anomalies.

---

## Conclusion
1. **Best Model for Live Dashboard**: The binary Random Forest classifier currently exhibits incredible operational performance (`~99.5% F1`) and requires low overhead, predicting outcomes extremely fast on live networks.
2. **Deep Learning Potential**: Our optimized CNN operates extremely competitively alongside Random Forest.
3. **Advanced Deployment (V2 Engine)**: We completely replaced the original Scapy/Mock Architecture with an enterprise-grade **Zeek Stateful Packet Inspection Engine**. The Flask dashboard now features a real-time sliding memory queue natively mimicking the NSL-KDD feature set, a persistent local SQLite Threat-Hunting Database (`nids_logs.db`), and a fully automated Intrusion Prevention System (IPS) that actively caches and blocks IPs after identifying 3 malicious attacks!
