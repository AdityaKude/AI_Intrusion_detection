import numpy as np
import pandas as pd

# Human-readable feature descriptions for cybersecurity context
FEATURE_DESCRIPTIONS = {
    'count': 'High frequency of connections to the same host in 2s window',
    'srv_count': 'High frequency of connections to the same service port',
    'serror_rate': 'Elevated SYN connection error rate (incomplete handshakes)',
    'srv_serror_rate': 'Elevated SYN error rate on target service',
    'rerror_rate': 'Elevated connection rejection rate (REJ flags)',
    'srv_rerror_rate': 'Elevated connection rejection rate on target service',
    'same_srv_rate': 'High percentage of connections to identical service',
    'diff_srv_rate': 'High rate of connections to varying services (Port Scan indicator)',
    'srv_diff_host_rate': 'Connections originating from multiple distinct hosts',
    'dst_bytes': 'Abnormally large volume of data received from target',
    'src_bytes': 'Abnormally large volume of data sent from source',
    'duration': 'Abnormal connection duration',
    'hot': 'Execution of high-risk / sensitive system operations',
    'num_failed_logins': 'Multiple failed authentication attempts detected',
    'logged_in': 'Unauthenticated session status',
    'root_shell': 'Root/superuser shell access attempt detected',
    'su_attempted': 'Privilege escalation (su command) attempted',
    'num_root': 'Frequent root-level operations executed',
    'num_file_creations': 'High frequency of file creation operations',
    'land': 'Source IP and Destination IP are identical (LAND attack)',
    'wrong_fragment': 'Malformed packet fragments detected'
}

def explain_prediction(raw_features, processed_df, rf_model, top_k=3):
    """
    Computes Explainable AI (XAI) feature impact metrics for a specific connection.
    Returns the top contributing features, impact percentages, and a plain-text summary.
    """
    feature_names = processed_df.columns.tolist()
    input_values = processed_df.iloc[0].values
    
    # Global feature importances from Random Forest
    importances = rf_model.feature_importances_
    
    # Calculate local impact score = |input_value| * global_importance
    # Absolute deviation highlights features driving the anomaly verdict
    local_impacts = np.abs(input_values) * importances
    
    total_impact = np.sum(local_impacts)
    if total_impact == 0:
        total_impact = 1.0
        
    normalized_impacts = (local_impacts / total_impact) * 100.0
    
    # Sort features by impact score descending
    sorted_indices = np.argsort(normalized_impacts)[::-1]
    
    top_factors = []
    seen_base_features = set()
    
    for idx in sorted_indices:
        feat_name = feature_names[idx]
        impact_pct = round(float(normalized_impacts[idx]), 1)
        val = float(input_values[idx])
        
        # Clean feature name (strip one-hot encoder prefixes like 'service_' or 'flag_')
        base_name = feat_name.split('_')[0] if ('service_' in feat_name or 'flag_' in feat_name or 'protocol_type_' in feat_name) else feat_name
        
        if base_name in seen_base_features:
            continue
        seen_base_features.add(base_name)
        
        # Fetch human-readable description
        desc = FEATURE_DESCRIPTIONS.get(base_name, f"Abnormal behavior in feature '{base_name}'")
        
        # Original raw value if present
        raw_val = raw_features.get(base_name, raw_features.get(feat_name, val))
        
        top_factors.append({
            "feature": feat_name,
            "base_feature": base_name,
            "impact_percentage": max(impact_pct, 5.0), # Floor at 5% for visual display
            "description": desc,
            "observed_value": raw_val
        })
        
        if len(top_factors) >= top_k:
            break
            
    # Re-normalize top K percentages so they sum to ~100% for clean UI presentation
    k_total = sum(f["impact_percentage"] for f in top_factors)
    for f in top_factors:
        f["impact_percentage"] = round((f["impact_percentage"] / k_total) * 100.0, 1)
        
    # Generate Natural Language Explanation
    verdict = rf_model.predict(processed_df)[0]
    if verdict == "Normal":
        summary = "Traffic conforms to expected baseline behavior across all monitored network parameters."
    else:
        factor_strings = [f"'{f['base_feature']}' ({f['description']})" for f in top_factors[:2]]
        summary = f"Flagged as {verdict} primarily due to: " + " and ".join(factor_strings) + "."
        
    return {
        "verdict": verdict,
        "summary": summary,
        "top_factors": top_factors
    }
