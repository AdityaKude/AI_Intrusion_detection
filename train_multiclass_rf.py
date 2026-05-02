import pandas as pd
import numpy as np
import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import RobustScaler, OneHotEncoder

def train_multi_model():
    print("Loading data...")
    columns = [
        'duration', 'protocol_type', 'service', 'flag', 'src_bytes', 'dst_bytes', 'land', 
        'wrong_fragment', 'urgent', 'hot', 'num_failed_logins', 'logged_in', 
        'num_compromised', 'root_shell', 'su_attempted', 'num_root', 'num_file_creations', 
        'num_shells', 'num_access_files', 'num_outbound_cmds', 'is_host_login', 
        'is_guest_login', 'count', 'srv_count', 'serror_rate', 'srv_serror_rate', 
        'rerror_rate', 'srv_rerror_rate', 'same_srv_rate', 'diff_srv_rate', 
        'srv_diff_host_rate', 'dst_host_count', 'dst_host_srv_count', 
        'dst_host_same_srv_rate', 'dst_host_diff_srv_rate', 'dst_host_same_src_port_rate', 
        'dst_host_srv_diff_host_rate', 'dst_host_serror_rate', 'dst_host_srv_serror_rate', 
        'dst_host_rerror_rate', 'dst_host_srv_rerror_rate', 'outcome', 'level'
    ]
    df = pd.read_csv("nsl-kdd/KDDTrain+.txt", names=columns)
    df.drop(['level'], axis=1, inplace=True)

    # Class mappings
    dos_attacks = ['apache2','back','land','neptune','mailbomb','pod','processtable','smurf','teardrop','udpstorm','worm']
    probe_attacks = ['ipsweep','mscan','nmap','portsweep','saint','satan']
    privilege_attacks = ['buffer_overflow','loadmodule','perl','ps','rootkit','sqlattack','xterm']
    access_attacks = ['ftp_write','guess_passwd','http_tunnel','imap','multihop','named','phf','sendmail','snmpgetattack','snmpguess','spy','warezclient','warezmaster','xlock','xsnoop']

    def map_attack(attack):
        if attack == 'normal': return 'Normal'
        if attack in dos_attacks: return 'DoS'
        if attack in probe_attacks: return 'Probe'
        if attack in privilege_attacks: return 'U2R'
        if attack in access_attacks: return 'R2L'
        return 'Normal' # Default fallback
        
    df['attack_type'] = df['outcome'].apply(map_attack)
    df.drop(['outcome'], axis=1, inplace=True)

    # Preprocessing
    cat_cols = ['protocol_type', 'service', 'flag']
    num_cols = [col for col in df.columns if col not in cat_cols + ['attack_type']]

    print("Encoding categorical...")
    encoder = OneHotEncoder(handle_unknown='ignore', sparse_output=False)
    encoded = pd.DataFrame(encoder.fit_transform(df[cat_cols]))
    encoded.columns = encoder.get_feature_names_out(cat_cols)
    joblib.dump(encoder, "encoder_multi.pkl")

    df = df.drop(cat_cols, axis=1).reset_index(drop=True)
    df = pd.concat([df, encoded], axis=1)

    print("Scaling...")
    scaler = RobustScaler()
    df[num_cols] = scaler.fit_transform(df[num_cols])
    joblib.dump(scaler, "scaler_multi.pkl")

    X = df.drop('attack_type', axis=1)
    y = df['attack_type']

    print("Applying SMOTE to balance classes (this takes a moment)...")
    from imblearn.over_sampling import SMOTE
    smote = SMOTE(random_state=42)
    X_resampled, y_resampled = smote.fit_resample(X, y)

    print("Training Multi-Class Random Forest Model... (this may take a minute)")
    rf = RandomForestClassifier(n_estimators=50, random_state=42, n_jobs=-1)
    rf.fit(X_resampled, y_resampled)
    
    print("Saving multi-class model...")
    joblib.dump(rf, "rf_model_multi.pkl")
    print("Done!")

if __name__ == "__main__":
    train_multi_model()
