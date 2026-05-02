import pandas as pd
import numpy as np
import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import RobustScaler, OneHotEncoder
import os

def train_unsw_model():
    print("Loading UNSW-NB15 data...")
    # Load training set. Adjust path if necessary
    train_path = "../nsl-kdd/UNSW_NB15_training-set.csv"
    if not os.path.exists(train_path):
        print(f"Error: {train_path} not found.")
        return

    df = pd.read_csv(train_path)

    print("Initial Data Shape:", df.shape)

    # The dataset has 'id' which is not a feature, drop it
    if 'id' in df.columns:
        df = df.drop('id', axis=1)

    # Data has 'label' (binary) and 'attack_cat' (multiclass). We will predict 'attack_cat'
    # For Normal data, the 'attack_cat' might be 'Normal'
    if 'attack_cat' in df.columns:
        df['attack_cat'] = df['attack_cat'].fillna('Normal')
        # sometimes it has trailing spaces
        df['attack_cat'] = df['attack_cat'].str.strip()
    
    y = df['attack_cat']
    
    # We drop 'label' and 'attack_cat' from features
    X_raw = df.drop(['label', 'attack_cat'], axis=1)

    # Identify categorical and numerical columns
    # In UNSW-NB15, categorical features are typically proto, service, state
    cat_cols = ['proto', 'service', 'state']
    num_cols = [col for col in X_raw.columns if col not in cat_cols]

    print("Encoding categorical features...")
    # Handle unknown categories gracefully in case test set has new ones
    encoder = OneHotEncoder(handle_unknown='ignore', sparse_output=False)
    encoded = pd.DataFrame(encoder.fit_transform(X_raw[cat_cols]))
    encoded.columns = encoder.get_feature_names_out(cat_cols)
    joblib.dump(encoder, "encoder_unsw.pkl")

    X_raw = X_raw.drop(cat_cols, axis=1).reset_index(drop=True)
    X = pd.concat([X_raw, encoded], axis=1)

    print("Scaling numerical features...")
    scaler = RobustScaler()
    X[num_cols] = scaler.fit_transform(X[num_cols])
    joblib.dump(scaler, "scaler_unsw.pkl")

    print(f"Training Multi-Class Random Forest Model on {X.shape[0]} samples... (this may take a minute)")
    # Train random forest
    rf = RandomForestClassifier(n_estimators=50, random_state=42, n_jobs=-1)
    rf.fit(X, y)
    
    print("Saving UNSW-NB15 model...")
    joblib.dump(rf, "rf_model_unsw.pkl")
    print("Training Complete! Models and preprocessors saved to unsw_nb15_improvements/ folder.")

if __name__ == "__main__":
    train_unsw_model()
