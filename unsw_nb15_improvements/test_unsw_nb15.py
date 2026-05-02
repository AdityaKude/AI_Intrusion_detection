import pandas as pd
import numpy as np
import joblib
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
import os

def test_unsw_model():
    print("Loading test data...")
    test_path = "../nsl-kdd/UNSW_NB15_testing-set.csv"
    if not os.path.exists(test_path):
        print(f"Error: {test_path} not found.")
        return

    df = pd.read_csv(test_path)
    
    print("Initial Test Data Shape:", df.shape)

    # Drop id
    if 'id' in df.columns:
        df = df.drop('id', axis=1)

    if 'attack_cat' in df.columns:
        df['attack_cat'] = df['attack_cat'].fillna('Normal')
        df['attack_cat'] = df['attack_cat'].str.strip()
        
    y_test = df['attack_cat']
    X_raw = df.drop(['label', 'attack_cat'], axis=1)

    print("Loading preprocessors and model...")
    try:
        encoder = joblib.load("encoder_unsw.pkl")
        scaler = joblib.load("scaler_unsw.pkl")
        model = joblib.load("rf_model_unsw.pkl")
    except Exception as e:
        print(f"Error loading model files: {e}")
        return

    cat_cols = ['proto', 'service', 'state']
    num_cols = [col for col in X_raw.columns if col not in cat_cols]

    print("Encoding categorical features...")
    encoded = pd.DataFrame(encoder.transform(X_raw[cat_cols]))
    encoded.columns = encoder.get_feature_names_out(cat_cols)

    X_raw = X_raw.drop(cat_cols, axis=1).reset_index(drop=True)
    X_test = pd.concat([X_raw, encoded], axis=1)

    print("Scaling numerical features...")
    X_test[num_cols] = scaler.transform(X_test[num_cols])

    print("Making predictions... (this may take a few seconds)")
    y_pred = model.predict(X_test)
    
    acc = accuracy_score(y_test, y_pred)
    print("\n" + "="*50)
    print("UNSW-NB15 MODEL EVALUATION RESULTS")
    print("="*50)
    print(f"Test Accuracy: {acc*100:.2f}%\n")
    print("Classification Report:")
    print(classification_report(y_test, y_pred))
    
    print("\nConfusion Matrix:")
    print(confusion_matrix(y_test, y_pred))

if __name__ == "__main__":
    test_unsw_model()
