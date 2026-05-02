import pandas as pd
import numpy as np
import joblib
import os
import tensorflow as tf
from tensorflow.keras.models import load_model
from sklearn.metrics import accuracy_score

os.environ['TF_CPP_MIN_LOG_LEVEL'] = '3'

try:
    df_test = pd.read_csv("../nsl-kdd/UNSW_NB15_testing-set.csv")
    if 'id' in df_test.columns: df_test = df_test.drop('id', axis=1)
    df_test['attack_cat'] = df_test['attack_cat'].fillna('Normal').str.strip()

    y_test_raw = df_test['attack_cat']
    
    label_encoder = joblib.load("label_encoder_unsw.pkl")
    y_test = label_encoder.transform(y_test_raw)
    
    X_test_raw = df_test.drop(['label', 'attack_cat'], axis=1)

    encoder = joblib.load("encoder_unsw_dl.pkl")
    scaler = joblib.load("scaler_unsw_dl.pkl")

    cat_cols = ['proto', 'service', 'state']
    num_cols = [col for col in X_test_raw.columns if col not in cat_cols]

    encoded_test = pd.DataFrame(encoder.transform(X_test_raw[cat_cols]))
    encoded_test.columns = encoder.get_feature_names_out(cat_cols)
    
    X_test_raw = X_test_raw.drop(cat_cols, axis=1).reset_index(drop=True)
    X_test = pd.concat([X_test_raw, encoded_test], axis=1)
    
    X_test[num_cols] = scaler.transform(X_test[num_cols])
    X_test = X_test.astype(np.float32)

    model = load_model("dl_model_unsw.h5")
    
    y_pred_prob = model.predict(X_test, verbose=0)
    y_pred = np.argmax(y_pred_prob, axis=1)
    acc = accuracy_score(y_test, y_pred)
    
    print(f"Deep Learning Accuracy: {acc*100:.2f}%")

except Exception as e:
    print("Error:", e)
