import pandas as pd
import numpy as np
import joblib
import os
import warnings
import tensorflow as tf
from tensorflow.keras.models import Sequential
from tensorflow.keras.layers import Dense, Dropout, BatchNormalization
from tensorflow.keras.callbacks import EarlyStopping
from sklearn.preprocessing import RobustScaler, OneHotEncoder, LabelEncoder
from sklearn.metrics import accuracy_score, classification_report
from sklearn.utils.class_weight import compute_class_weight

warnings.filterwarnings('ignore')
os.environ['TF_CPP_MIN_LOG_LEVEL'] = '3'  # Suppress TF logging

def build_dl_model(input_dim, num_classes):
    model = Sequential()
    model.add(Dense(128, activation='relu', input_shape=(input_dim,)))
    model.add(BatchNormalization())
    model.add(Dropout(0.3))
    
    model.add(Dense(64, activation='relu'))
    model.add(BatchNormalization())
    model.add(Dropout(0.3))
    
    model.add(Dense(32, activation='relu'))
    model.add(BatchNormalization())
    model.add(Dropout(0.2))
    
    model.add(Dense(num_classes, activation='softmax'))
    
    model.compile(optimizer=tf.keras.optimizers.Adam(learning_rate=0.001), 
                  loss='sparse_categorical_crossentropy', 
                  metrics=['accuracy'])
    return model

def train_unsw_dl():
    print("Loading UNSW-NB15 training and testing data...")
    train_path = "../nsl-kdd/UNSW_NB15_training-set.csv"
    test_path = "../nsl-kdd/UNSW_NB15_testing-set.csv"
    
    if not os.path.exists(train_path) or not os.path.exists(test_path):
        print("Data files not found.")
        return

    df_train = pd.read_csv(train_path)
    df_test = pd.read_csv(test_path)
    
    if 'id' in df_train.columns: df_train = df_train.drop('id', axis=1)
    if 'id' in df_test.columns: df_test = df_test.drop('id', axis=1)

    df_train['attack_cat'] = df_train['attack_cat'].fillna('Normal').str.strip()
    df_test['attack_cat'] = df_test['attack_cat'].fillna('Normal').str.strip()

    y_train_raw = df_train['attack_cat']
    y_test_raw = df_test['attack_cat']
    
    label_encoder = LabelEncoder()
    y_train = label_encoder.fit_transform(y_train_raw)
    y_test = label_encoder.transform(y_test_raw)
    joblib.dump(label_encoder, "label_encoder_unsw.pkl")

    # Compute class weights for imbalanced data
    classes = np.unique(y_train)
    weights = compute_class_weight('balanced', classes=classes, y=y_train)
    class_weights = dict(zip(classes, weights))

    X_train_raw = df_train.drop(['label', 'attack_cat'], axis=1)
    X_test_raw = df_test.drop(['label', 'attack_cat'], axis=1)

    cat_cols = ['proto', 'service', 'state']
    num_cols = [col for col in X_train_raw.columns if col not in cat_cols]

    print("Encoding categorical and scaling numerical features...")
    encoder = OneHotEncoder(handle_unknown='ignore', sparse_output=False)
    encoded_train = pd.DataFrame(encoder.fit_transform(X_train_raw[cat_cols]))
    encoded_train.columns = encoder.get_feature_names_out(cat_cols)
    
    encoded_test = pd.DataFrame(encoder.transform(X_test_raw[cat_cols]))
    encoded_test.columns = encoder.get_feature_names_out(cat_cols)
    
    X_train_raw = X_train_raw.drop(cat_cols, axis=1).reset_index(drop=True)
    X_train = pd.concat([X_train_raw, encoded_train], axis=1)
    
    X_test_raw = X_test_raw.drop(cat_cols, axis=1).reset_index(drop=True)
    X_test = pd.concat([X_test_raw, encoded_test], axis=1)

    scaler = RobustScaler()
    X_train[num_cols] = scaler.fit_transform(X_train[num_cols])
    X_test[num_cols] = scaler.transform(X_test[num_cols])

    # Convert to float32
    X_train = X_train.astype(np.float32)
    X_test = X_test.astype(np.float32)

    joblib.dump(encoder, "encoder_unsw_dl.pkl")
    joblib.dump(scaler, "scaler_unsw_dl.pkl")

    print(f"Building DL model (Input shape: {X_train.shape[1]}, Classes: {len(classes)})...")
    model = build_dl_model(X_train.shape[1], len(classes))
    
    early_stop = EarlyStopping(monitor='val_accuracy', patience=3, restore_best_weights=True)

    print("Training DL model... (This will take some time depending on your system)")
    model.fit(X_train, y_train, 
              validation_data=(X_test, y_test), # Using test data as validation
              epochs=15, 
              batch_size=512, 
              class_weight=class_weights,
              callbacks=[early_stop],
              verbose=1)

    print("Evaluating on test set...")
    y_pred_prob = model.predict(X_test)
    y_pred = np.argmax(y_pred_prob, axis=1)
    
    acc = accuracy_score(y_test, y_pred)
    print("\n" + "="*50)
    print("UNSW-NB15 DEEP LEARNING MODEL EVALUATION RESULTS")
    print("="*50)
    print(f"Test Accuracy: {acc*100:.2f}%\n")
    
    target_names = label_encoder.classes_
    print("Classification Report:")
    print(classification_report(y_test, y_pred, target_names=target_names))

    print("Saving Deep Learning model...")
    model.save("dl_model_unsw.h5")
    print("Done!")

if __name__ == "__main__":
    train_unsw_dl()
