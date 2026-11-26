"""
Deep Learning (DNN) Model Training Script for NSL-KDD Multi-Class Classification.
Trains a Dense Neural Network using the SAME preprocessing pipeline as the RF model
(RobustScaler + OneHotEncoder) so both models are interchangeable at inference time.

Attack Classes: Normal, DoS, Probe, R2L, U2R

Usage:
    python train_dl_model.py
"""

import os
import numpy as np
import pandas as pd
import joblib
from sklearn.preprocessing import RobustScaler, OneHotEncoder, LabelEncoder
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt


def load_and_prepare_data():
    """Load NSL-KDD dataset and apply attack-type mapping."""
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

    # Load train and test sets
    df_train = pd.read_csv("nsl-kdd/KDDTrain+.txt", names=columns)
    df_test = pd.read_csv("nsl-kdd/KDDTest+.txt", names=columns)
    df_train.drop(['level'], axis=1, inplace=True)
    df_test.drop(['level'], axis=1, inplace=True)

    # Attack type mapping (same as RF training)
    dos_attacks = ['apache2', 'back', 'land', 'neptune', 'mailbomb', 'pod',
                   'processtable', 'smurf', 'teardrop', 'udpstorm', 'worm']
    probe_attacks = ['ipsweep', 'mscan', 'nmap', 'portsweep', 'saint', 'satan']
    privilege_attacks = ['buffer_overflow', 'loadmodule', 'perl', 'ps', 'rootkit',
                         'sqlattack', 'xterm']
    access_attacks = ['ftp_write', 'guess_passwd', 'http_tunnel', 'imap', 'multihop',
                      'named', 'phf', 'sendmail', 'snmpgetattack', 'snmpguess', 'spy',
                      'warezclient', 'warezmaster', 'xlock', 'xsnoop']

    def map_attack(attack):
        if attack == 'normal': return 'Normal'
        if attack in dos_attacks: return 'DoS'
        if attack in probe_attacks: return 'Probe'
        if attack in privilege_attacks: return 'U2R'
        if attack in access_attacks: return 'R2L'
        return 'Normal'

    df_train['attack_type'] = df_train['outcome'].apply(map_attack)
    df_test['attack_type'] = df_test['outcome'].apply(map_attack)
    df_train.drop(['outcome'], axis=1, inplace=True)
    df_test.drop(['outcome'], axis=1, inplace=True)

    return df_train, df_test


def preprocess_data(df_train, df_test):
    """
    Uses the EXACT same OneHotEncoder + RobustScaler already saved by the RF pipeline.
    This ensures the DL model accepts the same input format as RF at inference time.
    """
    # Load the existing RF preprocessors
    encoder = joblib.load("encoder_multi.pkl")
    scaler = joblib.load("scaler_multi.pkl")

    cat_cols = ['protocol_type', 'service', 'flag']
    num_cols = [col for col in df_train.columns if col not in cat_cols + ['attack_type']]

    # --- Process training data ---
    encoded_train = pd.DataFrame(encoder.transform(df_train[cat_cols]))
    encoded_train.columns = encoder.get_feature_names_out(cat_cols)
    X_train = df_train.drop(cat_cols + ['attack_type'], axis=1).reset_index(drop=True)
    X_train = pd.concat([X_train, encoded_train], axis=1)
    X_train[num_cols] = scaler.transform(X_train[num_cols])

    # --- Process test data ---
    encoded_test = pd.DataFrame(encoder.transform(df_test[cat_cols]))
    encoded_test.columns = encoder.get_feature_names_out(cat_cols)
    X_test = df_test.drop(cat_cols + ['attack_type'], axis=1).reset_index(drop=True)
    X_test = pd.concat([X_test, encoded_test], axis=1)
    X_test[num_cols] = scaler.transform(X_test[num_cols])

    # Encode labels (string -> integer -> one-hot)
    label_encoder = LabelEncoder()
    label_encoder.fit(['DoS', 'Normal', 'Probe', 'R2L', 'U2R'])  # Alphabetical order

    y_train_int = label_encoder.transform(df_train['attack_type'])
    y_test_int = label_encoder.transform(df_test['attack_type'])

    # Save label encoder for inference
    joblib.dump(label_encoder, "label_encoder_dl.pkl")

    return X_train, X_test, y_train_int, y_test_int, label_encoder


def build_dnn_model(input_dim, num_classes=5):
    """
    Build a Deep Neural Network (DNN) for multi-class classification.
    Architecture: 4 Dense layers with BatchNorm + Dropout for regularization.
    """
    import tensorflow as tf
    from tensorflow.keras.models import Sequential
    from tensorflow.keras.layers import Dense, Dropout, BatchNormalization

    model = Sequential([
        # Input + Hidden Layer 1
        Dense(256, activation='relu', input_dim=input_dim),
        BatchNormalization(),
        Dropout(0.3),

        # Hidden Layer 2
        Dense(128, activation='relu'),
        BatchNormalization(),
        Dropout(0.3),

        # Hidden Layer 3
        Dense(64, activation='relu'),
        BatchNormalization(),
        Dropout(0.2),

        # Hidden Layer 4
        Dense(32, activation='relu'),
        Dropout(0.2),

        # Output Layer
        Dense(num_classes, activation='softmax')
    ])

    model.compile(
        optimizer='adam',
        loss='sparse_categorical_crossentropy',
        metrics=['accuracy']
    )

    return model


def plot_training_history(history):
    """Save training accuracy and loss plots."""
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 5))

    # Accuracy plot
    ax1.plot(history.history['accuracy'], label='Train Accuracy', color='#3b82f6')
    ax1.plot(history.history['val_accuracy'], label='Val Accuracy', color='#ef4444')
    ax1.set_title('Model Accuracy', fontsize=14, fontweight='bold')
    ax1.set_xlabel('Epoch')
    ax1.set_ylabel('Accuracy')
    ax1.legend()
    ax1.grid(True, alpha=0.3)

    # Loss plot
    ax2.plot(history.history['loss'], label='Train Loss', color='#3b82f6')
    ax2.plot(history.history['val_loss'], label='Val Loss', color='#ef4444')
    ax2.set_title('Model Loss', fontsize=14, fontweight='bold')
    ax2.set_xlabel('Epoch')
    ax2.set_ylabel('Loss')
    ax2.legend()
    ax2.grid(True, alpha=0.3)

    plt.tight_layout()
    plt.savefig('visualizations/dl_training_history.png', dpi=150)
    plt.close()
    print("[+] Training history plot saved to visualizations/dl_training_history.png")


def plot_confusion_matrix_dl(y_true, y_pred, classes):
    """Save confusion matrix plot for DL model."""
    cm = confusion_matrix(y_true, y_pred)
    fig, ax = plt.subplots(figsize=(8, 6))
    im = ax.imshow(cm, interpolation='nearest', cmap=plt.cm.Blues)
    ax.set_title('DNN Multi-Class Confusion Matrix', fontsize=14, fontweight='bold')
    plt.colorbar(im)
    tick_marks = np.arange(len(classes))
    ax.set_xticks(tick_marks)
    ax.set_xticklabels(classes, rotation=45, ha='right')
    ax.set_yticks(tick_marks)
    ax.set_yticklabels(classes)

    # Add text annotations
    thresh = cm.max() / 2.
    for i in range(cm.shape[0]):
        for j in range(cm.shape[1]):
            ax.text(j, i, format(cm[i, j], 'd'),
                    ha="center", va="center",
                    color="white" if cm[i, j] > thresh else "black")

    ax.set_ylabel('True Label')
    ax.set_xlabel('Predicted Label')
    plt.tight_layout()
    plt.savefig('visualizations/DNN_dl_confusion_matrix.png', dpi=150)
    plt.close()
    print("[+] Confusion matrix saved to visualizations/DNN_dl_confusion_matrix.png")


def train():
    """Main training pipeline."""
    print("=" * 60)
    print("   DNN MULTI-CLASS MODEL TRAINING (NSL-KDD)")
    print("=" * 60)

    # Step 1: Load data
    print("\n[1/6] Loading NSL-KDD dataset...")
    df_train, df_test = load_and_prepare_data()
    print(f"  Train samples: {len(df_train)}")
    print(f"  Test samples:  {len(df_test)}")
    print(f"  Train class distribution:\n{df_train['attack_type'].value_counts().to_string()}")

    # Step 2: Preprocess (using existing RF scalers/encoders)
    print("\n[2/6] Preprocessing with existing RF pipeline (encoder_multi.pkl + scaler_multi.pkl)...")
    X_train, X_test, y_train, y_test, label_encoder = preprocess_data(df_train, df_test)
    print(f"  Feature dimensions: {X_train.shape[1]}")
    print(f"  Classes: {list(label_encoder.classes_)}")

    # Step 3: Apply SMOTE for class balancing
    print("\n[3/6] Applying SMOTE to balance classes...")
    from imblearn.over_sampling import SMOTE
    smote = SMOTE(random_state=42)
    X_train_resampled, y_train_resampled = smote.fit_resample(X_train, y_train)
    print(f"  Before SMOTE: {len(X_train)} samples")
    print(f"  After SMOTE:  {len(X_train_resampled)} samples")

    # Step 4: Build model
    print("\n[4/6] Building DNN model...")
    model = build_dnn_model(input_dim=X_train_resampled.shape[1], num_classes=5)
    model.summary()

    # Step 5: Train with early stopping
    print("\n[5/6] Training DNN model (this may take a few minutes)...")
    import tensorflow as tf
    early_stop = tf.keras.callbacks.EarlyStopping(
        monitor='val_loss', patience=10, restore_best_weights=True
    )
    reduce_lr = tf.keras.callbacks.ReduceLROnPlateau(
        monitor='val_loss', factor=0.5, patience=5, min_lr=1e-6
    )

    history = model.fit(
        X_train_resampled.values.astype('float32'),
        y_train_resampled.astype('float32'),
        epochs=100,
        batch_size=512,
        validation_split=0.15,
        callbacks=[early_stop, reduce_lr],
        verbose=1
    )

    # Step 6: Evaluate
    print("\n[6/6] Evaluating on test set...")
    X_test_np = X_test.values.astype('float32')
    test_loss, test_acc = model.evaluate(X_test_np, y_test.astype('float32'), verbose=0)
    print(f"\n  ✅ Test Accuracy: {test_acc * 100:.2f}%")
    print(f"  ✅ Test Loss:     {test_loss:.4f}")

    y_pred = np.argmax(model.predict(X_test_np, verbose=0), axis=1)
    class_names = list(label_encoder.classes_)
    print(f"\n  Classification Report:\n{classification_report(y_test, y_pred, target_names=class_names)}")

    # Save model
    model.save("dl_model_nslkdd.h5")
    print(f"\n[+] DNN model saved to dl_model_nslkdd.h5")

    # Save plots
    os.makedirs("visualizations", exist_ok=True)
    plot_training_history(history)
    plot_confusion_matrix_dl(y_test, y_pred, class_names)

    print("\n" + "=" * 60)
    print(f"  TRAINING COMPLETE — DNN Accuracy: {test_acc * 100:.2f}%")
    print("=" * 60)


if __name__ == "__main__":
    train()
