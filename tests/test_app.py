"""
Unit & Integration Tests for AI-NIDS Sentinel
Feature 18: Automated test suite for CI/CD pipeline
"""

import os
import sys
import json
import pytest
import numpy as np
import pandas as pd

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


# ==========================================
# TEST 1: Model Loading & Integrity
# ==========================================
class TestModelLoading:
    def test_rf_model_exists(self):
        assert os.path.exists("rf_model_multi.pkl"), "RF model file missing"

    def test_scaler_exists(self):
        assert os.path.exists("scaler_multi.pkl"), "Scaler file missing"

    def test_encoder_exists(self):
        assert os.path.exists("encoder_multi.pkl"), "Encoder file missing"

    def test_rf_model_loads(self):
        import joblib
        model = joblib.load("rf_model_multi.pkl")
        assert hasattr(model, "predict"), "Model doesn't have predict method"

    def test_rf_model_classes(self):
        import joblib
        model = joblib.load("rf_model_multi.pkl")
        expected = {'DoS', 'Normal', 'Probe', 'R2L', 'U2R'}
        actual = set(model.classes_)
        assert actual == expected, f"Expected classes {expected}, got {actual}"

    def test_scaler_loads(self):
        import joblib
        scaler = joblib.load("scaler_multi.pkl")
        assert hasattr(scaler, "transform"), "Scaler doesn't have transform method"

    def test_encoder_loads(self):
        import joblib
        encoder = joblib.load("encoder_multi.pkl")
        assert hasattr(encoder, "transform"), "Encoder doesn't have transform method"


# ==========================================
# TEST 2: XAI Explainer
# ==========================================
class TestXAIExplainer:
    def test_import(self):
        from xai_explainer import explain_prediction
        assert callable(explain_prediction)

    def test_feature_descriptions_exist(self):
        from xai_explainer import FEATURE_DESCRIPTIONS
        assert len(FEATURE_DESCRIPTIONS) > 10, "Feature descriptions should have 10+ entries"

    def test_explanation_output(self):
        import joblib
        from xai_explainer import explain_prediction

        model = joblib.load("rf_model_multi.pkl")
        scaler = joblib.load("scaler_multi.pkl")
        encoder = joblib.load("encoder_multi.pkl")

        raw = {
            'duration': 0, 'protocol_type': 'tcp', 'service': 'private', 'flag': 'S0',
            'src_bytes': 0, 'dst_bytes': 0, 'land': 0, 'wrong_fragment': 0, 'urgent': 0,
            'hot': 0, 'num_failed_logins': 0, 'logged_in': 0, 'num_compromised': 0,
            'root_shell': 0, 'su_attempted': 0, 'num_root': 0, 'num_file_creations': 0,
            'num_shells': 0, 'num_access_files': 0, 'num_outbound_cmds': 0,
            'is_host_login': 0, 'is_guest_login': 0, 'count': 200, 'srv_count': 200,
            'serror_rate': 1.0, 'srv_serror_rate': 1.0, 'rerror_rate': 0, 'srv_rerror_rate': 0,
            'same_srv_rate': 0.05, 'diff_srv_rate': 0.9, 'srv_diff_host_rate': 0,
            'dst_host_count': 255, 'dst_host_srv_count': 10, 'dst_host_same_srv_rate': 0.05,
            'dst_host_diff_srv_rate': 0.9, 'dst_host_same_src_port_rate': 1.0,
            'dst_host_srv_diff_host_rate': 0, 'dst_host_serror_rate': 1.0,
            'dst_host_srv_serror_rate': 1.0, 'dst_host_rerror_rate': 0,
            'dst_host_srv_rerror_rate': 0
        }

        df = pd.DataFrame([raw])
        cat_cols = ['protocol_type', 'service', 'flag']
        num_cols = [c for c in df.columns if c not in cat_cols]
        encoded = pd.DataFrame(encoder.transform(df[cat_cols]))
        encoded.columns = encoder.get_feature_names_out(cat_cols)
        df2 = df.drop(cat_cols, axis=1).reset_index(drop=True)
        df2 = pd.concat([df2, encoded], axis=1)
        df2[num_cols] = scaler.transform(df2[num_cols])

        result = explain_prediction(raw, df2, model)
        assert "verdict" in result
        assert "summary" in result
        assert "top_factors" in result
        assert len(result["top_factors"]) > 0


# ==========================================
# TEST 3: Severity System
# ==========================================
class TestSeveritySystem:
    def test_severity_mapping(self):
        from zeek_nids_v2_advanced import get_severity, SEVERITY_MAP
        assert get_severity("Normal")["level"] == "none"
        assert get_severity("DoS")["level"] == "high"
        assert get_severity("U2R")["level"] == "critical"
        assert get_severity("Probe")["level"] == "low"
        assert get_severity("R2L")["level"] == "medium"


# ==========================================
# TEST 4: Dataset Files Present
# ==========================================
class TestDatasets:
    def test_nslkdd_train_exists(self):
        assert os.path.exists("nsl-kdd/KDDTrain+.txt"), "NSL-KDD training data missing"

    def test_nslkdd_test_exists(self):
        assert os.path.exists("nsl-kdd/KDDTest+.txt"), "NSL-KDD test data missing"

    def test_unsw_train_exists(self):
        assert os.path.exists("nsl-kdd/UNSW_NB15_training-set.csv"), "UNSW training data missing"

    def test_unsw_test_exists(self):
        assert os.path.exists("nsl-kdd/UNSW_NB15_testing-set.csv"), "UNSW test data missing"

    def test_nslkdd_train_loadable(self):
        df = pd.read_csv("nsl-kdd/KDDTrain+.txt", header=None)
        assert len(df) > 100, f"Training data too small: {len(df)} rows"
        assert df.shape[1] == 43, f"Expected 43 columns, got {df.shape[1]}"


# ==========================================
# TEST 5: Flask App & API Routes
# ==========================================
class TestFlaskApp:
    @pytest.fixture
    def client(self):
        # Import without starting background threads
        os.environ["TESTING"] = "true"
        from app import app
        app.config["TESTING"] = True
        with app.test_client() as client:
            yield client

    def test_dashboard_route(self, client):
        response = client.get("/")
        assert response.status_code == 200

    def test_live_stats_route(self, client):
        response = client.get("/api/live_stats")
        assert response.status_code == 200
        data = json.loads(response.data)
        assert "stats" in data
        assert "active_model" in data

    def test_predict_route(self, client):
        payload = {
            'duration': 0, 'protocol_type': 'tcp', 'service': 'http', 'flag': 'SF',
            'src_bytes': 100, 'dst_bytes': 200, 'land': 0, 'wrong_fragment': 0, 'urgent': 0,
            'hot': 0, 'num_failed_logins': 0, 'logged_in': 1, 'num_compromised': 0,
            'root_shell': 0, 'su_attempted': 0, 'num_root': 0, 'num_file_creations': 0,
            'num_shells': 0, 'num_access_files': 0, 'num_outbound_cmds': 0,
            'is_host_login': 0, 'is_guest_login': 0, 'count': 5, 'srv_count': 5,
            'serror_rate': 0, 'srv_serror_rate': 0, 'rerror_rate': 0, 'srv_rerror_rate': 0,
            'same_srv_rate': 1.0, 'diff_srv_rate': 0, 'srv_diff_host_rate': 0,
            'dst_host_count': 50, 'dst_host_srv_count': 50, 'dst_host_same_srv_rate': 1.0,
            'dst_host_diff_srv_rate': 0, 'dst_host_same_src_port_rate': 0.1,
            'dst_host_srv_diff_host_rate': 0, 'dst_host_serror_rate': 0,
            'dst_host_srv_serror_rate': 0, 'dst_host_rerror_rate': 0,
            'dst_host_srv_rerror_rate': 0
        }
        response = client.post("/api/predict", json=payload)
        assert response.status_code == 200
        data = json.loads(response.data)
        assert "prediction" in data

    def test_switch_model_invalid(self, client):
        response = client.post("/api/switch_model", json={"model": "invalid"})
        assert response.status_code == 400


# ==========================================
# TEST 6: Training Script Import
# ==========================================
class TestTrainingScripts:
    def test_train_rf_importable(self):
        import ast
        with open("train_multiclass_rf.py") as f:
            ast.parse(f.read())

    def test_train_dl_importable(self):
        import ast
        with open("train_dl_model.py") as f:
            ast.parse(f.read())


if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short"])
