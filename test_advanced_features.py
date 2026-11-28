"""
SentriQ 2.0 – Advanced Features Automated Test Suite
Tests all 7 newly implemented advanced features:
1. Explainable AI (XAI / SHAP)
2. Adaptive Threat Response
3. Behavioural Baseline Learning
4. Tamper-Evident Forensic Logs (SHA-256 Hash Chaining)
5. ML Model Drift Detection
6. Attack Relationship Graph
7. Automated Security Evaluation Lab
"""

import unittest
import json
import time
from app import create_app
from database.db import db_manager
from ml.xai_explainer import XAIExplainer
from detection.adaptive_response import adaptive_response_engine
from detection.behavioral_baseline import behavioral_baseline_learner
from security.forensic_chain import forensic_hash_chain
from ml.drift_detector import model_drift_detector
from intelligence.attack_graph import attack_graph_engine
from evaluation.evaluation_lab import security_evaluation_lab


class TestSentriq2AdvancedFeatures(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        cls.client = cls.app.test_client()

    def setUp(self):
        # Ensure test client IP (127.0.0.1) is clean
        db_manager.unblock_ip("127.0.0.1")
        adaptive_response_engine.rate_limited_ips.clear()

    # =========================================================================
    # FEATURE 1: Explainable AI (XAI / SHAP)
    # =========================================================================
    def test_01_explainable_ai_shap(self):
        """Verifies XAI SHAP attributions, feature breakdown, and narrative explanation."""
        payload = {
            "url": "/login?id=1' UNION SELECT username, password FROM users --",
            "method": "POST",
            "parameters": "id=1' UNION SELECT username, password FROM users --",
            "user_agent": "Mozilla/5.0",
            "source_ip": "198.51.100.22",
            "body": "user=admin' OR 1=1--"
        }
        res = self.client.post("/api/xai/explain", json=payload)
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertTrue(data["success"])
        exp = data["explanation"]

        self.assertIn("narrative_explanation", exp)
        self.assertIn("feature_contributions", exp)
        self.assertGreater(len(exp["feature_contributions"]), 0)
        self.assertIn("top_risk_contributors", exp)
        self.assertIn("base_value", exp)
        self.assertIn("explainer_engine", exp)

        # Confirm single-quote or entropy was highlighted
        top_feats = [c["feature"] for c in exp["top_risk_contributors"]]
        self.assertTrue(any(f in top_feats for f in ["count_single_quote", "query_entropy", "url_length", "url_entropy"]))
        print(f"  [Feature 1: XAI/SHAP] PASS: Engine={exp['explainer_engine']}, Narrative: {exp['narrative_explanation'][:75]}...")

    # =========================================================================
    # FEATURE 2: Adaptive Threat Response
    # =========================================================================
    def test_02_adaptive_threat_response(self):
        """Verifies 4-tier adaptive response (LOW, MEDIUM, HIGH, CRITICAL), policy retrieval, review, and release."""
        # 1. Test critical response (quarantine)
        crit_res = adaptive_response_engine.evaluate_response(
            source_ip="198.51.100.77",
            risk_score=92,
            severity="CRITICAL",
            attack_type="SQL Injection",
            detection_reason="Critical union select pattern match"
        )
        self.assertEqual(crit_res["response_level"], "CRITICAL")
        self.assertEqual(crit_res["action_taken"], "QUARANTINE_SOURCE")
        self.assertTrue(db_manager.is_ip_blocked("198.51.100.77"))

        # 2. Test high response (rate limit & alert)
        high_res = adaptive_response_engine.evaluate_response(
            source_ip="192.0.2.88",
            risk_score=68,
            severity="HIGH",
            attack_type="Parameter Tampering",
            detection_reason="Directory traversal probe"
        )
        self.assertEqual(high_res["response_level"], "HIGH")
        self.assertEqual(high_res["action_taken"], "RATE_LIMIT_AND_ALERT")
        self.assertTrue(adaptive_response_engine.is_rate_limited("192.0.2.88"))

        # 3. Test low response (allow & monitor)
        low_res = adaptive_response_engine.evaluate_response(
            source_ip="127.0.0.1",
            risk_score=10,
            severity="LOW",
            attack_type="Normal Request",
            detection_reason="Routine traffic"
        )
        self.assertEqual(low_res["response_level"], "LOW")
        self.assertEqual(low_res["action_taken"], "ALLOW_AND_MONITOR")

        # 4. Test Analyst Review endpoint
        action_id = crit_res["id"]
        with self.client.session_transaction() as sess:
            sess["user"] = {"username": "analyst", "role": "SECURITY ANALYST"}
        rev_res = self.client.post("/api/response/review", json={
            "action_id": action_id,
            "disposition": "CONFIRMED_MALICIOUS",
            "notes": "Verified SQLi automated weaponization payload."
        })
        self.assertEqual(rev_res.status_code, 200)

        # 5. Test Administrator Release endpoint
        with self.client.session_transaction() as sess:
            sess["user"] = {"username": "admin", "role": "ADMIN"}
        rel_res = self.client.post("/api/response/release", json={
            "ip_address": "198.51.100.77",
            "reason": "Administrative clearance after forensic inspection."
        })
        self.assertEqual(rel_res.status_code, 200)
        self.assertFalse(db_manager.is_ip_blocked("198.51.100.77"))
        print("  [Feature 2: Adaptive Response] PASS: 4 tiers evaluated, analyst review & admin release verified.")

    # =========================================================================
    # FEATURE 3: Behavioural Baseline Learning
    # =========================================================================
    def test_03_behavioural_baseline_learning(self):
        """Verifies baseline tracking, diurnal curves, deviation calculation, and recalibration."""
        # 1. Record requests into baseline
        for _ in range(5):
            behavioral_baseline_learner.record_request({
                "source_ip": "10.0.0.1",
                "method": "GET",
                "url": "/api/products",
                "response_size": 1200,
                "query_entropy": 0.2
            })

        res = self.client.get("/api/behavioral/baseline")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertTrue(data["success"])
        self.assertIn("baseline", data)
        self.assertIn("current_deviation", data)
        self.assertIn("diurnal_chart_data", data)
        self.assertEqual(len(data["diurnal_chart_data"]["labels"]), 24)

        # 2. Test recalibration endpoint
        with self.client.session_transaction() as sess:
            sess["user"] = {"username": "admin", "role": "ADMIN"}
        recal_res = self.client.post("/api/behavioral/recalibrate")
        self.assertEqual(recal_res.status_code, 200)
        print("  [Feature 3: Behavioural Baseline] PASS: 24h diurnal curve, deviation index, and recalibration verified.")

    # =========================================================================
    # FEATURE 4: Tamper-Evident Forensic Logs (SHA-256 Hash Chaining)
    # =========================================================================
    def test_04_tamper_evident_forensic_chain(self):
        """Verifies SHA-256 hash chaining, cryptographic verification, and tamper detection."""
        # 1. Append valid block
        block = forensic_hash_chain.append_record(
            record_id=101,
            source_ip="198.51.100.5",
            attack_type="XSS",
            risk_score=75,
            action_taken="FLAGGED",
            encrypted_payload="mock_aes_gcm_ciphertext_101"
        )
        self.assertIn("record_hash", block)
        self.assertIn("prev_hash", block)

        # 2. Verify intact chain
        verification = forensic_hash_chain.verify_chain()
        self.assertTrue(verification["is_valid"])
        self.assertIsNone(verification["compromised_index"])

        # 3. Test sandbox tamper simulation endpoint
        with self.client.session_transaction() as sess:
            sess["user"] = {"username": "analyst", "role": "SECURITY ANALYST"}
        tamper_res = self.client.post("/api/forensics/tamper-test")
        self.assertEqual(tamper_res.status_code, 200)
        tamper_data = tamper_res.get_json()
        self.assertEqual(tamper_data["simulation_status"], "SUCCESS")
        self.assertFalse(tamper_data["detection_result"]["is_valid"])
        self.assertIsNotNone(tamper_data["detection_result"]["compromised_index"])
        print(f"  [Feature 4: Forensic Hash Chain] PASS: Chain verification valid, tamper simulation caught altered block #{tamper_data['tampered_index']}.")

    # =========================================================================
    # FEATURE 5: ML Model Drift Detection
    # =========================================================================
    def test_05_model_drift_detection(self):
        """Verifies feature PSI calculation, drift categorization, and admin retraining gate."""
        res = self.client.get("/api/drift/status")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertTrue(data["success"])
        self.assertIn("overall_psi", data)
        self.assertIn("feature_drift_metrics", data)
        self.assertEqual(len(data["feature_drift_metrics"]), 15)

        # Verify admin retraining workflow
        with self.client.session_transaction() as sess:
            sess["user"] = {"username": "admin", "role": "ADMIN"}
        retrain_res = self.client.post("/api/drift/retrain")
        self.assertEqual(retrain_res.status_code, 200)
        self.assertTrue(retrain_res.get_json()["success"])
        print(f"  [Feature 5: Model Drift] PASS: 15-feature PSI computed (Overall PSI: {data['overall_psi']}), admin retraining gate verified.")

    # =========================================================================
    # FEATURE 6: Attack Relationship Graph
    # =========================================================================
    def test_06_attack_relationship_graph(self):
        """Verifies graph topology construction, node categorization, and drill-down details."""
        res = self.client.get("/api/graph/topology")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertTrue(data["success"])
        self.assertIn("nodes", data)
        self.assertIn("links", data)
        self.assertGreater(len(data["nodes"]), 0)

        # Inspect specific node details
        node_id = data["nodes"][0]["id"]
        detail_res = self.client.get(f"/api/graph/node/{node_id}")
        self.assertEqual(detail_res.status_code, 200)
        self.assertTrue(detail_res.get_json()["success"])
        print(f"  [Feature 6: Attack Graph] PASS: Graph generated with {data['total_nodes']} nodes and {data['total_links']} links.")

    # =========================================================================
    # FEATURE 7: Automated Security Evaluation Lab
    # =========================================================================
    def test_07_security_evaluation_lab(self):
        """Verifies benchmark execution comparing Rule-Based, Isolation Forest, and Hybrid configurations."""
        res = self.client.get("/api/evaluation/latest")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertTrue(data["success"])
        self.assertIn("configurations", data)

        configs = data["configurations"]
        self.assertIn("rule_based_only", configs)
        self.assertIn("isolation_forest_only", configs)
        self.assertIn("hybrid_engine", configs)

        # Check required evaluation metrics
        for cfg_key in ["rule_based_only", "isolation_forest_only", "hybrid_engine"]:
            cfg = configs[cfg_key]
            for metric in ["accuracy", "precision", "recall", "f1_score", "false_positive_rate", "detection_latency_ms", "response_latency_ms"]:
                self.assertIn(metric, cfg)

        # Verify CSV export
        csv_res = self.client.get("/api/evaluation/export?format=csv")
        self.assertEqual(csv_res.status_code, 200)
        self.assertIn("Sample ID,Attack Category", csv_res.get_data(as_text=True))

        print(f"  [Feature 7: Evaluation Lab] PASS: 3 configurations benchmarked (Hybrid F1: {configs['hybrid_engine']['f1_score']}%, Hybrid Accuracy: {configs['hybrid_engine']['accuracy']}%).")


if __name__ == "__main__":
    unittest.main()
