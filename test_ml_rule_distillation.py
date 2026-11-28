"""
SentriQ 2.0 – ML-to-Rule Distillation Automated Test Suite
=========================================================
Tests all 15 required verification items:
1. Candidate rule generation.
2. SQL injection-related pattern analysis.
3. XSS-related pattern analysis.
4. Brute-force behaviour analysis.
5. Path traversal-related pattern analysis.
6. Legitimate traffic false-positive testing.
7. Duplicate rule prevention.
8. Candidate validation (precision, recall, FPR, ML fidelity).
9. Administrator approval.
10. Unauthorized approval rejection.
11. Rule activation in RuleEngine.
12. Rule deactivation / rollback.
13. Existing RuleEngine regression tests.
14. Existing ML detection regression tests.
15. Existing seven advanced-feature regression tests.
"""

import unittest
import json
import re
from app import create_app
from database.db import db_manager
from ml.anomaly_model import AnomalyModel
from ml.feature_extractor import extract_features
from ml.xai_explainer import XAIExplainer
from detection.rule_engine import RuleEngine
from detection.adaptive_response import adaptive_response_engine
from detection.behavioral_baseline import behavioral_baseline_learner
from security.forensic_chain import forensic_hash_chain
from ml.drift_detector import model_drift_detector
from intelligence.attack_graph import attack_graph_engine
from evaluation.evaluation_lab import security_evaluation_lab
from detection.ml_rule_distillation import (
    ml_distillation_engine,
    ATTACK_CATEGORIES_METADATA
)
from routes.events import rule_engine as live_rule_engine


class TestMLRuleDistillation(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        cls.app.config["SECRET_KEY"] = "sentriq-test-secret"
        cls.client = cls.app.test_client()

    def setUp(self):
        db_manager.unblock_ip("127.0.0.1")

    # =========================================================================
    # 1. Candidate Rule Generation
    # =========================================================================
    def test_01_candidate_rule_generation(self):
        """Verifies that the surrogate Decision Tree generates well-formed candidate rules."""
        candidates = ml_distillation_engine.generate_candidate_rules()
        self.assertIsInstance(candidates, list)
        self.assertGreater(len(ml_distillation_engine.candidate_rules), 0)

        # Inspect candidate properties
        cand = ml_distillation_engine.candidate_rules[0]
        self.assertIn("id", cand)
        self.assertIn("name", cand)
        self.assertIn("attack_type", cand)
        self.assertIn("conditions", cand)
        self.assertIn("rule_syntax", cand)
        self.assertIn("confidence", cand)
        self.assertIn("supporting_samples", cand)
        self.assertTrue(cand.get("is_distilled"))
        self.assertTrue(cand["rule_syntax"].startswith("IF "))
        print(f"  [Test 1] PASS: Generated candidate rule '{cand['id']}': {cand['rule_syntax']}")

    # =========================================================================
    # 2. SQL Injection Pattern Analysis
    # =========================================================================
    def test_02_sql_injection_pattern_analysis(self):
        """Verifies detection and condition formulation for SQL injection patterns."""
        sqli_request = {
            "url": "/catalog/products?category=electronics' OR '1'='1",
            "method": "GET",
            "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
            "status": 200,
            "response_size": 2048
        }
        feats = extract_features(sqli_request)
        feat_dict = dict(zip(ml_distillation_engine.feature_names, feats))

        # Check features
        self.assertGreaterEqual(feat_dict["count_single_quote"], 1)
        self.assertGreater(feat_dict["query_entropy"], 2.0)

        # Check SQLi candidate rule match
        sqli_rule = next(
            (r for r in ml_distillation_engine.candidate_rules if r.get("attack_type") == "SQL Injection"),
            None
        )
        self.assertIsNotNone(sqli_rule)
        matched = ml_distillation_engine._evaluate_rule_conditions(sqli_rule["conditions"], feat_dict)
        self.assertTrue(matched)
        print(f"  [Test 2] PASS: SQL Injection signature successfully matched candidate condition: {sqli_rule['conditions']}")

    # =========================================================================
    # 3. XSS Pattern Analysis
    # =========================================================================
    def test_03_xss_pattern_analysis(self):
        """Verifies XSS delimiter recognition (opening/closing HTML brackets and entropy)."""
        xss_request = {
            "url": "/search?q=<script>alert('XSS')</script>",
            "method": "GET",
            "user_agent": "Mozilla/5.0 Chrome/120.0",
            "status": 200,
            "response_size": 1500
        }
        feats = extract_features(xss_request)
        feat_dict = dict(zip(ml_distillation_engine.feature_names, feats))

        self.assertGreaterEqual(feat_dict["count_less_than"], 1)
        self.assertGreaterEqual(feat_dict["count_greater_than"], 1)

        xss_rule = next(
            (r for r in ml_distillation_engine.candidate_rules if r.get("attack_type") == "Cross-Site Scripting (XSS)"),
            None
        )
        self.assertIsNotNone(xss_rule)
        matched = ml_distillation_engine._evaluate_rule_conditions(xss_rule["conditions"], feat_dict)
        self.assertTrue(matched)
        print(f"  [Test 3] PASS: XSS delimiters correctly matched candidate rule '{xss_rule['id']}'")

    # =========================================================================
    # 4. Brute Force Behaviour Analysis
    # =========================================================================
    def test_04_brute_force_pattern_analysis(self):
        """Verifies brute-force credential attack telemetry and category assessment."""
        bf_meta = ATTACK_CATEGORIES_METADATA["Brute Force"]
        self.assertEqual(bf_meta["support_level"], "HIGH_CONFIDENCE")
        self.assertIn("http_status", bf_meta["key_features"])
        self.assertIn("is_method_post", bf_meta["key_features"])

        bf_request = {
            "url": "/api/auth/login",
            "method": "POST",
            "parameters": "action=login",
            "user_agent": "Mozilla/5.0",
            "status": 401,
            "response_size": 420
        }
        feats = extract_features(bf_request)
        feat_dict = dict(zip(ml_distillation_engine.feature_names, feats))
        self.assertEqual(feat_dict["http_status"], 401)
        self.assertEqual(feat_dict["is_method_post"], 1)
        print(f"  [Test 4] PASS: Brute force patterns mapped to POST auth and HTTP 401 telemetry")

    # =========================================================================
    # 5. Path Traversal Pattern Analysis
    # =========================================================================
    def test_05_path_traversal_pattern_analysis(self):
        """Verifies path traversal pattern capture via count_slash and url_length."""
        traversal_req = {
            "url": "/download/system/files?path=../../../../../../etc/passwd",
            "method": "GET",
            "user_agent": "Mozilla/5.0",
            "status": 404,
            "response_size": 200
        }
        feats = extract_features(traversal_req)
        feat_dict = dict(zip(ml_distillation_engine.feature_names, feats))

        self.assertGreaterEqual(feat_dict["count_slash"], 5)
        self.assertGreater(feat_dict["url_length"], 35)

        traversal_rule = next(
            (r for r in ml_distillation_engine.candidate_rules if r.get("attack_type") == "Path Traversal"),
            None
        )
        self.assertIsNotNone(traversal_rule)
        matched = ml_distillation_engine._evaluate_rule_conditions(traversal_rule["conditions"], feat_dict)
        self.assertTrue(matched)
        print(f"  [Test 5] PASS: Path traversal successfully triggered candidate rule '{traversal_rule['id']}'")

    # =========================================================================
    # 6. Legitimate Traffic False-Positive Testing
    # =========================================================================
    def test_06_legitimate_traffic_false_positive_testing(self):
        """Verifies candidate rules do NOT flag legitimate, benign requests."""
        normal_samples = [
            {"url": "/dashboard", "method": "GET", "parameters": "", "user_agent": "Mozilla/5.0", "status": 200, "response_size": 4200},
            {"url": "/index.html", "method": "GET", "parameters": "", "user_agent": "Mozilla/5.0", "status": 200, "response_size": 12500},
            {"url": "/api/profile", "method": "GET", "parameters": "tab=overview", "user_agent": "Mozilla/5.0", "status": 200, "response_size": 1800},
            {"url": "/contact-us", "method": "GET", "parameters": "", "user_agent": "Mozilla/5.0", "status": 200, "response_size": 6100},
            {"url": "/static/css/main.css", "method": "GET", "parameters": "v=2.1", "user_agent": "Mozilla/5.0", "status": 200, "response_size": 8900}
        ]

        sqli_rule = ml_distillation_engine.candidate_rules[0]
        xss_rule = ml_distillation_engine.candidate_rules[1]

        for s in normal_samples:
            feats = extract_features(s)
            feat_dict = dict(zip(ml_distillation_engine.feature_names, feats))
            # Benign requests must NOT match SQLi or XSS candidate rules
            self.assertFalse(
                ml_distillation_engine._evaluate_rule_conditions(sqli_rule["conditions"], feat_dict),
                f"False positive on {s['url']}"
            )
            self.assertFalse(
                ml_distillation_engine._evaluate_rule_conditions(xss_rule["conditions"], feat_dict),
                f"False positive on {s['url']}"
            )
        print("  [Test 6] PASS: Zero false positives across legitimate benchmark traffic")

    # =========================================================================
    # 7. Duplicate Rule Prevention
    # =========================================================================
    def test_07_duplicate_rule_prevention(self):
        """Verifies duplicate candidate rules with identical condition signatures are rejected."""
        existing = ml_distillation_engine.candidate_rules[0]
        duplicate_cand = {
            "id": "DISTILL-RULE-999",
            "name": "Duplicate Candidate",
            "attack_type": existing["attack_type"],
            "conditions": list(existing["conditions"])
        }
        self.assertTrue(ml_distillation_engine._is_duplicate(duplicate_cand))
        print(f"  [Test 7] PASS: Duplicate candidate '{duplicate_cand['name']}' successfully detected and prevented")

    # =========================================================================
    # 8. Candidate Validation Engine
    # =========================================================================
    def test_08_candidate_validation(self):
        """Tests the candidate validation engine computing Precision, Recall, FPR, Accuracy and Fidelity."""
        rule_to_validate = ml_distillation_engine.candidate_rules[0]["id"]
        metrics = ml_distillation_engine.validate_candidate_rule(rule_to_validate)

        self.assertIn("precision", metrics)
        self.assertIn("recall", metrics)
        self.assertIn("false_positive_rate", metrics)
        self.assertIn("accuracy", metrics)
        self.assertIn("ml_fidelity", metrics)
        self.assertIn("verdict", metrics)
        self.assertGreater(metrics["precision"], 70.0)
        self.assertLessEqual(metrics["false_positive_rate"], 3.0)
        print(f"  [Test 8] PASS: Validated rule {rule_to_validate} -> Precision: {metrics['precision']}%, FPR: {metrics['false_positive_rate']}%, Verdict: {metrics['verdict']}")

    # =========================================================================
    # 9. Administrator Approval
    # =========================================================================
    def test_09_administrator_approval(self):
        """Verifies that an administrator can approve a validated candidate rule."""
        target_rule = ml_distillation_engine.candidate_rules[0]
        target_id = target_rule["id"]

        with self.client.session_transaction() as sess:
            sess["user"] = {"username": "secops_admin", "role": "ADMIN"}

        res = self.client.post("/api/distillation/approve", json={
            "candidate_id": target_id,
            "activate": True
        })
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertTrue(data["success"])
        self.assertEqual(data["rule"]["status"], "ACTIVE")
        self.assertEqual(data["rule"]["approved_by"], "secops_admin")
        print(f"  [Test 9] PASS: Administrator approved and activated candidate '{target_id}'")

    # =========================================================================
    # 10. Unauthorized Approval Rejection
    # =========================================================================
    def test_10_unauthorized_approval_rejection(self):
        """Verifies non-admin roles (SECURITY ANALYST / VIEWER) are blocked from approving rules."""
        with self.client.session_transaction() as sess:
            sess["user"] = {"username": "junior_analyst", "role": "SECURITY ANALYST"}

        res = self.client.post("/api/distillation/approve", json={
            "candidate_id": "DISTILL-RULE-101",
            "activate": True
        })
        self.assertEqual(res.status_code, 403)

        with self.client.session_transaction() as sess:
            sess["user"] = {"username": "guest_viewer", "role": "VIEWER"}

        res2 = self.client.post("/api/distillation/approve", json={
            "candidate_id": "DISTILL-RULE-101",
            "activate": True
        })
        self.assertEqual(res2.status_code, 403)
        print("  [Test 10] PASS: Non-admin approval attempts correctly returned HTTP 403 Forbidden")

    # =========================================================================
    # 11. Rule Activation in RuleEngine
    # =========================================================================
    def test_11_rule_activation(self):
        """Verifies that an approved & activated rule is evaluated in RuleEngine.inspect_request."""
        active_rule = {
            "id": "DISTILL-RULE-TEST-ACTIVE",
            "name": "Active Test Distilled Rule",
            "attack_type": "SQL Injection",
            "pattern": r"(?i)union\s+select",
            "risk_weight": 85,
            "is_active": True,
            "is_distilled": True
        }
        live_rule_engine.register_distilled_rule(active_rule)

        res = live_rule_engine.inspect_request({
            "url": "/search?q=1 UNION SELECT * FROM users",
            "method": "GET"
        })
        self.assertTrue(res["has_matched"])
        distilled_matches = [m for m in res["matched_indicators"] if m.get("is_distilled")]
        self.assertGreater(len(distilled_matches), 0)
        print(f"  [Test 11] PASS: Activated distilled rule matched payload in live RuleEngine: {distilled_matches[0]['label']}")

    # =========================================================================
    # 12. Rule Deactivation / Rollback
    # =========================================================================
    def test_12_rule_deactivation(self):
        """Verifies that an active distilled rule can be rolled back / deactivated cleanly."""
        rule_id = "DISTILL-RULE-TEST-ACTIVE"
        with self.client.session_transaction() as sess:
            sess["user"] = {"username": "secops_admin", "role": "ADMIN"}

        # Deactivate
        live_rule_engine.deactivate_distilled_rule(rule_id)
        self.assertFalse(any(r.get("id") == rule_id for r in live_rule_engine.get_distilled_rules()))

        # Verify it no longer matches as that specific distilled rule
        res = live_rule_engine.inspect_request({
            "url": "/search?q=1 UNION SELECT * FROM users",
            "method": "GET"
        })
        matches = [m for m in res["matched_indicators"] if m.get("rule_id") == rule_id]
        self.assertEqual(len(matches), 0)
        print(f"  [Test 12] PASS: Distilled rule '{rule_id}' cleanly deactivated and rolled back")

    # =========================================================================
    # 13. Existing RuleEngine Regression Tests
    # =========================================================================
    def test_13_existing_rule_engine_regression(self):
        """Verifies existing RuleEngine signatures (SQLi, XSS, Path Traversal) remain untouched."""
        test_engine = RuleEngine()

        # SQL Injection
        r1 = test_engine.inspect_request({"url": "/login?id=1' OR '1'='1", "method": "GET"})
        self.assertTrue(r1["has_matched"])
        self.assertEqual(r1["detected_attack_type"], "SQL Injection")

        # XSS
        r2 = test_engine.inspect_request({"url": "/home?msg=<script>alert('pwn')</script>", "method": "GET"})
        self.assertTrue(r2["has_matched"])
        self.assertEqual(r2["detected_attack_type"], "Cross-Site Scripting (XSS)")

        # Path Traversal
        r3 = test_engine.inspect_request({"url": "/read?file=../../../../etc/passwd", "method": "GET"})
        self.assertTrue(r3["has_matched"])
        self.assertEqual(r3["detected_attack_type"], "Parameter Tampering")

        # Benign
        r4 = test_engine.inspect_request({"url": "/index.html", "method": "GET"})
        self.assertFalse(r4["has_matched"])
        print("  [Test 13] PASS: Existing RuleEngine core signatures and behavior fully verified")

    # =========================================================================
    # 14. Existing ML Detection Regression Tests
    # =========================================================================
    def test_14_existing_ml_detection_regression(self):
        """Verifies existing Isolation Forest model behavior and output format are completely preserved."""
        model = AnomalyModel()
        benign_feats = [18.0, 0.0, 64.0, 2.8, 0.0, 1500.0, 200.0, 1.0, 0.0, 1.5, 0.0, 0.0, 0.0, 0.0, 0.0]
        res = model.predict(benign_feats)

        self.assertIn("is_anomaly", res)
        self.assertIn("score", res)
        self.assertIsInstance(res["is_anomaly"], bool)
        self.assertIsInstance(res["score"], float)
        self.assertFalse(res["is_anomaly"])
        self.assertLess(res["score"], 50.0)
        print(f"  [Test 14] PASS: Existing Isolation Forest anomaly model intact (Score: {res['score']})")

    # =========================================================================
    # 15. Existing Seven Advanced-Feature Regression Tests
    # =========================================================================
    def test_15_existing_seven_advanced_features_regression(self):
        """Verifies that all 7 previously integrated advanced features remain fully operational."""
        # 1. Explainable AI (SHAP)
        payload = {
            "url": "/login?id=1' UNION SELECT username, password FROM users --",
            "method": "POST",
            "source_ip": "198.51.100.22"
        }
        res = self.client.post("/api/xai/explain", json=payload)
        self.assertEqual(res.status_code, 200)
        exp_data = res.get_json()
        self.assertTrue(exp_data["success"])
        exp = exp_data["explanation"]
        self.assertIn("narrative_explanation", exp)
        self.assertIn("feature_contributions", exp)

        # 2. Adaptive Threat Response
        resp = adaptive_response_engine.evaluate_response(
            source_ip="198.51.100.99", risk_score=95, severity="CRITICAL",
            attack_type="SQL Injection", detection_reason="Test"
        )
        self.assertEqual(resp["response_level"], "CRITICAL")
        adaptive_response_engine.release_quarantined_ip("198.51.100.99", admin_username="admin", reason="Test release")

        # 3. Behavioural Baseline
        summary = behavioral_baseline_learner.get_baseline_profile()
        self.assertIn("diurnal_chart_data", summary)

        # 4. Forensic Hash Chain
        chain_status = forensic_hash_chain.verify_chain()
        self.assertTrue(chain_status["is_valid"])

        # 5. ML Drift Monitor
        drift_res = self.client.get("/api/drift/status")
        self.assertEqual(drift_res.status_code, 200)
        self.assertTrue(drift_res.get_json()["success"])

        # 6. Attack Graph
        graph = attack_graph_engine.build_graph()
        self.assertIn("nodes", graph)
        self.assertIn("links", graph)

        # 7. Evaluation Lab
        eval_res = self.client.get("/api/evaluation/latest")
        self.assertEqual(eval_res.status_code, 200)
        eval_data = eval_res.get_json()
        self.assertTrue(eval_data["success"])
        self.assertIn("configurations", eval_data)

        print("  [Test 15] PASS: All 7 previously implemented advanced features operational without regression")


if __name__ == "__main__":
    unittest.main()
