"""
ZeroAttack / SENTRIQ 2.0 - Comprehensive Verification Test Suite
Tests real-time detection, WAF before_request middleware, IP quarantine,
failed-login tracking, AES-256-GCM forensics, and RBAC on localhost.
"""

import sys
import os
import unittest
import json
import datetime
import time

PROJECT_ROOT = r"c:\Users\praveena\Downloads\ZeroAttack"
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from app import create_app
from database.db import db_manager
from detection.rule_engine import RuleEngine
from detection.anomaly_detector import AnomalyDetector
from detection.risk_scoring import RiskScorer
from security.encryption import SecurityEncryptionService


class TestZeroAttackUpgrade(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        cls.client = cls.app.test_client()
        cls.crypto = SecurityEncryptionService()

    def setUp(self):
        # Reset any active blocks and events from previous tests
        db_manager.in_memory_blocked_ips.clear()
        db_manager.in_memory_events.clear()

    # -------------------------------------------------------------
    # 1. NORMAL LEGITIMATE TRAFFIC
    # -------------------------------------------------------------
    def test_01_normal_traffic_allowed(self):
        """Verifies that legitimate requests are allowed through and not blocked."""
        response = self.client.get("/security-test?page=home&category=books&sort=asc", headers={"X-Forwarded-For": "10.0.0.1"})
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data.get("status"), "ALLOWED")

        # Verify IP is not quarantined
        self.assertFalse(db_manager.is_ip_blocked("10.0.0.1"))

    def test_02_health_check_operational(self):
        """Verifies system health check endpoint."""
        response = self.client.get("/api/health")
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data.get("status"), "OPERATIONAL")

    # -------------------------------------------------------------
    # 2. SQL INJECTION REAL-TIME DETECTION & BLOCKING
    # -------------------------------------------------------------
    def test_03_sqli_union_select_blocked(self):
        """Verifies UNION SELECT injection is blocked in real-time with HTTP 403."""
        ip = "192.168.10.1"
        response = self.client.get(
            "/security-test?id=1%20UNION%20SELECT%20null,username,password%20FROM%20users--",
            headers={"X-Forwarded-For": ip, "User-Agent": "Mozilla/5.0"}
        )
        self.assertEqual(response.status_code, 403)
        data = response.get_json()
        self.assertEqual(data.get("status"), "BLOCKED")
        self.assertEqual(data.get("attack_type"), "SQL Injection")
        self.assertGreaterEqual(data.get("risk_score"), 80)

        # Verify IP is quarantined in db_manager
        self.assertTrue(db_manager.is_ip_blocked(ip))

        # Subsequent normal requests from this IP must also be blocked with 403
        subsequent = self.client.get("/security-test?page=home", headers={"X-Forwarded-For": ip})
        self.assertEqual(subsequent.status_code, 403)

    def test_04_sqli_tautology_blocked(self):
        """Verifies boolean tautology injection (' OR 1=1) is detected and blocked."""
        ip = "192.168.10.2"
        response = self.client.get(
            "/security-test?username=admin'%20OR%20'1'='1",
            headers={"X-Forwarded-For": ip}
        )
        self.assertEqual(response.status_code, 403)
        data = response.get_json()
        self.assertEqual(data.get("attack_type"), "SQL Injection")
        self.assertTrue(db_manager.is_ip_blocked(ip))

    # -------------------------------------------------------------
    # 3. XSS REAL-TIME DETECTION & BLOCKING
    # -------------------------------------------------------------
    def test_05_xss_script_tag_blocked(self):
        """Verifies raw script tag XSS injection is blocked with HTTP 403."""
        ip = "192.168.20.1"
        response = self.client.post(
            "/security-test",
            data='{"comment": "<script>alert(document.cookie)</script>"}',
            content_type="application/json",
            headers={"X-Forwarded-For": ip}
        )
        self.assertEqual(response.status_code, 403)
        data = response.get_json()
        self.assertEqual(data.get("attack_type"), "Cross-Site Scripting (XSS)")
        self.assertTrue(db_manager.is_ip_blocked(ip))

    def test_06_xss_dom_event_handler_blocked(self):
        """Verifies event-handler XSS injection is detected and blocked."""
        ip = "192.168.20.2"
        response = self.client.get(
            "/security-test?q=%3Cimg%20src=x%20onerror=alert(1)%3E",
            headers={"X-Forwarded-For": ip}
        )
        self.assertEqual(response.status_code, 403)
        data = response.get_json()
        self.assertEqual(data.get("attack_type"), "Cross-Site Scripting (XSS)")

    # -------------------------------------------------------------
    # 4. PATH TRAVERSAL & PARAMETER TAMPERING
    # -------------------------------------------------------------
    def test_07_path_traversal_etc_passwd_blocked(self):
        """Verifies /etc/passwd path traversal is blocked with HTTP 403."""
        ip = "192.168.30.1"
        response = self.client.get(
            "/security-test?file=../../../../etc/passwd",
            headers={"X-Forwarded-For": ip}
        )
        self.assertEqual(response.status_code, 403)
        data = response.get_json()
        self.assertEqual(data.get("attack_type"), "Parameter Tampering")
        self.assertTrue(db_manager.is_ip_blocked(ip))

    def test_08_double_url_encoded_traversal_blocked(self):
        """Verifies double URL encoded traversal (%252e%252e%252f) is unnested and blocked."""
        ip = "192.168.30.2"
        response = self.client.get(
            "/security-test?page=%252e%252e%252f%252e%252e%252fetc%2fpasswd",
            headers={"X-Forwarded-For": ip}
        )
        self.assertEqual(response.status_code, 403)
        data = response.get_json()
        self.assertEqual(data.get("attack_type"), "Parameter Tampering")

    # -------------------------------------------------------------
    # 5. FAILED LOGIN BRUTE-FORCE TRACKING & BLOCKING
    # -------------------------------------------------------------
    def test_09_brute_force_login_quarantine(self):
        """Verifies that 5 consecutive failed login attempts trigger auto-quarantine."""
        ip = "192.168.40.1"
        # 4 failed attempts
        for i in range(4):
            res = self.client.post(
                "/api/auth/login",
                json={"username": "victim_user", "password": f"wrong_pass_{i}"},
                headers={"X-Forwarded-For": ip}
            )
            self.assertEqual(res.status_code, 401)
            self.assertFalse(db_manager.is_ip_blocked(ip))

        # 5th failed attempt: triggers brute force quarantine
        res5 = self.client.post(
            "/api/auth/login",
            json={"username": "victim_user", "password": "wrong_pass_final"},
            headers={"X-Forwarded-For": ip}
        )
        self.assertEqual(res5.status_code, 401)
        self.assertTrue(db_manager.is_ip_blocked(ip))

        # 6th request from this IP is blocked at WAF layer with 403
        res6 = self.client.post(
            "/api/auth/login",
            json={"username": "victim_user", "password": "any_pass"},
            headers={"X-Forwarded-For": ip}
        )
        self.assertEqual(res6.status_code, 403)

    # -------------------------------------------------------------
    # 6. IP QUARANTINE EXPIRY & UNBLOCKING
    # -------------------------------------------------------------
    def test_10_ip_quarantine_expiry_and_unblock(self):
        """Verifies IP quarantine expiration logic and unblocking mechanism."""
        ip = "192.168.50.1"
        # 1. Block manually
        db_manager.block_ip(ip, reason="Test block", risk_score=85, duration_minutes=30)
        self.assertTrue(db_manager.is_ip_blocked(ip))

        # 2. Simulate expiration by setting past expiration date
        for entry in db_manager.in_memory_blocked_ips:
            if entry["ip_address"] == ip:
                entry["expires_at"] = (datetime.datetime.utcnow() - datetime.timedelta(minutes=1)).isoformat()

        # 3. is_ip_blocked should detect expiration and return False
        self.assertFalse(db_manager.is_ip_blocked(ip))

        # 4. Block again and unblock
        db_manager.block_ip(ip, reason="Second block", risk_score=85, duration_minutes=30)
        self.assertTrue(db_manager.is_ip_blocked(ip))
        db_manager.unblock_ip(ip, username="admin")
        self.assertFalse(db_manager.is_ip_blocked(ip))

    # -------------------------------------------------------------
    # 7. FORENSIC RECORD AES-256-GCM ENCRYPTION & DECRYPTION
    # -------------------------------------------------------------
    def test_11_forensic_encryption_decryption(self):
        """Verifies AES-256-GCM encryption and authorized plaintext recovery."""
        sample_packet = {
            "source_ip": "192.168.99.1",
            "method": "POST",
            "url": "/login",
            "parameters": "user=admin' OR 1=1--"
        }
        encrypted = self.crypto.encrypt_payload(sample_packet)
        self.assertIsInstance(encrypted, str)
        self.assertNotIn("192.168.99.1", encrypted) # Ciphertext must not reveal plaintext

        decrypted = self.crypto.decrypt_payload(encrypted)
        decrypted_dict = json.loads(decrypted)
        self.assertEqual(decrypted_dict["source_ip"], "192.168.99.1")
        self.assertEqual(decrypted_dict["parameters"], "user=admin' OR 1=1--")

    # -------------------------------------------------------------
    # 8. RBAC AND DASHBOARD TELEMETRY
    # -------------------------------------------------------------
    def test_12_rbac_and_events_api(self):
        """Verifies authentication, RBAC, and event listing."""
        # Login as admin demo user
        login_res = self.client.post("/api/auth/login", json={"username": "admin", "password": "admin123"})
        self.assertEqual(login_res.status_code, 200)
        token = login_res.get_json()["token"]

        # View events
        events_res = self.client.get("/api/events")
        self.assertEqual(events_res.status_code, 200)
        events_data = events_res.get_json()
        self.assertIn("events", events_data)

        # View blocked IPs
        ips_res = self.client.get("/api/ips")
        self.assertEqual(ips_res.status_code, 200)

    # -------------------------------------------------------------
    # 9. DASHBOARD POLLING FALSE POSITIVE PREVENTION
    # -------------------------------------------------------------
    def test_13_dashboard_polling_no_false_positive(self):
        """Verifies repeated dashboard polling and UI navigation do NOT trigger false Behavioral Anomalies."""
        initial_event_count = len(db_manager.in_memory_events)
        
        # Simulate high-frequency frontend dashboard polling
        for _ in range(40):
            res_stats = self.client.get("/api/dashboard/stats", headers={"User-Agent": "Mozilla/5.0"})
            self.assertEqual(res_stats.status_code, 200)
            res_events = self.client.get("/api/events", headers={"User-Agent": "Mozilla/5.0"})
            self.assertEqual(res_events.status_code, 200)
            res_status = self.client.get("/api/monitor/status", headers={"User-Agent": "Mozilla/5.0"})
            self.assertEqual(res_status.status_code, 200)
            res_home = self.client.get("/", headers={"User-Agent": "Mozilla/5.0"})
            self.assertEqual(res_home.status_code, 200)

        final_event_count = len(db_manager.in_memory_events)
        self.assertEqual(initial_event_count, final_event_count, "Polling created false positive events!")

        # Verify stats metrics remain clean
        stats = self.client.get("/api/dashboard/stats").get_json()["metrics"]
        self.assertEqual(stats["detected_attacks"], 0)
        self.assertEqual(stats["current_risk_level"], "NORMAL (LOW)")

    # -------------------------------------------------------------
    # 10. ATTACK ON INTERNAL ENDPOINTS IS STILL INSPECTED & BLOCKED
    # -------------------------------------------------------------
    def test_14_attack_on_internal_endpoint_blocked(self):
        """Verifies attacks targeting internal routes (e.g. SQLi in /api/events query) are blocked with HTTP 403."""
        ip = "192.168.60.1"
        res = self.client.get(
            "/api/events?search=%27%20OR%20%271%27=%271",
            headers={"X-Forwarded-For": ip, "User-Agent": "Mozilla/5.0"}
        )
        self.assertEqual(res.status_code, 403)
        self.assertTrue(db_manager.is_ip_blocked(ip))

    # -------------------------------------------------------------
    # 11. BEHAVIORAL ANOMALY DETECTION INTEGRITY
    # -------------------------------------------------------------
    def test_15_behavioral_anomaly_preserved_for_suspicious_burst(self):
        """Verifies high-velocity anomalous requests to target endpoints are still flagged."""
        res = self.client.post(
            "/api/events/analyze",
            json={
                "source_ip": "192.168.70.1",
                "method": "POST",
                "url": "/login",
                "parameters": "user=root&pass=toor",
                "user_agent": "Python-urllib/3.8",
                "frequency": 48,
                "event_source": "SIMULATOR"
            }
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data.get("attack_type"), "Behavioral Anomaly")
        self.assertGreaterEqual(data.get("risk_score"), 30)

    # -------------------------------------------------------------
    # 12. MACHINE LEARNING ISOLATION FOREST INTEGRITY
    # -------------------------------------------------------------
    def test_16_ml_isolation_forest_integrity(self):
        """Verifies ML Isolation Forest feature extraction and anomaly scoring are active."""
        from routes.events import ml_anomaly_model
        from ml.feature_extractor import extract_features
        
        sample_event = {
            "url": "/api/v1/data?token=123",
            "method": "GET",
            "user_agent": "Mozilla/5.0",
            "headers": {"User-Agent": "Mozilla/5.0"},
            "status": 200,
            "response_size": 128
        }
        features = extract_features(sample_event)
        self.assertIsInstance(features, list)
        self.assertEqual(len(features), 15)
        
        pred = ml_anomaly_model.predict(features)
        self.assertIn("is_anomaly", pred)
        self.assertIn("score", pred)


if __name__ == "__main__":
    unittest.main()
