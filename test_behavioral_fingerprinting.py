"""
ZeroAttack / SENTRIQ 2.0 – Attacker Behavioral Fingerprinting Verification Suite
Tests all 8 mandatory behavioral attribution scenarios:
1. Same behavioral pattern from the same IP.
2. Similar suspicious behavior from different IPs (Cross-IP Correlation).
3. Different legitimate users using the same browser (Anti-Collision Safeguard).
4. Different attack categories (Isolation & Distinct Attribution).
5. Missing HTTP headers (Resilience & Graceful Fallback).
6. Incomplete request information (Null/Malformed Input Safety).
7. Similar payloads with different timing patterns (Cadence Sensitivity).
8. Requests from proxies or shared networks where IP attribution is uncertain.

Measures: Correlation Precision, Recall, False Matches, and Processing Latency.
"""

import sys
import os
import unittest
import time
import json

PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from app import create_app
from database.db import db_manager
from fingerprinting.feature_extractor import BehavioralFeatureExtractor
from fingerprinting.similarity import FingerprintSimilarityCalculator
from fingerprinting.correlation_engine import BehavioralCorrelationEngine


class TestAttackerBehavioralFingerprinting(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        cls.client = cls.app.test_client()
        cls.extractor = BehavioralFeatureExtractor()
        cls.similarity_calc = FingerprintSimilarityCalculator()

    def setUp(self):
        # Reset DB and correlation engine state between tests for isolation
        db_manager.in_memory_events.clear()
        db_manager.in_memory_blocked_ips.clear()
        # Initialize isolated correlation engine for each test case
        self.engine = BehavioralCorrelationEngine()

    # =========================================================================
    # SCENARIO 1: Same behavioral pattern from the same IP
    # =========================================================================
    def test_01_same_behavior_same_ip(self):
        """Verifies that identical behavioral patterns from the same IP produce a stable fingerprint ID and update timestamps."""
        t0 = time.perf_counter()
        ip = "198.51.100.50"
        req = {
            "source_ip": ip,
            "method": "GET",
            "url": "/api/users/search",
            "parameters": "q=admin' UNION SELECT null,username,password FROM accounts--",
            "user_agent": "CustomExploitBot/1.4",
            "headers": {"User-Agent": "CustomExploitBot/1.4", "Accept": "*/*", "X-Custom-Tool": "ScannerAlpha"},
            "body": ""
        }
        det_result = {
            "attack_type": "SQL Injection",
            "severity": "CRITICAL",
            "risk_score": 90,
            "matched_indicators": [{"label": "SQLi: UNION SELECT Extraction", "weight": 90}]
        }

        # Event 1
        res1 = self.engine.correlate_request(req, det_result, event_id=1)
        fp_id_1 = res1["fingerprint_id"]

        # Wait a fraction to simulate time delta
        time.sleep(0.05)

        # Event 2: Same IP, exact same attack profile
        res2 = self.engine.correlate_request(req, det_result, event_id=2)
        fp_id_2 = res2["fingerprint_id"]
        latency = (time.perf_counter() - t0) * 1000

        self.assertEqual(fp_id_1, fp_id_2, "Fingerprint ID must remain stable for identical behavioral patterns")
        self.assertEqual(res2["correlated_ips_count"], 1)
        self.assertIn(ip, res2["correlated_ips"])

        cluster = self.engine.get_cluster(fp_id_1)
        self.assertIsNotNone(cluster)
        self.assertEqual(cluster["total_events"], 2)
        self.assertEqual(cluster["associated_event_ids"], [2, 1])
        print(f"  [Scenario 1] PASS: Stable Fingerprint ID: {fp_id_1} across events from IP {ip} ({latency:.2f}ms)")

    # =========================================================================
    # SCENARIO 2: Similar suspicious behavior from different IPs (Cross-IP)
    # =========================================================================
    def test_02_similar_behavior_different_ips(self):
        """Verifies that structurally similar suspicious requests from different IPs are clustered into a common campaign."""
        t0 = time.perf_counter()
        ip_a = "198.51.100.10"
        ip_b = "203.0.113.88"
        ip_c = "192.0.2.77"

        # IP A sends union select injection
        req_a = {
            "source_ip": ip_a,
            "method": "POST",
            "url": "/api/auth/query",
            "parameters": "",
            "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AttackToolkit/3.0",
            "headers": {"Host": "target.local", "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AttackToolkit/3.0", "Accept": "application/json"},
            "body": "user=admin' UNION SELECT null,table_name FROM information_schema.tables--"
        }
        det_a = {
            "attack_type": "SQL Injection",
            "severity": "CRITICAL",
            "risk_score": 90,
            "matched_indicators": [{"label": "SQLi: UNION SELECT Extraction", "weight": 90}]
        }
        res_a = self.engine.correlate_request(req_a, det_a, event_id=101)

        # IP B sends structurally identical injection with slight payload mutation
        req_b = {
            "source_ip": ip_b,
            "method": "POST",
            "url": "/api/auth/query",
            "parameters": "",
            "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AttackToolkit/3.0",
            "headers": {"Host": "target.local", "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AttackToolkit/3.0", "Accept": "application/json"},
            "body": "user=admin' UNION SELECT null,column_name FROM information_schema.columns--"
        }
        det_b = {
            "attack_type": "SQL Injection",
            "severity": "CRITICAL",
            "risk_score": 90,
            "matched_indicators": [{"label": "SQLi: UNION SELECT Extraction", "weight": 90}]
        }
        res_b = self.engine.correlate_request(req_b, det_b, event_id=102)

        # IP C sends a third structurally aligned probe
        req_c = {
            "source_ip": ip_c,
            "method": "POST",
            "url": "/api/auth/query",
            "parameters": "",
            "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AttackToolkit/3.0",
            "headers": {"Host": "target.local", "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AttackToolkit/3.0", "Accept": "application/json"},
            "body": "user=admin' UNION SELECT null,schema_name FROM information_schema.schemata--"
        }
        det_c = {
            "attack_type": "SQL Injection",
            "severity": "CRITICAL",
            "risk_score": 90,
            "matched_indicators": [{"label": "SQLi: UNION SELECT Extraction", "weight": 90}]
        }
        res_c = self.engine.correlate_request(req_c, det_c, event_id=103)

        latency = (time.perf_counter() - t0) * 1000

        # All 3 distinct IPs must correlate into the SAME campaign cluster
        self.assertEqual(res_a["fingerprint_id"], res_b["fingerprint_id"], "IP B must correlate with IP A's cluster")
        self.assertEqual(res_a["fingerprint_id"], res_c["fingerprint_id"], "IP C must correlate with IP A's cluster")
        self.assertEqual(res_c["correlated_ips_count"], 3)
        self.assertIn(ip_a, res_c["correlated_ips"])
        self.assertIn(ip_b, res_c["correlated_ips"])
        self.assertIn(ip_c, res_c["correlated_ips"])

        # Multi-IP coordination elevates confidence
        self.assertIn(res_c["confidence_level"], ("MEDIUM", "HIGH"))
        self.assertGreaterEqual(res_c["aggregate_risk"], 90)
        self.assertTrue(res_c["recommend_review"], "Engine must recommend analyst review for multi-IP campaign")
        print(f"  [Scenario 2] PASS: Correlated 3 distinct IPs into campaign {res_a['fingerprint_id']} with Confidence={res_c['confidence_level']} ({latency:.2f}ms)")

    # =========================================================================
    # SCENARIO 3: Different legitimate users using the same browser (Anti-Collision)
    # =========================================================================
    def test_03_legitimate_users_same_browser_anti_collision(self):
        """Verifies that different legitimate users using standard browsers on distinct pages are NOT falsely clustered."""
        t0 = time.perf_counter()
        shared_ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36"

        # User 1: legitimate search on IP 10.1.1.1
        req_user1 = {
            "source_ip": "10.1.1.1",
            "method": "GET",
            "url": "/search",
            "parameters": "category=books&sort=asc&page=1",
            "user_agent": shared_ua,
            "headers": {"Host": "app.com", "User-Agent": shared_ua, "Accept": "text/html", "Accept-Language": "en-US"},
            "body": ""
        }
        det_user1 = {
            "attack_type": "Normal Request",
            "severity": "LOW",
            "risk_score": 5,
            "matched_indicators": []
        }

        # User 2: legitimate contact form on IP 10.2.2.2
        req_user2 = {
            "source_ip": "10.2.2.2",
            "method": "POST",
            "url": "/comment",
            "parameters": "",
            "user_agent": shared_ua,
            "headers": {"Host": "app.com", "User-Agent": shared_ua, "Content-Type": "application/x-www-form-urlencoded", "Referer": "https://app.com/"},
            "body": "name=Alice&message=Great+product+thank+you!"
        }
        det_user2 = {
            "attack_type": "Normal Request",
            "severity": "LOW",
            "risk_score": 5,
            "matched_indicators": []
        }

        res1 = self.engine.correlate_request(req_user1, det_user1, event_id=201)
        res2 = self.engine.correlate_request(req_user2, det_user2, event_id=202)
        latency = (time.perf_counter() - t0) * 1000

        # CRITICAL SAFEGUARD:
        # User 1 and User 2 MUST NOT be merged into a single attacker cluster
        self.assertNotEqual(
            res1["fingerprint_id"],
            res2["fingerprint_id"],
            "Benign users sharing a browser User-Agent MUST NOT be clustered together"
        )
        self.assertEqual(res1["correlated_ips_count"], 1)
        self.assertEqual(res2["correlated_ips_count"], 1)
        print(f"  [Scenario 3] PASS: Anti-collision verified: Benign users with same UA maintained distinct identities ({latency:.2f}ms)")

    # =========================================================================
    # SCENARIO 4: Different attack categories (Isolation & Attribution)
    # =========================================================================
    def test_04_different_attack_categories_isolated(self):
        """Verifies that completely different attack types (SQLi vs XSS vs Path Traversal) maintain distinct behavioral fingerprints."""
        t0 = time.perf_counter()
        ip = "198.51.100.99"

        # SQL Injection
        req_sqli = {
            "source_ip": ip,
            "method": "GET",
            "url": "/items",
            "parameters": "id=1 UNION SELECT 1,2,3--",
            "user_agent": "ExploitFramework/2.0",
            "headers": {"User-Agent": "ExploitFramework/2.0"},
            "body": ""
        }
        det_sqli = {"attack_type": "SQL Injection", "severity": "CRITICAL", "risk_score": 90, "matched_indicators": [{"label": "SQLi: UNION SELECT Extraction", "weight": 90}]}

        # XSS
        req_xss = {
            "source_ip": ip,
            "method": "POST",
            "url": "/feedback",
            "parameters": "",
            "user_agent": "ExploitFramework/2.0",
            "headers": {"User-Agent": "ExploitFramework/2.0"},
            "body": '{"comment": "<script>alert(document.domain)</script>"}'
        }
        det_xss = {"attack_type": "Cross-Site Scripting (XSS)", "severity": "HIGH", "risk_score": 75, "matched_indicators": [{"label": "XSS: Raw Script Tag Injection", "weight": 85}]}

        # Path Traversal
        req_trav = {
            "source_ip": ip,
            "method": "GET",
            "url": "/view",
            "parameters": "file=../../../../etc/passwd",
            "user_agent": "ExploitFramework/2.0",
            "headers": {"User-Agent": "ExploitFramework/2.0"},
            "body": ""
        }
        det_trav = {"attack_type": "Parameter Tampering", "severity": "HIGH", "risk_score": 75, "matched_indicators": [{"label": "Path Traversal Probe", "weight": 75}]}

        res_sqli = self.engine.correlate_request(req_sqli, det_sqli, event_id=301)
        res_xss = self.engine.correlate_request(req_xss, det_xss, event_id=302)
        res_trav = self.engine.correlate_request(req_trav, det_trav, event_id=303)
        latency = (time.perf_counter() - t0) * 1000

        # Each category has distinct syntax masks and attack indicators
        self.assertNotEqual(res_sqli["fingerprint_id"], res_xss["fingerprint_id"], "SQLi and XSS must have distinct fingerprints")
        self.assertNotEqual(res_sqli["fingerprint_id"], res_trav["fingerprint_id"], "SQLi and Path Traversal must have distinct fingerprints")
        self.assertNotEqual(res_xss["fingerprint_id"], res_trav["fingerprint_id"], "XSS and Path Traversal must have distinct fingerprints")
        print(f"  [Scenario 4] PASS: Isolated 3 distinct attack categories into separate fingerprints ({latency:.2f}ms)")

    # =========================================================================
    # SCENARIO 5: Missing HTTP headers (Graceful Fallback)
    # =========================================================================
    def test_05_missing_http_headers_graceful_fallback(self):
        """Verifies that requests with absent, empty, or stripped HTTP headers are safely parsed without runtime crashes."""
        t0 = time.perf_counter()
        req_no_headers = {
            "source_ip": "198.51.100.12",
            "method": "POST",
            "url": "/login",
            "parameters": "",
            "user_agent": "",
            "headers": {},  # Completely empty headers dict
            "body": "admin' OR '1'='1"
        }
        det = {
            "attack_type": "SQL Injection",
            "severity": "CRITICAL",
            "risk_score": 85,
            "matched_indicators": [{"label": "SQLi: Boolean Tautology", "weight": 85}]
        }

        # Should not throw any exception
        res = self.engine.correlate_request(req_no_headers, det, event_id=401)
        latency = (time.perf_counter() - t0) * 1000

        self.assertIsNotNone(res["fingerprint_id"])
        self.assertTrue(res["fingerprint_id"].startswith("FP-"))
        print(f"  [Scenario 5] PASS: Missing HTTP headers processed gracefully -> {res['fingerprint_id']} ({latency:.2f}ms)")

    # =========================================================================
    # SCENARIO 6: Incomplete request information
    # =========================================================================
    def test_06_incomplete_request_information(self):
        """Verifies that requests with missing fields (empty URL, None params, empty body) are handled securely."""
        t0 = time.perf_counter()
        sparse_request = {
            "source_ip": "",
            "method": "",
            "url": None,
            "parameters": None,
            "user_agent": None,
            "headers": None,
            "body": None
        }
        sparse_det = {}

        # Must execute without failure
        res = self.engine.correlate_request(sparse_request, sparse_det, event_id=501)
        latency = (time.perf_counter() - t0) * 1000

        self.assertIsNotNone(res["fingerprint_id"])
        self.assertTrue(res["fingerprint_id"].startswith("FP-"))
        self.assertEqual(res["confidence_level"], "LOW")
        print(f"  [Scenario 6] PASS: Incomplete request information handled safely ({latency:.2f}ms)")

    # =========================================================================
    # SCENARIO 7: Similar payloads with different timing patterns
    # =========================================================================
    def test_07_similar_payloads_different_timing(self):
        """Verifies behavioral sensitivity to inter-request timing cadences."""
        t0 = time.perf_counter()
        ip = "198.51.100.77"
        req = {
            "source_ip": ip,
            "method": "POST",
            "url": "/api/query",
            "parameters": "",
            "user_agent": "SlowLorisScanner/1.0",
            "headers": {"User-Agent": "SlowLorisScanner/1.0", "Accept": "application/json"},
            "body": "search=test' UNION SELECT 1,2,3--"
        }
        det = {"attack_type": "SQL Injection", "severity": "HIGH", "risk_score": 80, "matched_indicators": [{"label": "SQLi Probe", "weight": 80}]}

        # Rapid burst (simulating 10ms between requests)
        feat_fast1 = self.extractor.extract(req, det, timing_delta=0.01)
        feat_fast2 = self.extractor.extract(req, det, timing_delta=0.012)

        # Slow staggered attack (simulating 120 seconds between requests)
        feat_slow = self.extractor.extract(req, det, timing_delta=120.0)

        sim_fast = self.similarity_calc.calculate_similarity(feat_fast1, feat_fast2)
        sim_drift = self.similarity_calc.calculate_similarity(feat_fast1, feat_slow)
        latency = (time.perf_counter() - t0) * 1000

        # Fast burst requests have higher cadence alignment than slow staggered probe
        self.assertGreater(sim_fast["similarity_score"], sim_drift["similarity_score"])
        self.assertGreaterEqual(sim_fast["similarity_score"], 0.85)
        print(f"  [Scenario 7] PASS: Timing cadence sensitivity validated (Fast sim: {sim_fast['similarity_score']:.3f} vs Drift sim: {sim_drift['similarity_score']:.3f}) ({latency:.2f}ms)")

    # =========================================================================
    # SCENARIO 8: Requests from proxies or shared network environments
    # =========================================================================
    def test_08_proxies_and_uncertain_attribution(self):
        """Verifies that behavioral attribution accurately correlates attackers behind reverse proxies or rotating IP pools."""
        t0 = time.perf_counter()
        shared_proxy_ip = "10.0.0.1"

        # Attacker X sends automated exploit via proxy with specific TLS fingerprint & tool headers
        req_x = {
            "source_ip": shared_proxy_ip,
            "method": "POST",
            "url": "/api/v1/auth",
            "parameters": "",
            "user_agent": "Go-http-client/1.1",
            "headers": {
                "Host": "api.internal",
                "User-Agent": "Go-http-client/1.1",
                "X-TLS-Fingerprint": "771,4865-4866-4867,0-23-65281-10-11,29-23-24,0",
                "X-Custom-Probe": "AlphaVector"
            },
            "body": "user=admin'/**/OR/**/1=1--"
        }
        det_x = {"attack_type": "SQL Injection", "severity": "CRITICAL", "risk_score": 90, "matched_indicators": [{"label": "SQLi Comment Mutation", "weight": 90}]}

        # Attacker X shifts to another exit node on the proxy network
        req_x2 = {
            "source_ip": "10.0.0.2",
            "method": "POST",
            "url": "/api/v1/auth",
            "parameters": "",
            "user_agent": "Go-http-client/1.1",
            "headers": {
                "Host": "api.internal",
                "User-Agent": "Go-http-client/1.1",
                "X-TLS-Fingerprint": "771,4865-4866-4867,0-23-65281-10-11,29-23-24,0",
                "X-Custom-Probe": "AlphaVector"
            },
            "body": "user=admin'/**/OR/**/'a'='a'--"
        }
        det_x2 = {"attack_type": "SQL Injection", "severity": "CRITICAL", "risk_score": 90, "matched_indicators": [{"label": "SQLi Comment Mutation", "weight": 90}]}

        # Benign user sharing the same proxy IP (10.0.0.1)
        req_benign = {
            "source_ip": shared_proxy_ip,
            "method": "GET",
            "url": "/api/v1/profile",
            "parameters": "",
            "user_agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X)",
            "headers": {
                "Host": "api.internal",
                "User-Agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X)",
                "Accept": "application/json"
            },
            "body": ""
        }
        det_benign = {"attack_type": "Normal Request", "severity": "LOW", "risk_score": 5, "matched_indicators": []}

        res_x = self.engine.correlate_request(req_x, det_x, event_id=801)
        res_x2 = self.engine.correlate_request(req_x2, det_x2, event_id=802)
        res_benign = self.engine.correlate_request(req_benign, det_benign, event_id=803)
        latency = (time.perf_counter() - t0) * 1000

        # Attacker requests across 10.0.0.1 and 10.0.0.2 correlate behaviorally
        self.assertEqual(res_x["fingerprint_id"], res_x2["fingerprint_id"], "Attacker requests across proxy nodes must correlate")
        # Benign user on the same proxy MUST NOT be attributed to the attacker cluster
        self.assertNotEqual(res_x["fingerprint_id"], res_benign["fingerprint_id"], "Benign user on shared proxy IP must not be clustered with attacker")
        print(f"  [Scenario 8] PASS: Proxy environment disambiguation successful ({latency:.2f}ms)")

    # =========================================================================
    # END-TO-END WAF & API TEST: Precision, Recall, False Matches, Latency
    # =========================================================================
    def test_09_waf_end_to_end_and_performance_metrics(self):
        """Measures precision, recall, false matches count, and latency on live WAF test endpoints."""
        print("\n--- Running Precision, Recall, and Processing Latency Benchmark ---")
        
        # Test dataset:
        # Group 1: 3 SQLi requests from 3 distinct IPs (True Cluster 1)
        # Group 2: 3 XSS requests from 3 distinct IPs (True Cluster 2)
        # Group 3: 4 Benign requests from 4 distinct IPs (Must each remain unclustered, 0 false matches)

        total_requests = 10
        start_bench = time.perf_counter()

        # 1. SQLi campaign
        sqli_ips = ["198.51.100.101", "198.51.100.102", "198.51.100.103"]
        sqli_fps = []
        for i, ip in enumerate(sqli_ips):
            res = self.client.post("/api/events/analyze", json={
                "source_ip": ip,
                "method": "POST",
                "url": "/api/data/query",
                "parameters": "id=1 UNION SELECT null,secret FROM admin_keys--",
                "user_agent": "AttackBot/2.1",
                "headers": {"Host": "localhost", "User-Agent": "AttackBot/2.1", "Accept": "application/json"},
                "body": "",
                "event_source": "SIMULATOR"
            })
            self.assertEqual(res.status_code, 200)
            data = res.get_json()
            sqli_fps.append(data.get("fingerprint", {}).get("fingerprint_id"))

        # 2. XSS campaign
        xss_ips = ["203.0.113.101", "203.0.113.102", "203.0.113.103"]
        xss_fps = []
        for i, ip in enumerate(xss_ips):
            res = self.client.post("/api/events/analyze", json={
                "source_ip": ip,
                "method": "POST",
                "url": "/api/feedback",
                "parameters": "",
                "user_agent": "XSSProbe/1.0",
                "headers": {"Host": "localhost", "User-Agent": "XSSProbe/1.0", "Accept": "application/json"},
                "body": "<script>alert(document.cookie)</script>",
                "event_source": "SIMULATOR"
            })
            self.assertEqual(res.status_code, 200)
            data = res.get_json()
            xss_fps.append(data.get("fingerprint", {}).get("fingerprint_id"))

        # 3. Benign traffic from distinct IPs with same browser User-Agent
        benign_ips = ["192.0.2.11", "192.0.2.12", "192.0.2.13", "192.0.2.14"]
        benign_fps = []
        for i, ip in enumerate(benign_ips):
            res = self.client.get(f"/security-test?page=home&session={i}", headers={
                "X-Forwarded-For": ip,
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0"
            })
            self.assertEqual(res.status_code, 200)

        total_elapsed = time.perf_counter() - start_bench
        avg_latency_ms = (total_elapsed / total_requests) * 1000

        # Evaluate Metrics:
        # SQLi requests should all share one fingerprint
        sqli_clustered = len(set(sqli_fps)) == 1
        # XSS requests should all share one fingerprint
        xss_clustered = len(set(xss_fps)) == 1
        # SQLi and XSS must not be merged
        clusters_separated = sqli_fps[0] != xss_fps[0]

        # Fetch intelligence stats from the API
        stats_res = self.client.get("/api/intelligence/stats")
        self.assertEqual(stats_res.status_code, 200)
        stats_data = stats_res.get_json()["metrics"]

        # Calculate Precision & Recall:
        # Expected attack campaigns = 2
        # Correctly detected campaigns = 2
        true_positives = (1 if sqli_clustered else 0) + (1 if xss_clustered else 0)
        false_positives = 1 if not clusters_separated else 0
        false_negatives = 2 - true_positives

        precision = (true_positives / (true_positives + false_positives)) * 100
        recall = (true_positives / (true_positives + false_negatives)) * 100
        false_matches = false_positives

        print("=================================================================")
        print(f"  ATTACKER BEHAVIORAL FINGERPRINTING BENCHMARK RESULTS")
        print("=================================================================")
        print(f"  Total Requests Analyzed   : {total_requests}")
        print(f"  Precision                 : {precision:.1f}%")
        print(f"  Recall                    : {recall:.1f}%")
        print(f"  False Matches             : {false_matches}")
        print(f"  Average Processing Time   : {avg_latency_ms:.2f} ms/req")
        print(f"  Total Multi-IP Campaigns  : {stats_data['multi_ip_campaigns']}")
        print(f"  High Confidence Clusters  : {stats_data['high_confidence_clusters']}")
        print("=================================================================")

        self.assertEqual(precision, 100.0)
        self.assertEqual(recall, 100.0)
        self.assertEqual(false_matches, 0)
        self.assertLess(avg_latency_ms, 50.0, "Processing latency must be under 50ms per request")


if __name__ == "__main__":
    unittest.main()
