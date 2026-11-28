import sys
import os

PROJECT_ROOT = r"c:\Users\praveena\Downloads\ZeroAttack"
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from app import create_app
from database.db import db_manager

def run_verification():
    app = create_app()
    app.config["TESTING"] = True
    client = app.test_client()

    print("=== STEP 1: INITIAL STATE ===")
    initial_stats = client.get("/api/dashboard/stats").get_json()["metrics"]
    print("Initial stats:", initial_stats)

    print("\n=== STEP 2: SIMULATING 200 NORMAL DASHBOARD & POLLING REQUESTS ===")
    for i in range(25):
        client.get("/")
        client.get("/api/dashboard/stats")
        client.get("/api/events")
        client.get("/api/monitor/status")
        client.get("/events")
        client.get("/api/rules")
        client.get("/ips")
        client.get("/api/ips")

    poll_stats = client.get("/api/dashboard/stats").get_json()["metrics"]
    print("Stats after 200 normal/polling requests:", poll_stats)
    assert poll_stats["detected_attacks"] == 0, f"Expected 0 attacks, got {poll_stats['detected_attacks']}"
    assert poll_stats["total_requests"] == 0, f"Expected 0 events, got {poll_stats['total_requests']}"
    assert poll_stats["current_risk_level"] == "NORMAL (LOW)", f"Expected NORMAL (LOW), got {poll_stats['current_risk_level']}"
    print("[PASS] Zero false attacks generated from dashboard polling.")

    print("\n=== STEP 3: NORMAL TEST REQUEST ===")
    res_normal = client.get("/security-test?page=books&category=tech", headers={"X-Forwarded-For": "10.0.0.5"})
    print("Normal request status:", res_normal.status_code, res_normal.get_json()["status"])
    assert res_normal.status_code == 200
    assert res_normal.get_json()["status"] == "ALLOWED"
    print("[PASS] Benign test request processed successfully.")

    print("\n=== STEP 4: SQL INJECTION ATTACK DETECTION & QUARANTINE ===")
    attacker_ip = "198.51.100.99"
    res_sqli = client.get(
        "/security-test?id=1%20UNION%20SELECT%20null,username,password%20FROM%20users--",
        headers={"X-Forwarded-For": attacker_ip, "User-Agent": "Mozilla/5.0"}
    )
    print("SQLi response status:", res_sqli.status_code, res_sqli.get_json())
    assert res_sqli.status_code == 403
    assert res_sqli.get_json()["status"] == "BLOCKED"
    assert res_sqli.get_json()["attack_type"] == "SQL Injection"
    assert res_sqli.get_json()["risk_score"] >= 80
    print("[PASS] SQL injection detected and blocked with 403 (Risk score >= 80).")

    print("\n=== STEP 5: VERIFY QUARANTINED IP BLOCKED ===")
    res_subsequent = client.get("/security-test?page=home", headers={"X-Forwarded-For": attacker_ip})
    print("Subsequent attacker request status:", res_subsequent.status_code, res_subsequent.get_json()["status"])
    assert res_subsequent.status_code == 403
    print("[PASS] Quarantined IP blocked on subsequent requests.")

    print("\n=== STEP 6: VERIFY XSS ATTACK DETECTION ===")
    xss_ip = "198.51.100.100"
    res_xss = client.post(
        "/security-test",
        data='{"comment": "<script>alert(document.cookie)</script>"}',
        content_type="application/json",
        headers={"X-Forwarded-For": xss_ip}
    )
    print("XSS response status:", res_xss.status_code, res_xss.get_json())
    assert res_xss.status_code == 403
    assert res_xss.get_json()["status"] == "BLOCKED"
    print("[PASS] XSS detected and blocked with 403.")

    print("\n=== STEP 7: ATTACK ON INTERNAL ENDPOINT IS BLOCKED ===")
    internal_attack_ip = "198.51.100.101"
    res_internal = client.get(
        "/api/events?search=%27%20OR%20%271%27=%271",
        headers={"X-Forwarded-For": internal_attack_ip, "User-Agent": "Mozilla/5.0"}
    )
    print("Internal endpoint attack status:", res_internal.status_code, res_internal.get_json())
    assert res_internal.status_code == 403
    assert res_internal.get_json()["status"] == "BLOCKED"
    print("[PASS] Attack on internal endpoint detected and blocked with 403.")

    print("\n=== STEP 8: FINAL DASHBOARD POSTURE ===")
    final_stats = client.get("/api/dashboard/stats").get_json()["metrics"]
    print("Final dashboard stats:", final_stats)
    assert final_stats["detected_attacks"] == 3, f"Expected 3 attacks, got {final_stats['detected_attacks']}"
    assert final_stats["critical_events"] == 3, f"Expected 3 critical events, got {final_stats['critical_events']}"
    assert final_stats["current_risk_level"] == "ELEVATED (CRITICAL)"
    print("[PASS] All security detections and dashboard metrics operating accurately.")

if __name__ == "__main__":
    run_verification()
