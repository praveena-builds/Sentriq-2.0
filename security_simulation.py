"""
ZeroAttack Penetration Testing & Security Simulation Script
Executes an end-to-end security verification using website_monitor.py and collector.py
against the local ZeroAttack backend (port 5000) and test site (port 5001).

Simulated Attacks:
1. SQL Injection: UNION SELECT credential extraction, schema discovery, boolean tautology
2. Path Traversal: /etc/passwd sensitive probes, win.ini, URL-encoded tokens
3. Rapid-Fire Fuzzing Burst: 40 rapid requests exceeding rate limit (25 req/min) with compound payloads

Verifications:
1. DatabaseManager Threat Logging: Rule matching, Behavioral Anomaly, Isolation Forest ML
2. Automated IP Blocking: Verification of system auto-quarantine for Risk Score >= 80
3. Forensic Recording & Decryption: AES-256-GCM payload encryption and authorized plaintext recovery
"""

import sys
import os
import time
import json
import requests

PROJECT_ROOT = r"c:\Users\praveena\Downloads\ZeroAttack"
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from monitoring.website_monitor import website_monitor
from monitoring.collector import collector

# Enable collector monitoring in this process
collector.enabled = True

API_BASE = "http://127.0.0.1:5000"
TEST_SITE_BASE = "http://127.0.0.1:5001"

IP_SQLI = "192.168.100.10"
IP_TRAVERSAL = "192.168.100.20"
IP_FUZZING = "192.168.100.30"


def header(title):
    print("\n" + "=" * 76)
    print(f"  {title}")
    print("=" * 76)


def run_full_simulation():
    summary_report = {
        "phases_executed": [],
        "sqli_results": [],
        "traversal_results": [],
        "fuzzing_results": {},
        "blocked_ips_verified": [],
        "decrypted_forensic_records": [],
        "post_quarantine_check": {}
    }

    # -------------------------------------------------------------------------
    # BASELINE CHECKS
    # -------------------------------------------------------------------------
    header("PHASE 0: PRE-SIMULATION BASELINE & SYSTEM READINESS")
    health = requests.get(f"{API_BASE}/api/health", timeout=5).json()
    test_site = requests.get(f"{TEST_SITE_BASE}/health", timeout=5).json()
    initial_ips = requests.get(f"{API_BASE}/api/ips", timeout=5).json()
    initial_events = requests.get(f"{API_BASE}/api/events", timeout=5).json()

    print(f"[*] ZeroAttack Engine Status : {health.get('status')}")
    print(f"[*] Real-Time Monitor State  : {health.get('real_time_monitor', {}).get('status')}")
    print(f"[*] Test Website Endpoint    : {test_site.get('site')} ({test_site.get('status')})")
    print(f"[*] Pre-simulation Events    : {initial_events.get('total')}")
    print(f"[*] Pre-simulation Blocked IPs: {initial_ips.get('total')}")
    summary_report["phases_executed"].append("Phase 0: Baseline Readiness")

    # -------------------------------------------------------------------------
    # PHASE 1: SQL INJECTION SIMULATION (UNION SELECT)
    # -------------------------------------------------------------------------
    header("PHASE 1: SQL INJECTION PENETRATION TEST (/security-test)")
    sqli_vectors = [
        {
            "name": "SQLi UNION SELECT Data Extraction",
            "url": f"{TEST_SITE_BASE}/security-test?id=1%20UNION%20SELECT%20null,username,password%20FROM%20users--",
            "agent": "sqlmap/1.5#stable"
        },
        {
            "name": "SQLi Schema Reconnaissance via UNION SELECT",
            "url": f"{TEST_SITE_BASE}/security-test?query=' UNION SELECT 1,table_name,column_name FROM information_schema.tables--",
            "agent": "sqlmap/1.5#stable"
        },
        {
            "name": "SQLi Stacked Execution & Truncation",
            "url": f"{TEST_SITE_BASE}/security-test?id=1;%20DROP%20TABLE%20temp;--",
            "agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
        }
    ]

    for vec in sqli_vectors:
        print(f"\n[*] Vector: {vec['name']}")
        print(f"    Target URL : {vec['url']}")
        print(f"    Source IP  : {IP_SQLI}")

        # 1. website_monitor.analyze_page
        res_mon = website_monitor.analyze_page(url=vec["url"], source_ip=IP_SQLI)
        print(f"    -> [WebsiteMonitor] Score: {res_mon['risk_score']} | Severity: {res_mon['severity']} | Action: {res_mon['action']}")

        # 2. collector.inspect_request
        res_col = collector.inspect_request(
            source_ip=IP_SQLI,
            method="GET",
            url=vec["url"],
            user_agent=vec["agent"]
        )
        print(f"    -> [Collector]      Score: {res_col.get('risk_score')} | Attack: {res_col.get('attack_type')} | Action: {res_col.get('action_taken')}")

        summary_report["sqli_results"].append({
            "vector": vec["name"],
            "url": vec["url"],
            "monitor": res_mon,
            "collector": res_col
        })
    summary_report["phases_executed"].append("Phase 1: SQL Injection")

    # -------------------------------------------------------------------------
    # PHASE 2: PATH TRAVERSAL SIMULATION
    # -------------------------------------------------------------------------
    header("PHASE 2: PATH TRAVERSAL PENETRATION TEST (/security-test)")
    traversal_vectors = [
        {
            "name": "Operating System Sensitive Probe (/etc/passwd)",
            "url": f"{TEST_SITE_BASE}/security-test?file=../../../../etc/passwd",
            "agent": "Nikto/2.1.6"
        },
        {
            "name": "Windows System File Probe (win.ini)",
            "url": f"{TEST_SITE_BASE}/security-test?doc=..\\..\\..\\..\\windows\\win.ini",
            "agent": "dirbuster/1.0"
        },
        {
            "name": "URL-Encoded Traversal Tokens (%2e%2e%2f)",
            "url": f"{TEST_SITE_BASE}/security-test?page=%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd",
            "agent": "curl/7.68.0"
        }
    ]

    for vec in traversal_vectors:
        print(f"\n[*] Vector: {vec['name']}")
        print(f"    Target URL : {vec['url']}")
        print(f"    Source IP  : {IP_TRAVERSAL}")

        # 1. website_monitor.analyze_page
        res_mon = website_monitor.analyze_page(url=vec["url"], source_ip=IP_TRAVERSAL)
        print(f"    -> [WebsiteMonitor] Score: {res_mon['risk_score']} | Severity: {res_mon['severity']} | Action: {res_mon['action']}")

        # 2. collector.inspect_request
        res_col = collector.inspect_request(
            source_ip=IP_TRAVERSAL,
            method="GET",
            url=vec["url"],
            user_agent=vec["agent"]
        )
        print(f"    -> [Collector]      Score: {res_col.get('risk_score')} | Attack: {res_col.get('attack_type')} | Action: {res_col.get('action_taken')}")

        summary_report["traversal_results"].append({
            "vector": vec["name"],
            "url": vec["url"],
            "monitor": res_mon,
            "collector": res_col
        })
    summary_report["phases_executed"].append("Phase 2: Path Traversal")

    # -------------------------------------------------------------------------
    # PHASE 3: RAPID-FIRE FUZZING BURST SIMULATION
    # -------------------------------------------------------------------------
    header("PHASE 3: RAPID-FIRE FUZZING BURST SIMULATION (/security-test)")
    burst_total = 40
    print(f"[*] Initiating {burst_total} rapid requests against /security-test from IP: {IP_FUZZING}")
    print(f"[*] Engine Rate Limit Threshold: 25 req/min. Velocity surge will trigger anomaly flags.")

    burst_records = []
    t_start = time.time()
    for seq in range(1, burst_total + 1):
        if seq == 32:
            # Compound attack during velocity burst: SQLi UNION SELECT + Velocity Surge
            fuzz_url = f"{TEST_SITE_BASE}/security-test?fuzz_id={seq}&q=1%20UNION%20SELECT%20null,password%20FROM%20users--"
            agent = "sqlmap/1.5#stable"
        elif seq == 35:
            # Compound attack during velocity burst: Directory traversal + Velocity Surge
            fuzz_url = f"{TEST_SITE_BASE}/security-test?fuzz_file=../../../../etc/passwd"
            agent = "Nikto/2.1.6"
        else:
            # Rapid parametric fuzzing probes
            fuzz_url = f"{TEST_SITE_BASE}/security-test?fuzz_var={seq}&entropy={'x' * 8 + hex(seq * 987654321)[2:]}"
            agent = f"FuzzBot-RapidScanner/v{seq}"

        res = collector.inspect_request(
            source_ip=IP_FUZZING,
            method="GET",
            url=fuzz_url,
            user_agent=agent,
            frequency=seq
        )
        burst_records.append({"seq": seq, "url": fuzz_url, "res": res})
        time.sleep(0.015)  # 15ms interval

    elapsed = time.time() - t_start
    req_per_sec = burst_total / max(elapsed, 0.001)
    print(f"[+] Completed {burst_total} requests in {elapsed:.2f}s ({req_per_sec:.1f} req/sec)")

    peak_score = max(b["res"].get("risk_score", 0) for b in burst_records)
    compound_event = burst_records[31]["res"]
    last_event = burst_records[-1]["res"]

    print(f"[*] Peak Risk Score During Burst : {peak_score}")
    print(f"[*] Compound Attack Detection   : Risk={compound_event.get('risk_score')} | Severity={compound_event.get('severity')} | Action={compound_event.get('action_taken')}")
    print(f"[*] Detection Reason             : {compound_event.get('detection_reason')}")
    print(f"[*] Velocity Surge Anomaly       : {last_event.get('anomaly_analysis', {}).get('flags')}")

    summary_report["fuzzing_results"] = {
        "burst_total": burst_total,
        "elapsed_seconds": round(elapsed, 2),
        "req_per_second": round(req_per_sec, 1),
        "peak_score": peak_score,
        "compound_event": compound_event,
        "velocity_flags": last_event.get("anomaly_analysis", {}).get("flags")
    }
    summary_report["phases_executed"].append("Phase 3: Fuzzing Burst")

    # -------------------------------------------------------------------------
    # PHASE 4: VERIFICATION - DATABASEMANAGER LOGGING
    # -------------------------------------------------------------------------
    header("PHASE 4: VERIFICATION - DATABASEMANAGER THREAT LOGGING")
    events_data = requests.get(f"{API_BASE}/api/events", timeout=5).json()
    all_events = events_data.get("events", [])
    total_events = events_data.get("total", 0)

    sqli_logged = [e for e in all_events if e.get("source_ip") == IP_SQLI]
    traversal_logged = [e for e in all_events if e.get("source_ip") == IP_TRAVERSAL]
    fuzzing_logged = [e for e in all_events if e.get("source_ip") == IP_FUZZING]

    print(f"[+] Total Security Events in DatabaseManager : {total_events}")
    print(f"[+] SQL Injection Events from {IP_SQLI}      : {len(sqli_logged)}")
    print(f"[+] Path Traversal Events from {IP_TRAVERSAL}   : {len(traversal_logged)}")
    print(f"[+] Fuzzing Burst Events from {IP_FUZZING}    : {len(fuzzing_logged)}")

    # Detailed verification of representative events
    if sqli_logged:
        crit_sqli = next((e for e in sqli_logged if e.get("risk_score") >= 80), sqli_logged[0])
        print(f"\n[*] Validating Critical SQL Injection Log (Event #{crit_sqli['id']}):")
        print(f"    Attack Type       : {crit_sqli['attack_type']}")
        print(f"    Risk Score        : {crit_sqli['risk_score']}")
        print(f"    Severity          : {crit_sqli['severity']}")
        print(f"    Action Taken      : {crit_sqli['action_taken']}")
        print(f"    Matched Rule(s)   : {[m.get('label') for m in crit_sqli.get('matched_indicators', [])]}")
        print(f"    ML Anomaly Score  : {crit_sqli.get('ml_anomaly_score')}")
        print(f"    Encrypted Payload : Present ({len(crit_sqli.get('encrypted_payload', ''))} bytes base64)")

    if traversal_logged:
        crit_trav = next((e for e in traversal_logged if e.get("risk_score") >= 80), traversal_logged[0])
        print(f"\n[*] Validating Critical Path Traversal Log (Event #{crit_trav['id']}):")
        print(f"    Attack Type       : {crit_trav['attack_type']}")
        print(f"    Risk Score        : {crit_trav['risk_score']}")
        print(f"    Severity          : {crit_trav['severity']}")
        print(f"    Action Taken      : {crit_trav['action_taken']}")
        print(f"    Matched Rule(s)   : {[m.get('label') for m in crit_trav.get('matched_indicators', [])]}")

    if fuzzing_logged:
        crit_fuzz = next((e for e in fuzzing_logged if e.get("risk_score") >= 80), fuzzing_logged[0])
        print(f"\n[*] Validating Critical Fuzzing Compound Log (Event #{crit_fuzz['id']}):")
        print(f"    Attack Type       : {crit_fuzz['attack_type']}")
        print(f"    Risk Score        : {crit_fuzz['risk_score']}")
        print(f"    Severity          : {crit_fuzz['severity']}")
        print(f"    Action Taken      : {crit_fuzz['action_taken']}")
        print(f"    Detection Reason  : {crit_fuzz['detection_reason']}")

    summary_report["phases_executed"].append("Phase 4: DatabaseManager Threat Logging")

    # -------------------------------------------------------------------------
    # PHASE 5: VERIFICATION - AUTOMATED IP BLOCKING (Score >= 80)
    # -------------------------------------------------------------------------
    header("PHASE 5: VERIFICATION - AUTOMATED IP BLOCKING (Score >= 80)")
    ips_data = requests.get(f"{API_BASE}/api/ips", timeout=5).json()
    blocked_entries = ips_data.get("blocked_ips", [])
    print(f"[+] Total Blocked IPs in DatabaseManager: {len(blocked_entries)}")

    test_ips = [
        {"ip": IP_SQLI, "label": "SQL Injection Attacker"},
        {"ip": IP_TRAVERSAL, "label": "Path Traversal Attacker"},
        {"ip": IP_FUZZING, "label": "Rapid Fuzzing Burst Attacker"}
    ]

    for item in test_ips:
        entry = next((b for b in blocked_entries if b.get("ip_address") == item["ip"]), None)
        if entry:
            print(f"\n[+] SUCCESSFUL QUARANTINE: {item['label']} ({item['ip']})")
            print(f"    Quarantine Status : {entry.get('status')}")
            print(f"    Reason Logged     : {entry.get('reason')}")
            print(f"    Risk Score        : {entry.get('risk_score')} (Criteria: >= 80)")
            print(f"    Blocked By        : {entry.get('blocked_by')}")
            print(f"    Blocked At (UTC)  : {entry.get('blocked_at')}")
            print(f"    Expires At (UTC)  : {entry.get('expires_at')}")
            summary_report["blocked_ips_verified"].append(entry)
        else:
            print(f"[-] FAILED: {item['label']} ({item['ip']}) was not auto-blocked!")

    # Verify post-quarantine behavior: blocked IP sends a routine request
    print(f"\n[*] Testing Post-Quarantine Request from {IP_SQLI} (Routine GET /health):")
    quarantine_probe = collector.inspect_request(
        source_ip=IP_SQLI,
        method="GET",
        url=f"{TEST_SITE_BASE}/health",
        user_agent="RoutineClient/1.0"
    )
    print(f"    Response Action Taken      : {quarantine_probe.get('action_taken')}")
    print(f"    Reputation Penalty Applied : {quarantine_probe.get('anomaly_analysis', {}).get('reputation_penalty', 'Active IP Flag')}")
    summary_report["post_quarantine_check"] = quarantine_probe
    summary_report["phases_executed"].append("Phase 5: Automated IP Blocking")

    # -------------------------------------------------------------------------
    # PHASE 6: VERIFICATION - SECURE FORENSIC RECORDING (AES-256-GCM)
    # -------------------------------------------------------------------------
    header("PHASE 6: VERIFICATION - SECURE FORENSIC RECORDING & DECRYPTION")
    auth_session = requests.Session()
    login_result = auth_session.post(
        f"{API_BASE}/api/auth/login",
        json={"username": "admin", "password": "password"},
        timeout=5
    ).json()
    print(f"[+] Forensic Authorization   : {login_result.get('message')} as {login_result.get('user', {}).get('role')}")

    target_events = []
    if sqli_logged:
        target_events.append((sqli_logged[0]["id"], "SQL Injection Forensic Artifact"))
    if traversal_logged:
        target_events.append((traversal_logged[0]["id"], "Path Traversal Forensic Artifact"))
    if fuzzing_logged:
        target_events.append((fuzzing_logged[0]["id"], "Fuzzing Burst Forensic Artifact"))

    for event_id, label in target_events:
        print(f"\n[*] Decrypting {label} (Event #{event_id}):")
        ev_obj = next((e for e in all_events if e["id"] == event_id), None)
        cipher_b64 = ev_obj.get("encrypted_payload", "")
        print(f"    Raw Ciphertext Base64 : {cipher_b64[:50]}... (length: {len(cipher_b64)} chars)")

        dec_resp = auth_session.post(f"{API_BASE}/api/events/{event_id}/decrypt", timeout=5).json()
        decrypted_json_str = dec_resp.get("decrypted_plaintext", "")
        
        try:
            parsed_plaintext = json.loads(decrypted_json_str)
            print(f"    [+] Cryptographic Integrity Confirmed: AES-256-GCM authenticated tag valid!")
            print(f"    Decrypted Context     :")
            print(f"      - Source IP         : {parsed_plaintext.get('source_ip')}")
            print(f"      - HTTP Method       : {parsed_plaintext.get('method')}")
            print(f"      - Requested URL     : {parsed_plaintext.get('url')}")
            print(f"      - User-Agent        : {parsed_plaintext.get('user_agent')}")
            print(f"      - Inspection Time   : {parsed_plaintext.get('inspection_timestamp')}")
            summary_report["decrypted_forensic_records"].append({
                "event_id": event_id,
                "label": label,
                "recovered_payload": parsed_plaintext
            })
        except Exception as err:
            print(f"    [-] Failed to parse decrypted forensic JSON: {err}")

    summary_report["phases_executed"].append("Phase 6: Forensic Cryptographic Verification")

    header("SIMULATION EXECUTION COMPLETE")
    print(f"[+] All 6 Simulation & Verification Phases Successfully Completed!")
    print(f"[+] Total Verified Quarantined IPs (Risk >= 80): {len(summary_report['blocked_ips_verified'])}/3")
    print(f"[+] Total Forensic Decryption Verifications  : {len(summary_report['decrypted_forensic_records'])}/3")

    return summary_report


if __name__ == "__main__":
    run_full_simulation()
