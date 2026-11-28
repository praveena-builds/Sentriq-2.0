"""
SENTRIQ 2.0 / ZeroAttack — Automated Test Suite
================================================
Tests the running application at http://127.0.0.1:5000 using only verified
endpoints discovered by inspection of the actual source code. No application
files are modified. No fake events are injected.

Run with:
    .\.venv\Scripts\python.exe test_sentriq.py

Exit codes:
    0 — all required tests passed
    1 — one or more tests failed or could not be executed
"""

import sys
import time
import json
import urllib.request
import urllib.error
import urllib.parse

# =====================================================================
# CONFIGURATION — derived from config.py and app.py inspection
# =====================================================================

BASE_URL = "http://127.0.0.1:5000"

# Security guard: abort if the URL points anywhere other than localhost.
_ALLOWED_HOSTS = {"127.0.0.1", "localhost"}

def _assert_localhost(url: str) -> None:
    """Raise RuntimeError if the URL host is not localhost / 127.0.0.1."""
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname or ""
    if host not in _ALLOWED_HOSTS:
        raise RuntimeError(
            f"Security violation: test destination '{host}' is not localhost. "
            "Tests are only permitted against 127.0.0.1."
        )

# Verified endpoints (from app.py and routes/ inspection):
#   GET  /api/health              — health check, bypasses WAF
#   GET  /security-test           — benign test endpoint (WAF inspected)
#   GET  /api/dashboard/stats     — dashboard polling (WAF exempt)
#   POST /api/events/analyze      — detection analysis (bypasses WAF middleware,
#                                   processes payload through all detection engines)

HEALTH_URL          = f"{BASE_URL}/api/health"
NORMAL_URL          = f"{BASE_URL}/security-test"
DASHBOARD_URL       = f"{BASE_URL}/api/dashboard/stats"
ANALYZE_URL         = f"{BASE_URL}/api/events/analyze"

REQUEST_TIMEOUT     = 8      # seconds per HTTP request
DASHBOARD_POLLS     = 3      # number of dashboard polls (bounded)

# =====================================================================
# RESULT CONSTANTS
# =====================================================================

PASS     = "PASS"
FAIL     = "FAIL"
NOT_RUN  = "NOT RUN"

# =====================================================================
# HELPER UTILITIES
# =====================================================================

def _http_get(url: str, headers: dict = None) -> tuple:
    """
    Perform an HTTP GET and return (status_code, body_bytes, error_message).
    Never raises; errors are returned as (None, None, error_str).
    """
    _assert_localhost(url)
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT) as resp:
            return resp.status, resp.read(), None
    except urllib.error.HTTPError as e:
        return e.code, e.read(), None
    except Exception as exc:
        return None, None, str(exc)


def _http_post_json(url: str, payload: dict, headers: dict = None) -> tuple:
    """
    Perform an HTTP POST with a JSON body and return (status_code, body_bytes, error_message).
    Never raises; errors are returned as (None, None, error_str).
    """
    _assert_localhost(url)
    body = json.dumps(payload).encode("utf-8")
    req_headers = {"Content-Type": "application/json"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=body, headers=req_headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT) as resp:
            return resp.status, resp.read(), None
    except urllib.error.HTTPError as e:
        return e.code, e.read(), None
    except Exception as exc:
        return None, None, str(exc)


def _parse_json(raw: bytes):
    """Parse JSON bytes; return None on failure."""
    if not raw:
        return None
    try:
        return json.loads(raw.decode("utf-8", errors="replace"))
    except Exception:
        return None


def _fmt(label: str, status: str, detail: str, elapsed: float, http_code=None) -> str:
    """Format a single test result line."""
    code_str = f"  HTTP {http_code}" if http_code is not None else ""
    return (
        f"  {label:<28} {status:<8}{code_str}\n"
        f"    Detail   : {detail}\n"
        f"    Elapsed  : {elapsed:.3f}s"
    )


# =====================================================================
# TEST IMPLEMENTATIONS
# =====================================================================

def test_application_health():
    """
    Test 1: Application Health
    Target : GET /api/health
    Expects: HTTP 200, JSON with status == "OPERATIONAL"
    WAF    : This path is explicitly bypassed by the WAF middleware (app.py line 58).
    """
    t0 = time.time()
    status_code, raw, err = _http_get(HEALTH_URL)
    elapsed = time.time() - t0

    if err:
        detail = f"Connection failed: {err}"
        return FAIL, detail, elapsed, None

    data = _parse_json(raw)
    if status_code == 200 and data and data.get("status") == "OPERATIONAL":
        engine = data.get("engine", {})
        detail = (
            f"System: {data.get('system', 'ZeroAttack')} v{data.get('version', '?')} | "
            f"Rule Engine: {engine.get('rule_engine', '?')} | "
            f"Anomaly: {engine.get('anomaly_detector', '?')} | "
            f"Cipher: {engine.get('payload_encryption', '?')}"
        )
        return PASS, detail, elapsed, status_code
    else:
        detail = (
            f"Unexpected response. status_code={status_code} "
            f"body={str(raw[:200]) if raw else 'empty'}"
        )
        return FAIL, detail, elapsed, status_code


def test_normal_request():
    """
    Test 2: Normal Request
    Target : GET /security-test?page=home
    Expects: HTTP 200, JSON with status == "ALLOWED"
    Note   : Uses a dedicated test route (/security-test) confirmed in app.py line 306.
             The WAF inspects this request. A benign query string must not trigger detection.
    """
    url = f"{NORMAL_URL}?page=home&category=general"
    t0 = time.time()
    # Use a neutral browser-like User-Agent to avoid scanner fingerprint detection.
    status_code, raw, err = _http_get(
        url,
        headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) SENTRIQ-Test/2.0"}
    )
    elapsed = time.time() - t0

    if err:
        return NOT_RUN, f"Connection error: {err}", elapsed, None

    data = _parse_json(raw)
    if status_code == 200 and data and data.get("status") == "ALLOWED":
        detail = (
            f"Response status=ALLOWED | "
            f"query={data.get('query', {})} | "
            f"body='{data.get('body', '')}'"
        )
        return PASS, detail, elapsed, status_code
    elif status_code == 403:
        detail = (
            f"Request was unexpectedly blocked by WAF. "
            f"response={str(raw[:300]) if raw else 'empty'}"
        )
        return FAIL, detail, elapsed, status_code
    else:
        detail = (
            f"Unexpected response. status={status_code} "
            f"body={str(raw[:200]) if raw else 'empty'}"
        )
        return FAIL, detail, elapsed, status_code


def test_dashboard_api_polling():
    """
    Test 3: Dashboard API Polling
    Target : GET /api/dashboard/stats  (3 polls)
    Expects: HTTP 200, JSON containing 'metrics', 'charts', 'recent_events' keys.
    Note   : /api/dashboard/stats is listed in internal_poll_paths (app.py line 98),
             so rate-tracking is suppressed for this endpoint. No events are created.
    """
    results = []
    for i in range(DASHBOARD_POLLS):
        t0 = time.time()
        status_code, raw, err = _http_get(
            DASHBOARD_URL,
            headers={"User-Agent": "Mozilla/5.0 SENTRIQ-Test/2.0"}
        )
        elapsed = time.time() - t0
        results.append((status_code, raw, err, elapsed))
        if i < DASHBOARD_POLLS - 1:
            time.sleep(0.3)  # small pause between polls

    # Evaluate the last (most recent) poll
    status_code, raw, err, elapsed = results[-1]
    total_elapsed = sum(r[3] for r in results)

    if err:
        return NOT_RUN, f"Connection error: {err}", total_elapsed, None

    data = _parse_json(raw)
    required_keys = {"metrics", "charts", "recent_events"}
    if (
        status_code == 200
        and data
        and required_keys.issubset(data.keys())
    ):
        metrics = data.get("metrics", {})
        detail = (
            f"Polled {DASHBOARD_POLLS}x successfully | "
            f"total_requests={metrics.get('total_requests', '?')} | "
            f"detected_attacks={metrics.get('detected_attacks', '?')} | "
            f"blocked_ips={metrics.get('blocked_ips_count', '?')} | "
            f"risk_level={metrics.get('current_risk_level', '?')} | "
            f"charts keys={list(data.get('charts', {}).keys())}"
        )
        return PASS, detail, total_elapsed, status_code
    else:
        detail = (
            f"Unexpected response or missing keys. status={status_code} "
            f"keys={list(data.keys()) if data else 'none'} "
            f"body={str(raw[:200]) if raw else 'empty'}"
        )
        return FAIL, detail, total_elapsed, status_code


def test_sqli_detection():
    """
    Test 4: SQL Injection Detection
    Target : POST /api/events/analyze
    Payload: SQL UNION SELECT — matched by SQL_INJECTION_PATTERNS rule 'SQLi: UNION SELECT Extraction'
             (detection/attack_patterns.py, weight=90)
    Expects: HTTP 200, JSON with risk_score > 0, attack_type containing 'SQL',
             and at least one matched indicator of SQL Injection type.
    Note   : /api/events/analyze is explicitly bypassed by the WAF middleware (app.py line 59)
             so this tests the detection engine directly without triggering auto-blocking
             of the tester's IP. The source_ip used is a TEST-NET RFC 5737 address
             (198.51.100.10) which is not a real internet host and avoids polluting
             127.0.0.1's block status.
    SECURITY: No real database is attacked. The payload is submitted only to the
             localhost analysis endpoint. No external target is contacted.
    """
    # RFC 5737 TEST-NET-2 address — designated for documentation, never routable.
    # Used as the simulated source_ip so 127.0.0.1 is not quarantined by the test.
    test_source_ip = "198.51.100.10"

    payload = {
        "source_ip": test_source_ip,
        "method": "GET",
        "url": "/search",
        "parameters": "id=1 UNION SELECT null,username,password FROM users--",
        "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) SENTRIQ-Test/2.0",
        "headers": {},
        "body": "",
        "event_source": "SIMULATOR",
        "frequency": 1
    }

    t0 = time.time()
    status_code, raw, err = _http_post_json(ANALYZE_URL, payload)
    elapsed = time.time() - t0

    if err:
        return NOT_RUN, f"Connection error: {err}", elapsed, None

    data = _parse_json(raw)
    if not data:
        return FAIL, f"Empty or invalid JSON response. HTTP {status_code}", elapsed, status_code

    if status_code != 200:
        return FAIL, (
            f"Expected HTTP 200, got {status_code}. "
            f"body={str(raw[:300])}"
        ), elapsed, status_code

    risk_score  = data.get("risk_score", 0)
    attack_type = data.get("attack_type", "")
    rule_matches = data.get("rule_matches", [])

    sqli_matched = [
        m for m in rule_matches
        if "SQL" in str(m.get("type", "")).upper() or "SQL" in str(m.get("label", "")).upper()
    ]

    if risk_score > 0 and "SQL" in str(attack_type).upper() and sqli_matched:
        indicators = "; ".join(
            f"{m.get('label')} (matched: '{m.get('matched_text', '')}')"
            for m in sqli_matched[:2]
        )
        detail = (
            f"attack_type='{attack_type}' | "
            f"risk_score={risk_score} | "
            f"detection_method={data.get('detection_method', '?')} | "
            f"severity={data.get('severity', '?')} | "
            f"indicators: {indicators}"
        )
        return PASS, detail, elapsed, status_code
    else:
        detail = (
            f"Detection did not confirm SQL Injection. "
            f"attack_type='{attack_type}' | risk_score={risk_score} | "
            f"rule_matches={rule_matches[:3]}"
        )
        return FAIL, detail, elapsed, status_code


def test_xss_detection():
    """
    Test 5: XSS Detection
    Target : POST /api/events/analyze
    Payload: Classic <script> tag — matched by XSS_PATTERNS rule 'XSS: Raw Script Tag Injection'
             (detection/attack_patterns.py, weight=85)
    Expects: HTTP 200, JSON with risk_score > 0, attack_type containing 'XSS' or 'Script',
             and at least one matched indicator of XSS type.
    SECURITY: No browser execution. No external target. Submitted only to localhost analysis.
             A different TEST-NET source_ip (198.51.100.11) is used to avoid IP quarantine
             bleed-over from the SQLi test.
    """
    test_source_ip = "198.51.100.11"

    payload = {
        "source_ip": test_source_ip,
        "method": "POST",
        "url": "/comment",
        "parameters": "",
        "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) SENTRIQ-Test/2.0",
        "headers": {},
        "body": '{"comment": "<script>alert(document.cookie)</script>"}',
        "event_source": "SIMULATOR",
        "frequency": 1
    }

    t0 = time.time()
    status_code, raw, err = _http_post_json(ANALYZE_URL, payload)
    elapsed = time.time() - t0

    if err:
        return NOT_RUN, f"Connection error: {err}", elapsed, None

    data = _parse_json(raw)
    if not data:
        return FAIL, f"Empty or invalid JSON response. HTTP {status_code}", elapsed, status_code

    if status_code != 200:
        return FAIL, (
            f"Expected HTTP 200, got {status_code}. "
            f"body={str(raw[:300])}"
        ), elapsed, status_code

    risk_score  = data.get("risk_score", 0)
    attack_type = data.get("attack_type", "")
    rule_matches = data.get("rule_matches", [])

    xss_matched = [
        m for m in rule_matches
        if "XSS" in str(m.get("type", "")).upper()
        or "XSS" in str(m.get("label", "")).upper()
        or "SCRIPT" in str(m.get("label", "")).upper()
        or "Cross-Site" in str(m.get("type", ""))
    ]

    is_xss = (
        "XSS" in str(attack_type).upper()
        or "Cross-Site" in str(attack_type)
        or "Script" in str(attack_type)
    )

    if risk_score > 0 and is_xss and xss_matched:
        indicators = "; ".join(
            f"{m.get('label')} (matched: '{m.get('matched_text', '')}')"
            for m in xss_matched[:2]
        )
        detail = (
            f"attack_type='{attack_type}' | "
            f"risk_score={risk_score} | "
            f"detection_method={data.get('detection_method', '?')} | "
            f"severity={data.get('severity', '?')} | "
            f"indicators: {indicators}"
        )
        return PASS, detail, elapsed, status_code
    else:
        detail = (
            f"Detection did not confirm XSS. "
            f"attack_type='{attack_type}' | risk_score={risk_score} | "
            f"rule_matches={rule_matches[:3]}"
        )
        return FAIL, detail, elapsed, status_code


# =====================================================================
# MAIN TEST RUNNER
# =====================================================================

def run():
    suite_start = time.time()

    print("=" * 68)
    print("  SENTRIQ 2.0 AUTOMATED TEST REPORT")
    print("  ZeroAttack — Intelligent Web Attack Detection & Prevention")
    print("=" * 68)
    print(f"  Target  : {BASE_URL}")
    print(f"  Started : {time.strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 68)
    print()

    # ------------------------------------------------------------------
    # Test 1: Application Health  (prerequisite for all other tests)
    # ------------------------------------------------------------------
    print("[1/5] Application Health")
    h_result, h_detail, h_elapsed, h_code = test_application_health()
    print(_fmt("Application Health:", h_result, h_detail, h_elapsed, h_code))
    print()

    app_is_up = (h_result == PASS)

    # ------------------------------------------------------------------
    # Test 2: Normal Request
    # ------------------------------------------------------------------
    print("[2/5] Normal Request")
    if not app_is_up:
        n_result  = NOT_RUN
        n_detail  = "Skipped — application is not reachable (Test 1 failed)."
        n_elapsed = 0.0
        n_code    = None
    else:
        n_result, n_detail, n_elapsed, n_code = test_normal_request()
    print(_fmt("Normal Request:", n_result, n_detail, n_elapsed, n_code))
    print()

    # ------------------------------------------------------------------
    # Test 3: Dashboard API Polling
    # ------------------------------------------------------------------
    print("[3/5] Dashboard API Polling")
    if not app_is_up:
        d_result  = NOT_RUN
        d_detail  = "Skipped — application is not reachable (Test 1 failed)."
        d_elapsed = 0.0
        d_code    = None
    else:
        d_result, d_detail, d_elapsed, d_code = test_dashboard_api_polling()
    print(_fmt("Dashboard API Polling:", d_result, d_detail, d_elapsed, d_code))
    print()

    # ------------------------------------------------------------------
    # Test 4: SQL Injection Detection
    # ------------------------------------------------------------------
    print("[4/5] SQL Injection Detection")
    if not app_is_up:
        s_result  = NOT_RUN
        s_detail  = "Skipped — application is not reachable (Test 1 failed)."
        s_elapsed = 0.0
        s_code    = None
    else:
        s_result, s_detail, s_elapsed, s_code = test_sqli_detection()
    print(_fmt("SQL Injection Detection:", s_result, s_detail, s_elapsed, s_code))
    print()

    # ------------------------------------------------------------------
    # Test 5: XSS Detection
    # ------------------------------------------------------------------
    print("[5/5] XSS Detection")
    if not app_is_up:
        x_result  = NOT_RUN
        x_detail  = "Skipped — application is not reachable (Test 1 failed)."
        x_elapsed = 0.0
        x_code    = None
    else:
        x_result, x_detail, x_elapsed, x_code = test_xss_detection()
    print(_fmt("XSS Detection:", x_result, x_detail, x_elapsed, x_code))
    print()

    # ------------------------------------------------------------------
    # Summary
    # ------------------------------------------------------------------
    suite_elapsed = time.time() - suite_start

    all_results = [h_result, n_result, d_result, s_result, x_result]
    passed   = all_results.count(PASS)
    failed   = all_results.count(FAIL)
    not_run  = all_results.count(NOT_RUN)

    # Overall: FAIL if any test failed; FAIL if app was unreachable and
    # dependent tests could not run; PASS only when all tests passed.
    if failed > 0:
        overall = FAIL
    elif not_run > 0:
        overall = FAIL  # not all tests could be completed
    else:
        overall = PASS

    print("=" * 68)
    print("  SUMMARY")
    print("=" * 68)
    print(f"  Application Health      : {h_result}")
    print(f"  Normal Request          : {n_result}")
    print(f"  Dashboard API Polling   : {d_result}")
    print(f"  SQL Injection Detection : {s_result}")
    print(f"  XSS Detection           : {x_result}")
    print()
    print(f"  Total Passed  : {passed}")
    print(f"  Total Failed  : {failed}")
    print(f"  Total Not Run : {not_run}")
    print()
    print(f"  Suite Duration : {suite_elapsed:.3f}s")
    print()
    print(f"  Overall Result : {overall}")
    print("=" * 68)

    if not app_is_up:
        print()
        print("  [!] The application is not running.")
        print("  [!] Start SENTRIQ 2.0 with:")
        print()
        print(r"        .\.venv\Scripts\python.exe app.py")
        print()
        print("  [!] Expected dashboard : http://127.0.0.1:5000")
        print(r"  [!] Then re-run        : .\.venv\Scripts\python.exe test_sentriq.py")
        print("=" * 68)

    return 0 if overall == PASS else 1


if __name__ == "__main__":
    sys.exit(run())
