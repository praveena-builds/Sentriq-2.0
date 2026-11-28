# SENTRIQ 2.0 / ZeroAttack — Testing Guide

## What the Automated Tests Check

| # | Test | Endpoint | Expected Outcome |
|---|------|----------|-----------------|
| 1 | **Application Health** | `GET /api/health` | HTTP 200, `status == "OPERATIONAL"` |
| 2 | **Normal Request** | `GET /security-test?page=home` | HTTP 200, `status == "ALLOWED"` (WAF passes benign request) |
| 3 | **Dashboard API Polling** | `GET /api/dashboard/stats` (×3) | HTTP 200, JSON with `metrics`, `charts`, `recent_events` keys |
| 4 | **SQL Injection Detection** | `POST /api/events/analyze` | UNION SELECT payload → `attack_type` contains "SQL Injection", `risk_score > 0` |
| 5 | **XSS Detection** | `POST /api/events/analyze` | `<script>alert(...)` payload → `attack_type` contains "Cross-Site Scripting (XSS)", `risk_score > 0` |

### How Detection Tests Work

Tests 4 and 5 submit payloads to `/api/events/analyze` — the dedicated analysis endpoint that is explicitly **bypassed by the WAF middleware** (see `app.py` lines 59–60). This endpoint runs the full SENTRIQ detection pipeline (Rule Engine → Anomaly Detector → Isolation Forest ML → Risk Scorer) and returns a complete JSON analysis without auto-blocking the tester's own IP.

Both tests use **RFC 5737 TEST-NET** source IPs (`198.51.100.10`, `198.51.100.11`) that are non-routable and reserved for documentation, ensuring they do not pollute `127.0.0.1`'s quarantine state.

---

## How to Start SENTRIQ 2.0

Open a terminal in the project root (`C:\Users\praveena\Downloads\ZeroAttack`) and run:

```
.\.venv\Scripts\python.exe app.py
```

The dashboard will be available at:

```
http://127.0.0.1:5000
```

Wait for the startup message before running tests:

```
[*] ZeroAttack Cyber Defense System starting...
[*] Access dashboard: http://127.0.0.1:5000
```

---

## Single Command to Run the Test Suite

```
.\.venv\Scripts\python.exe test_sentriq.py
```

Run this from the project root directory while the application is running.

---

## Result Meanings

| Status | Meaning |
|--------|---------|
| **PASS** | The test ran successfully and met all expected conditions. |
| **FAIL** | The test ran but the actual result did not match the expected condition. A genuine problem was detected. |
| **NOT RUN** | The test was not executed because a prerequisite failed (most commonly: the application is not reachable). No conclusion about the system can be drawn for a NOT RUN test. |

---

## How to Interpret the Final Report

```
  Application Health      : PASS / FAIL / NOT RUN
  Normal Request          : PASS / FAIL / NOT RUN
  Dashboard API Polling   : PASS / FAIL / NOT RUN
  SQL Injection Detection : PASS / FAIL / NOT RUN
  XSS Detection           : PASS / FAIL / NOT RUN

  Total Passed  : X
  Total Failed  : X
  Total Not Run : X

  Overall Result : PASS / FAIL
```

- **Overall PASS** — all 5 tests received PASS status.
- **Overall FAIL** — at least one test FAILED *or* at least one test could NOT RUN (meaning the suite did not complete successfully).
- Each test line shows the HTTP status code, a short explanation, and the elapsed time.
- Detection tests (SQLi, XSS) display the matched indicator label and the text that triggered the rule.

### Process Exit Code

| Exit code | Meaning |
|-----------|---------|
| `0` | All tests passed — Overall Result is PASS |
| `1` | One or more tests failed or could not run |

---

## Prerequisites and Limitations Discovered During Inspection

### Prerequisites

1. **Python virtual environment** — `.venv\Scripts\python.exe` must exist and have all dependencies installed (`requirements.txt`).
2. **Application must be running** — the test script does **not** start the app. If it is not running, all tests except the health check are reported as NOT RUN.
3. **Port 5000 must be free** — the application binds to `http://127.0.0.1:5000` (default `PORT` env var, configurable in `config.py`).
4. **MySQL is optional** — the application falls back to an in-memory store automatically if MySQL is unavailable. Tests work in both modes.

### Limitations and Safety Notes

- **Only `127.0.0.1` is contacted.** The test script validates the destination before every request and raises a `RuntimeError` if any other host is used.
- **No application code is modified** — the test script is read-only with respect to the project.
- **No fake events are injected into the live dashboard** — detection tests go through `/api/events/analyze` which does add events to the in-memory store (this is normal application behaviour; the test does not clear them).
- **SQLi and XSS tests use TEST-NET source IPs** (RFC 5737: `198.51.100.x`) so the auto-block does not quarantine `127.0.0.1` during testing.
- **The User-Agent `SENTRIQ-Test/2.0`** matches the `curl/|python-requests/|...` scanner pattern (weight 30), which may contribute a small risk score to Tests 2–3. This is below the anomaly threshold and will not cause a block.
- **Rate limiting** — the application tracks request rates per IP. The test suite sends only 5–8 total requests (bounded), well below the `REQUEST_FREQUENCY_THRESHOLD` of 20 requests/minute.
- **WAF middleware bypass** — `/api/events/analyze` and `/api/api-security/analyze` are WAF-exempt by design (`app.py` lines 59–60). Detection tests exploit this correctly.

---

## Files Added by This Testing Workflow

| File | Purpose |
|------|---------|
| `test_sentriq.py` | Automated test script |
| `TESTING_GUIDE.md` | This documentation file |
| `backup_before_testing_<timestamp>.zip` | Timestamped backup of all application source files |

No existing application files were modified.
