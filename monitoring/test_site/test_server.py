from flask import Flask, request
import os
from datetime import datetime
from html import escape
import urllib.request
import json

app = Flask(__name__)

# ============================================================
# SENTRIQ CONNECTION
# ============================================================

# SENTRIQ detection engine running on port 5000
SENTRIQ_URL = "http://127.0.0.1:5000/api/events/analyze"


def send_to_sentriq(status_code=200, body="", parameters=""):
    """
    Send the local authorized test request
    from port 5001 to the SENTRIQ detection engine
    running on port 5000.

    IMPORTANT: body and parameters must contain the RAW
    (un-escaped) form values so SENTRIQ's rule engine can
    inspect the actual payload.  Never pass HTML-escaped
    or sanitised values here — sanitisation happens only
    for display purposes.
    """

    try:

        data = {
            "event_source": "REAL_LOG",

            "source_ip":
                request.remote_addr or "127.0.0.1",

            "method":
                request.method,

            "url":
                request.path,

            "parameters":
                parameters,

            "user_agent":
                request.headers.get(
                    "User-Agent",
                    ""
                ),

            "frequency":
                1,

            # Raw form body so SENTRIQ can inspect payloads
            "body":
                body,

            "status_code":
                status_code,

            "timestamp":
                datetime.now().isoformat(),

            "response_size":
                0
        }

        payload = json.dumps(
            data
        ).encode("utf-8")

        sentriq_request = urllib.request.Request(

            SENTRIQ_URL,

            data=payload,

            headers={
                "Content-Type":
                    "application/json"
            },

            method="POST"
        )

        with urllib.request.urlopen(
            sentriq_request,
            timeout=2
        ) as response:

            response.read()

        print(
            f"[SENTRIQ] Request sent successfully | "
            f"method={data['method']} | "
            f"path={data['url']} | "
            f"params_len={len(str(data.get('parameters', '')))} | "
            f"body_len={len(str(data.get('body', '')))}"
        )

    except Exception as e:

        # 5001 should continue working even if
        # SENTRIQ 5000 is temporarily unavailable.
        print(
            f"[SENTRIQ] Connection error: {e}"
        )


# ============================================================
# LOG FILE USED BY SENTRIQ
# ============================================================

LOG_FILE = os.path.join(
    os.path.dirname(__file__),
    "..",
    "monitoring",
    "access.log"
)


def write_access_log(status_code):
    """Write every request to the SENTRIQ monitoring log."""

    timestamp = datetime.now().strftime(
        "%d/%b/%Y:%H:%M:%S"
    )

    client_ip = (
        request.remote_addr
        or "127.0.0.1"
    )

    method = request.method

    path = request.full_path.rstrip("?")

    user_agent = request.headers.get(
        "User-Agent",
        "-"
    )

    log_line = (
        f'{client_ip} - - '
        f'[{timestamp}] '
        f'"{method} {path} HTTP/1.1" '
        f'{status_code} '
        f'"{user_agent}"\n'
    )

    os.makedirs(
        os.path.dirname(LOG_FILE),
        exist_ok=True
    )

    with open(
        LOG_FILE,
        "a",
        encoding="utf-8"
    ) as log:

        log.write(log_line)


# ============================================================
# HOME PAGE
# ============================================================

@app.route("/")
def home():

    write_access_log(200)

    # Send this request to SENTRIQ 5000
    send_to_sentriq(200)

    return """
<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">

    <meta name="viewport"
          content="width=device-width, initial-scale=1.0">

    <title>SENTRIQ Authorized Test Website</title>

    <style>

        * {
            box-sizing: border-box;
            margin: 0;
            padding: 0;
        }

        body {
            min-height: 100vh;
            font-family: Arial, sans-serif;

            background:
                radial-gradient(circle at top left, #00e5ff, transparent 30%),
                radial-gradient(circle at bottom right, #8e2de2, transparent 35%),
                linear-gradient(135deg, #050816, #111936);

            color: white;

            display: flex;
            justify-content: center;
            align-items: center;

            overflow-x: hidden;
        }

        .container {
            width: 90%;
            max-width: 900px;

            padding: 45px;

            text-align: center;

            background: rgba(255,255,255,0.08);

            border: 1px solid rgba(255,255,255,0.18);

            border-radius: 30px;

            backdrop-filter: blur(15px);

            box-shadow:
                0 25px 80px rgba(0,0,0,0.5);
        }

        .logo {
            width: 100px;
            height: 100px;

            margin: auto;
            margin-bottom: 25px;

            border-radius: 50%;

            display: flex;
            justify-content: center;
            align-items: center;

            font-size: 50px;

            background: linear-gradient(
                135deg,
                #00e5ff,
                #8e2de2
            );

            box-shadow:
                0 0 30px #00e5ff;

            animation: pulse 2s infinite;
        }

        @keyframes pulse {

            0% {
                transform: scale(1);
                box-shadow: 0 0 20px #00e5ff;
            }

            50% {
                transform: scale(1.08);
                box-shadow: 0 0 50px #8e2de2;
            }

            100% {
                transform: scale(1);
                box-shadow: 0 0 20px #00e5ff;
            }

        }

        h1 {
            font-size: 42px;
            margin-bottom: 15px;
        }

        .subtitle {
            color: #b9c7ff;
            font-size: 18px;
            margin-bottom: 30px;
        }

        .status {
            display: inline-block;

            padding: 10px 20px;

            border-radius: 30px;

            background: rgba(0,255,170,0.12);

            border: 1px solid #00ffaa;

            color: #00ffaa;

            margin-bottom: 35px;
        }

        .cards {
            display: grid;

            grid-template-columns:
                repeat(auto-fit, minmax(200px, 1fr));

            gap: 20px;

            margin-bottom: 30px;
        }

        .card {
            padding: 25px;

            border-radius: 20px;

            background: rgba(255,255,255,0.07);

            border: 1px solid rgba(255,255,255,0.12);

            transition: 0.3s;
        }

        .card:hover {
            transform: translateY(-8px);

            background: rgba(255,255,255,0.12);

            box-shadow: 0 15px 30px rgba(0,0,0,0.3);
        }

        .card-icon {
            font-size: 35px;
            margin-bottom: 12px;
        }

        .card h3 {
            margin-bottom: 8px;
        }

        .card p {
            color: #aeb8d4;
            font-size: 14px;
        }

        .button {

            display: inline-block;

            padding: 15px 30px;

            margin: 8px;

            border-radius: 30px;

            text-decoration: none;

            color: white;

            font-weight: bold;

            background:
                linear-gradient(
                    135deg,
                    #00c6ff,
                    #8e2de2
                );

            transition: 0.3s;

            box-shadow:
                0 8px 25px rgba(0,198,255,0.3);
        }

        .button:hover {
            transform: translateY(-4px) scale(1.03);

            box-shadow:
                0 12px 35px rgba(142,45,226,0.5);
        }

        .footer {
            margin-top: 30px;

            color: #7f8bad;

            font-size: 13px;
        }

    </style>

</head>

<body>

    <div class="container">

        <div class="logo">
            🛡️
        </div>

        <h1>SENTRIQ</h1>

        <p class="subtitle">
            Authorized Security Monitoring Test Website
        </p>

        <div class="status">
            ● MONITORING ENABLED
        </div>

        <div class="cards">

            <div class="card">

                <div class="card-icon">
                    🔐
                </div>

                <h3>Login Test</h3>

                <p>
                    Test login requests and monitor
                    them through SENTRIQ.
                </p>

            </div>

            <div class="card">

                <div class="card-icon">
                    ❤️
                </div>

                <h3>Health Check</h3>

                <p>
                    Check whether the authorized
                    test website is running.
                </p>

            </div>

            <div class="card">

                <div class="card-icon">
                    🛡️
                </div>

                <h3>Security Test</h3>

                <p>
                    Controlled security demonstration
                    endpoint.
                </p>

            </div>

        </div>

        <a class="button" href="/login">
            🔐 Open Login
        </a>

        <a class="button" href="/health">
            💚 Health Check
        </a>

        <a class="button" href="/security-test">
            🛡️ Security Test
        </a>

        <div class="footer">
            Local authorized testing only • SENTRIQ 2.0
        </div>

    </div>

</body>

</html>
"""


# ============================================================
# COLORFUL ANIMATED LOGIN PAGE
# ============================================================

@app.route(
    "/login",
    methods=["GET", "POST"]
)
def login():

    # --------------------------------------------------------
    # FORM SUBMISSION
    # --------------------------------------------------------

    if request.method == "POST":

        username = request.form.get(
            "username",
            "Test User"
        )

        password = request.form.get(
            "password",
            ""
        )

        # ── Display safety ──────────────────────────────────────
        # Escape ONLY for HTML rendering.  The raw values must be
        # forwarded to SENTRIQ unchanged so the rule engine can
        # detect SQL Injection, XSS, and other payloads.
        safe_username = escape(username)

        # ── Diagnostic log (no real secrets) ────────────────────
        has_password = bool(password)
        print(
            f"[TEST-SITE] POST /login | "
            f"username_len={len(username)} | "
            f"password={'[PROVIDED]' if has_password else '[EMPTY]'}"
        )

        # ── Build raw forwarding payload ─────────────────────────
        # Use raw (un-escaped) values so SENTRIQ's rule engine
        # receives the actual attack payload intact.
        raw_parameters = f"username={username}"
        # Include password field in the body so payloads in
        # either field are analysed.  Password VALUE is NOT
        # logged to the console here.
        raw_body = f"username={username}&password={password}"

        # Record POST request
        write_access_log(200)

        # Send POST request to SENTRIQ with raw payload
        print(
            f"[TEST-SITE] Forwarding to SENTRIQ | "
            f"parameters_len={len(raw_parameters)} | "
            f"body_len={len(raw_body)}"
        )
        send_to_sentriq(
            200,
            body=raw_body,
            parameters=raw_parameters
        )

        return """
<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">

    <meta name="viewport"
          content="width=device-width, initial-scale=1.0">

    <title>Login Result - SENTRIQ</title>

    <style>

        * {
            box-sizing: border-box;
            margin: 0;
            padding: 0;
        }

        body {

            min-height: 100vh;

            font-family: Arial, sans-serif;

            background:
                radial-gradient(circle at 20% 20%, #00e5ff, transparent 25%),
                radial-gradient(circle at 80% 80%, #8e2de2, transparent 30%),
                linear-gradient(135deg, #050816, #111936);

            color: white;

            display: flex;
            justify-content: center;
            align-items: center;

            overflow: hidden;
        }

        .result-card {

            width: 90%;
            max-width: 500px;

            padding: 45px;

            text-align: center;

            background: rgba(255,255,255,0.09);

            border: 1px solid rgba(255,255,255,0.2);

            border-radius: 30px;

            backdrop-filter: blur(18px);

            box-shadow:
                0 25px 80px rgba(0,0,0,0.5);

            animation: appear 0.7s ease;
        }

        @keyframes appear {

            from {
                opacity: 0;
                transform: scale(0.8) translateY(30px);
            }

            to {
                opacity: 1;
                transform: scale(1) translateY(0);
            }

        }

        .success-icon {

            width: 100px;
            height: 100px;

            margin: auto;
            margin-bottom: 25px;

            border-radius: 50%;

            display: flex;
            justify-content: center;
            align-items: center;

            font-size: 50px;

            background: rgba(0,255,170,0.12);

            border: 2px solid #00ffaa;

            animation: glow 2s infinite;
        }

        @keyframes glow {

            0%, 100% {
                box-shadow: 0 0 15px #00ffaa;
            }

            50% {
                box-shadow: 0 0 45px #00ffaa;
            }

        }

        h1 {
            margin-bottom: 15px;
        }

        p {
            color: #b9c7ff;
            margin: 10px 0;
        }

        .username {

            margin: 20px 0;

            padding: 15px;

            border-radius: 15px;

            background: rgba(255,255,255,0.08);

            color: #00e5ff;

            font-weight: bold;
        }

        .warning {

            margin-top: 20px;

            padding: 12px;

            border-radius: 12px;

            background: rgba(255,180,0,0.1);

            border: 1px solid #ffb400;

            color: #ffd166;

            font-size: 13px;
        }

        .button {

            display: inline-block;

            margin-top: 25px;

            padding: 14px 28px;

            border-radius: 30px;

            text-decoration: none;

            color: white;

            font-weight: bold;

            background:
                linear-gradient(
                    135deg,
                    #00c6ff,
                    #8e2de2
                );

            transition: 0.3s;
        }

        .button:hover {
            transform: translateY(-3px);
        }

    </style>

</head>

<body>

    <div class="result-card">

        <div class="success-icon">
            ✓
        </div>

        <h1>Test Request Sent</h1>

        <p>
            SENTRIQ received the login request.
        </p>

        <div class="username">
            User: USERNAME_PLACEHOLDER
        </div>

        <p>
            The request has been written to the
            monitoring access log.
        </p>

        <div class="warning">
            ⚠ This is a local cybersecurity
            demonstration website.
            No real authentication is performed.
        </div>

        <a class="button" href="/login">
            ← Try Again
        </a>

        <a class="button" href="/">
            🏠 Home
        </a>

    </div>

</body>

</html>
""".replace(
            "USERNAME_PLACEHOLDER",
            safe_username
        )


    # --------------------------------------------------------
    # LOGIN PAGE
    # --------------------------------------------------------

    write_access_log(200)

    # Send GET /login to SENTRIQ
    send_to_sentriq(200)

    return """
<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">

    <meta name="viewport"
          content="width=device-width, initial-scale=1.0">

    <title>SENTRIQ Login Test</title>

    <style>

        * {
            box-sizing: border-box;
            margin: 0;
            padding: 0;
        }

        body {

            min-height: 100vh;

            font-family: Arial, sans-serif;

            display: flex;

            justify-content: center;

            align-items: center;

            overflow: hidden;

            background:
                radial-gradient(
                    circle at 15% 20%,
                    #00e5ff,
                    transparent 25%
                ),

                radial-gradient(
                    circle at 85% 80%,
                    #8e2de2,
                    transparent 30%
                ),

                linear-gradient(
                    135deg,
                    #050816,
                    #111936
                );

            color: white;
        }


        /* Floating animated background circles */

        .circle {

            position: absolute;

            border-radius: 50%;

            opacity: 0.18;

            filter: blur(2px);

            animation: float 8s infinite ease-in-out;
        }

        .circle1 {

            width: 220px;
            height: 220px;

            background: #00e5ff;

            top: -80px;
            left: -80px;
        }

        .circle2 {

            width: 300px;
            height: 300px;

            background: #8e2de2;

            right: -120px;
            bottom: -120px;

            animation-delay: 2s;
        }

        .circle3 {

            width: 130px;
            height: 130px;

            background: #00ffaa;

            right: 15%;
            top: 10%;

            animation-delay: 4s;
        }

        @keyframes float {

            0%, 100% {
                transform: translateY(0) rotate(0deg);
            }

            50% {
                transform: translateY(-30px) rotate(180deg);
            }

        }


        /* Login card */

        .login-card {

            position: relative;

            z-index: 5;

            width: 90%;

            max-width: 450px;

            padding: 45px 40px;

            background:
                rgba(255,255,255,0.09);

            border:
                1px solid rgba(255,255,255,0.2);

            border-radius: 30px;

            backdrop-filter: blur(20px);

            box-shadow:
                0 30px 80px rgba(0,0,0,0.55);

            animation: cardAppear 0.8s ease;
        }

        @keyframes cardAppear {

            from {
                opacity: 0;

                transform:
                    translateY(50px)
                    scale(0.9);
            }

            to {
                opacity: 1;

                transform:
                    translateY(0)
                    scale(1);
            }

        }


        /* Logo */

        .logo {

            width: 90px;
            height: 90px;

            margin: 0 auto 20px;

            border-radius: 50%;

            display: flex;

            justify-content: center;

            align-items: center;

            font-size: 45px;

            background:
                linear-gradient(
                    135deg,
                    #00e5ff,
                    #8e2de2
                );

            box-shadow:
                0 0 30px rgba(0,229,255,0.5);

            animation:
                logoPulse 2.5s infinite;
        }

        @keyframes logoPulse {

            0%, 100% {
                transform: scale(1);
            }

            50% {
                transform: scale(1.08);
            }

        }


        h1 {

            text-align: center;

            font-size: 32px;

            margin-bottom: 8px;
        }

        .subtitle {

            text-align: center;

            color: #aeb9d6;

            font-size: 14px;

            margin-bottom: 30px;
        }


        /* Security status */

        .security-status {

            display: flex;

            align-items: center;

            justify-content: center;

            gap: 8px;

            margin-bottom: 25px;

            color: #00ffaa;

            font-size: 13px;
        }

        .dot {

            width: 9px;
            height: 9px;

            border-radius: 50%;

            background: #00ffaa;

            box-shadow:
                0 0 12px #00ffaa;

            animation: blink 1.5s infinite;
        }

        @keyframes blink {

            0%, 100% {
                opacity: 1;
            }

            50% {
                opacity: 0.3;
            }

        }


        /* Input */

        .input-group {

            margin-bottom: 20px;
        }

        .input-group label {

            display: block;

            margin-bottom: 8px;

            font-size: 13px;

            color: #c7d0ea;
        }

        .input-box {

            position: relative;
        }

        .input-icon {

            position: absolute;

            left: 15px;

            top: 50%;

            transform: translateY(-50%);

            font-size: 18px;
        }

        input {

            width: 100%;

            padding: 15px 15px 15px 48px;

            border-radius: 14px;

            border:
                1px solid rgba(255,255,255,0.15);

            outline: none;

            background:
                rgba(0,0,0,0.25);

            color: white;

            font-size: 15px;

            transition: 0.3s;
        }

        input::placeholder {
            color: #74809e;
        }

        input:focus {

            border-color: #00e5ff;

            box-shadow:
                0 0 20px rgba(0,229,255,0.2);

            transform: translateY(-2px);
        }


        /* Login button */

        .login-button {

            width: 100%;

            border: none;

            padding: 16px;

            border-radius: 15px;

            margin-top: 8px;

            color: white;

            font-size: 16px;

            font-weight: bold;

            cursor: pointer;

            background:
                linear-gradient(
                    135deg,
                    #00c6ff,
                    #8e2de2
                );

            box-shadow:
                0 10px 30px rgba(0,198,255,0.3);

            transition: 0.3s;
        }

        .login-button:hover {

            transform:
                translateY(-4px);

            box-shadow:
                0 15px 40px rgba(142,45,226,0.5);
        }

        .login-button:active {

            transform:
                translateY(0)
                scale(0.98);
        }


        /* Information */

        .info {

            margin-top: 25px;

            padding: 14px;

            border-radius: 12px;

            background:
                rgba(0,229,255,0.07);

            border:
                1px solid rgba(0,229,255,0.2);

            color: #aeb9d6;

            font-size: 12px;

            line-height: 1.5;

            text-align: center;
        }

        .back {

            display: block;

            text-align: center;

            margin-top: 20px;

            color: #8fa8ff;

            text-decoration: none;

            font-size: 13px;
        }

        .back:hover {
            color: white;
        }

    </style>

</head>


<body>


    <!-- Animated background -->

    <div class="circle circle1"></div>

    <div class="circle circle2"></div>

    <div class="circle circle3"></div>


    <!-- Login card -->

    <div class="login-card">


        <div class="logo">
            🛡️
        </div>


        <h1>
            Secure Login
        </h1>


        <p class="subtitle">
            SENTRIQ Authorized Test Website
        </p>


        <div class="security-status">

            <span class="dot"></span>

            SENTRIQ MONITORING ACTIVE

        </div>


        <form method="POST" action="/login">


            <div class="input-group">

                <label>
                    Username
                </label>

                <div class="input-box">

                    <span class="input-icon">
                        👤
                    </span>

                    <input
                        type="text"
                        name="username"
                        placeholder="Enter test username"
                        autocomplete="off"
                        required
                    >

                </div>

            </div>


            <div class="input-group">

                <label>
                    Password
                </label>

                <div class="input-box">

                    <span class="input-icon">
                        🔑
                    </span>

                    <input
                        type="password"
                        name="password"
                        placeholder="Enter test password"
                        autocomplete="off"
                        required
                    >

                </div>

            </div>


            <button
                type="submit"
                class="login-button"
            >

                🔐 SEND LOGIN REQUEST

            </button>


        </form>


        <div class="info">

            🛡️ This is a local authorized
            cybersecurity demonstration.

            <br><br>

            The password is not stored or
            authenticated by this test website.

            <br>

            Requests are logged for SENTRIQ
            monitoring.

        </div>


        <a class="back" href="/">
            ← Back to SENTRIQ Test Website
        </a>


    </div>


</body>

</html>
"""


# ============================================================
# HEALTH PAGE
# ============================================================

@app.route("/health")
def health():

    write_access_log(200)

    # Send request to SENTRIQ
    send_to_sentriq(200)

    return {
        "status": "OK",
        "site": "Authorized Local Test Website",
        "monitoring": "SENTRIQ ACTIVE"
    }


# ============================================================
# SECURITY TEST PAGE
# ============================================================

@app.route("/security-test")
def security_test():

    write_access_log(200)

    # Send request to SENTRIQ
    send_to_sentriq(200)

    return """
<!DOCTYPE html>

<html>

<head>

    <title>SENTRIQ Security Test</title>

    <style>

        body {

            margin: 0;

            min-height: 100vh;

            display: flex;

            justify-content: center;

            align-items: center;

            font-family: Arial;

            color: white;

            background:
                linear-gradient(
                    135deg,
                    #050816,
                    #1d2671,
                    #c33764
                );
        }

        .box {

            width: 85%;

            max-width: 650px;

            padding: 45px;

            text-align: center;

            border-radius: 30px;

            background:
                rgba(255,255,255,0.1);

            backdrop-filter: blur(15px);

            box-shadow:
                0 25px 70px rgba(0,0,0,0.5);
        }

        .icon {

            font-size: 70px;

            animation:
                pulse 2s infinite;
        }

        @keyframes pulse {

            0%, 100% {
                transform: scale(1);
            }

            50% {
                transform: scale(1.15);
            }

        }

        h1 {
            font-size: 35px;
        }

        p {
            color: #ccd5f5;
            line-height: 1.6;
        }

        .back {

            display: inline-block;

            margin-top: 25px;

            padding: 14px 25px;

            color: white;

            text-decoration: none;

            border-radius: 25px;

            background:
                linear-gradient(
                    135deg,
                    #00c6ff,
                    #8e2de2
                );
        }

    </style>

</head>

<body>

    <div class="box">

        <div class="icon">
            🛡️
        </div>

        <h1>
            Controlled Security Test
        </h1>

        <p>
            This endpoint belongs to the local
            SENTRIQ cybersecurity demonstration.
        </p>

        <p>
            Requests to this page are recorded
            in the monitoring access log.
        </p>

        <p>
            No external website is being tested.
        </p>

        <a class="back" href="/">
            ← Back to Home
        </a>

    </div>

</body>

</html>
"""


# ============================================================
# START SERVER
# ============================================================

if __name__ == "__main__":

    print(
        "=============================================="
    )

    print(
        "Authorized SENTRIQ Test Website"
    )

    print(
        "URL: http://127.0.0.1:5001"
    )

    print(
        "SENTRIQ: http://127.0.0.1:5000"
    )

    print(
        "=============================================="
    )

    app.run(
        host="127.0.0.1",
        port=5001,
        debug=False
    )