import os
import datetime

from flask import Flask, jsonify, render_template, request, make_response
from flask_cors import CORS

from config import Config
from routes.auth import auth_bp
from routes.dashboard import dashboard_bp
from routes.events import (
    events_bp,
    rule_engine,
    anomaly_detector,
    risk_scorer,
    crypto_service,
    ml_anomaly_model
)
from routes.rules import rules_bp
from routes.ips import ips_bp
from routes.users import users_bp
from routes.api_security import api_security_bp
from routes.intelligence import intelligence_bp
from routes.xai import xai_bp
from routes.response import response_bp
from routes.behavioral import behavioral_bp
from routes.forensics import forensics_bp
from routes.drift import drift_bp
from routes.graph import graph_bp
from routes.evaluation import evaluation_bp
from routes.distillation import distillation_bp
from routes.attack_reconstruction import attack_reconstruction_bp
from fingerprinting.correlation_engine import correlation_engine
from database.db import db_manager
from ml.feature_extractor import extract_features

# Real-time monitoring collector
from monitoring.collector import collector

# Authorized website page monitor
from monitoring.website_monitor import website_monitor


def create_app():

    app = Flask(
        __name__,
        template_folder="templates",
        static_folder="static"
    )

    app.config.from_object(Config)

    # Enable CORS
    CORS(
        app,
        supports_credentials=True
    )

    # =========================================================
    # REAL-TIME WAF / IPS BEFORE_REQUEST MIDDLEWARE
    # =========================================================
    @app.before_request
    def waf_intrusion_prevention_middleware():
        path = request.path
        client_ip = request.headers.get("X-Forwarded-For", request.remote_addr or "127.0.0.1").split(",")[0].strip()

        # 1. Enforce active IP Quarantine FIRST across all endpoints
        if db_manager.is_ip_blocked(client_ip):
            if request.is_json or path.startswith("/api/") or "security-test" in path:
                return jsonify({
                    "error": "Forbidden: Your IP address is quarantined due to detected malicious activity",
                    "status": "BLOCKED",
                    "ip": client_ip
                }), 403
            return make_response(
                f"<h1>403 Forbidden</h1><p>ZeroAttack IPS: Your IP address ({client_ip}) has been quarantined.</p>",
                403
            )

        # 2. Bypass static assets, favicon, health check, and internal analyze endpoints
        if (
            path.startswith("/static/")
            or path == "/favicon.ico"
            or path == "/api/health"
            or path.startswith("/api/events/analyze")
            or path.startswith("/api/api-security/analyze")
            or path.startswith("/api/xai/explain")
            or path.startswith("/api/evaluation/")
            or path.startswith("/api/forensics/tamper-test")
            or path.startswith("/api/response/")
            or path.startswith("/api/drift/")
            or path.startswith("/api/graph/")
            or path.startswith("/api/behavioral/")
            or path.startswith("/api/ips")
            or path.startswith("/api/distillation")
        ):
            return None

        # 3. Extract request parameters and body
        query_str = request.query_string.decode("utf-8", errors="ignore")
        raw_body = ""
        try:
            if request.is_json:
                raw_body = request.get_data(as_text=True)
            elif request.form:
                raw_body = "&".join([f"{k}={v}" for k, v in request.form.items()])
            else:
                raw_body = request.get_data(as_text=True)
        except Exception:
            raw_body = ""

        user_agent = request.headers.get("User-Agent", "")
        headers = {str(k): str(v) for k, v in request.headers.items()}
        full_url = request.full_path if request.query_string else request.path

        # Set of verified internal monitoring and dashboard polling endpoints
        internal_poll_paths = {
            "/api/dashboard/stats",
            "/api/events",
            "/api/monitor/status",
            "/api/health",
            "/health",
            "/api/rules",
            "/api/ips",
            "/api/users",
            "/api/users/audit-logs",
            "/api/website-monitor/status",
            "/api/intelligence/fingerprints",
            "/api/intelligence/stats",
            "/api/xai/features",
            "/api/response/actions",
            "/api/response/policies",
            "/api/behavioral/baseline",
            "/api/forensics/chain",
            "/api/drift/status",
            "/api/graph/topology",
            "/api/evaluation/datasets",
            "/api/evaluation/latest",
            "/api/attack-reconstruction/summary",
            "/api/attack-reconstruction/campaigns",
            "/api/attack-reconstruction/graph",
            "/api/attack-reconstruction/timeline",
            "/api/attack-reconstruction/events"
        }

        internal_page_paths = {
            "/",
            "/login",
            "/register",
            "/monitor",
            "/api-security",
            "/events",
            "/ips",
            "/rules",
            "/users",
            "/reports",
            "/audit",
            "/intelligence",
            "/xai",
            "/adaptive-response",
            "/behavioral",
            "/forensics",
            "/drift",
            "/graph",
            "/evaluation",
            "/attack-reconstruction"
        }

        is_internal_endpoint = (
            request.method == "GET" and (
                path in internal_poll_paths
                or path in internal_page_paths
                or path.startswith("/events/")
            )
        )

        # 4. Run Inspection Engines
        rule_results = rule_engine.inspect_request({
            "url": full_url,
            "method": request.method,
            "parameters": query_str,
            "user_agent": user_agent,
            "headers": headers,
            "body": raw_body
        })

        anomaly_results = anomaly_detector.analyze_behavior({
            "source_ip": client_ip,
            "url": full_url,
            "user_agent": user_agent,
            "parameters": query_str,
            "method": request.method,
            "track_rate": not is_internal_endpoint
        })

        ml_event = {
            "url": full_url,
            "method": request.method,
            "user_agent": user_agent,
            "headers": headers,
            "status": 200,
            "response_size": len(raw_body)
        }
        ml_features = extract_features(ml_event)
        ml_results = ml_anomaly_model.predict(ml_features)

        risk_assessment = risk_scorer.calculate_risk(
            rule_results,
            anomaly_results,
            ml_result=ml_results,
            is_ip_previously_flagged=False
        )

        risk_score = risk_assessment.get("risk_score", 0)

        # 5. Automated Mitigation & Blocking Enforcement
        if risk_assessment.get("should_block_ip", False):
            # Auto-quarantine IP
            db_manager.block_ip(
                ip_address=client_ip,
                reason=f"Real-time WAF Block: {risk_assessment['attack_type']} (Risk: {risk_score})",
                risk_score=risk_score,
                duration_minutes=30,
                blocked_by="REAL_TIME_WAF"
            )

            # Encrypt forensic packet
            raw_forensic_packet = {
                "source_ip": client_ip,
                "method": request.method,
                "url": full_url,
                "parameters": query_str,
                "user_agent": user_agent,
                "headers": headers,
                "body": raw_body[:500],
                "event_source": "REAL_HTTP",
                "inspection_timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat()
            }
            encrypted_record = crypto_service.encrypt_payload(raw_forensic_packet)

            event_id = len(db_manager.in_memory_events) + 1
            correlation_res = correlation_engine.correlate_request(
                request_context={
                    "source_ip": client_ip,
                    "method": request.method,
                    "url": full_url,
                    "parameters": query_str,
                    "user_agent": user_agent,
                    "headers": headers,
                    "body": raw_body[:500]
                },
                detection_result={
                    "attack_type": risk_assessment["attack_type"],
                    "severity": risk_assessment["severity"],
                    "risk_score": risk_score,
                    "matched_indicators": rule_results["matched_indicators"]
                },
                event_id=event_id
            )

            # Record security incident
            new_event = {
                "id": event_id,
                "timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
                "event_source": "REAL_HTTP",
                "source_ip": client_ip,
                "request_method": request.method,
                "request_url": full_url,
                "status_code": 403,
                "user_agent": user_agent,
                "attack_type": risk_assessment["attack_type"],
                "detection_method": risk_assessment["detection_method"],
                "risk_score": risk_score,
                "severity": risk_assessment["severity"],
                "action_taken": "BLOCKED",
                "status": "DETECTED",
                "detection_reason": risk_assessment["detection_reason"],
                "encrypted_payload": encrypted_record,
                "breakdown": risk_assessment["breakdown"],
                "matched_indicators": rule_results["matched_indicators"],
                "anomaly_flags": anomaly_results["flags"],
                "ml_anomaly": ml_results["is_anomaly"],
                "ml_anomaly_score": ml_results["score"],
                "ml_detection_method": "Isolation Forest",
                "fingerprint_id": correlation_res.get("fingerprint_id"),
                "fingerprint_confidence": correlation_res.get("confidence_level"),
                "fingerprint_similarity": correlation_res.get("similarity_percentage"),
                "correlated_ips_count": correlation_res.get("correlated_ips_count", 1)
            }
            db_manager.in_memory_events.insert(0, new_event)

            # Abort request with HTTP 403 Forbidden
            if request.is_json or path.startswith("/api/") or "security-test" in path:
                return jsonify({
                    "error": "Request blocked by ZeroAttack Intrusion Prevention System",
                    "status": "BLOCKED",
                    "risk_score": risk_score,
                    "severity": risk_assessment["severity"],
                    "attack_type": risk_assessment["attack_type"],
                    "detection_reason": risk_assessment["detection_reason"]
                }), 403

            return make_response(
                f"<h1>403 Forbidden - ZeroAttack IPS</h1>"
                f"<p>Attack Detected: <b>{risk_assessment['attack_type']}</b></p>"
                f"<p>Risk Score: <b>{risk_score}</b> ({risk_assessment['severity']})</p>"
                f"<p>Your IP ({client_ip}) has been quarantined.</p>",
                403
            )

        # 6. Log suspicious incidents (MEDIUM / HIGH below 80)
        elif (
            risk_score >= 30
            and (
                rule_results.get("has_matched")
                or (anomaly_results.get("is_anomalous") and not is_internal_endpoint)
            )
        ):
            raw_forensic_packet = {
                "source_ip": client_ip,
                "method": request.method,
                "url": full_url,
                "parameters": query_str,
                "user_agent": user_agent,
                "headers": headers,
                "body": raw_body[:500],
                "event_source": "REAL_HTTP",
                "inspection_timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat()
            }
            encrypted_record = crypto_service.encrypt_payload(raw_forensic_packet)
            event_id = len(db_manager.in_memory_events) + 1
            correlation_res = correlation_engine.correlate_request(
                request_context={
                    "source_ip": client_ip,
                    "method": request.method,
                    "url": full_url,
                    "parameters": query_str,
                    "user_agent": user_agent,
                    "headers": headers,
                    "body": raw_body[:500]
                },
                detection_result={
                    "attack_type": risk_assessment["attack_type"],
                    "severity": risk_assessment["severity"],
                    "risk_score": risk_score,
                    "matched_indicators": rule_results["matched_indicators"]
                },
                event_id=event_id
            )
            new_event = {
                "id": event_id,
                "timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
                "event_source": "REAL_HTTP",
                "source_ip": client_ip,
                "request_method": request.method,
                "request_url": full_url,
                "status_code": 200,
                "user_agent": user_agent,
                "attack_type": risk_assessment["attack_type"],
                "detection_method": risk_assessment["detection_method"],
                "risk_score": risk_score,
                "severity": risk_assessment["severity"],
                "action_taken": risk_assessment["action_taken"],
                "status": "DETECTED",
                "detection_reason": risk_assessment["detection_reason"],
                "encrypted_payload": encrypted_record,
                "breakdown": risk_assessment["breakdown"],
                "matched_indicators": rule_results["matched_indicators"],
                "anomaly_flags": anomaly_results["flags"],
                "ml_anomaly": ml_results["is_anomaly"],
                "ml_anomaly_score": ml_results["score"],
                "ml_detection_method": "Isolation Forest",
                "fingerprint_id": correlation_res.get("fingerprint_id"),
                "fingerprint_confidence": correlation_res.get("confidence_level"),
                "fingerprint_similarity": correlation_res.get("similarity_percentage"),
                "correlated_ips_count": correlation_res.get("correlated_ips_count", 1)
            }
            db_manager.in_memory_events.insert(0, new_event)

        return None

    # =========================================================
    # REGISTER API BLUEPRINTS
    # =========================================================

    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(events_bp)
    app.register_blueprint(rules_bp)
    app.register_blueprint(ips_bp)
    app.register_blueprint(users_bp)
    app.register_blueprint(api_security_bp)
    app.register_blueprint(intelligence_bp)
    app.register_blueprint(xai_bp)
    app.register_blueprint(response_bp)
    app.register_blueprint(behavioral_bp)
    app.register_blueprint(forensics_bp)
    app.register_blueprint(drift_bp)
    app.register_blueprint(graph_bp)
    app.register_blueprint(evaluation_bp)
    app.register_blueprint(distillation_bp)
    app.register_blueprint(attack_reconstruction_bp)

    # =========================================================
    # WEB PAGES & SECURITY TEST ENDPOINTS
    # =========================================================

    @app.route("/security-test", methods=["GET", "POST"])
    def security_test():
        return jsonify({
            "status": "ALLOWED",
            "message": "Benign request processed safely by ZeroAttack WAF",
            "query": dict(request.args),
            "body": request.get_data(as_text=True)
        })

    @app.route("/")
    def index():
        return render_template(
            "dashboard.html"
        )


    @app.route("/login")
    def login_page():
        return render_template(
            "login.html"
        )

    @app.route("/register")
    def register_page():
        return render_template(
            "register.html"
        )

    @app.route("/monitor")
    def monitor_page():
        return render_template(
            "monitor.html"
        )

    @app.route("/api-security")
    def api_security_page():
        return render_template(
            "monitor.html"
        )

    @app.route("/events")
    def events_page():
        return render_template(
            "events.html"
        )

    @app.route("/events/<int:event_id>")
    def event_details_page(event_id):
        return render_template(
            "event_details.html",
            event_id=event_id
        )

    @app.route("/ips")
    def ips_page():
        return render_template(
            "ips.html"
        )

    @app.route("/rules")
    def rules_page():
        return render_template(
            "rules.html"
        )

    @app.route("/users")
    def users_page():
        return render_template(
            "users.html"
        )

    @app.route("/reports")
    def reports_page():
        return render_template(
            "reports.html"
        )

    @app.route("/audit")
    def audit_page():
        return render_template(
            "audit.html"
        )

    @app.route("/intelligence")
    def intelligence_page():
        return render_template(
            "intelligence.html"
        )

    # =========================================================
    # SYSTEM HEALTH
    # =========================================================

    @app.route("/api/health")
    @app.route("/health")
    def health_check():


        return jsonify({

            "status": "OPERATIONAL",

            "system":
                "ZeroAttack Cyber Attack Detection Engine",

            "version":
                "1.0.0",

            "engine": {

                "rule_engine":
                    "ACTIVE",

                "anomaly_detector":
                    "ACTIVE",

                "risk_scoring":
                    "ACTIVE",

                "payload_encryption":
                    "AES-256-GCM"
            },

            "real_time_monitor": {

                "status":
                    "ACTIVE"
                    if collector.enabled
                    else "OFF",

                "enabled":
                    collector.enabled,

                "requests_inspected":
                    collector.requests_inspected,

                "attacks_detected":
                    collector.attacks_detected,

                "critical_incidents":
                    collector.critical_incidents
            }
        })

    # =========================================================
    # REAL-TIME MONITOR STATUS
    # =========================================================

    @app.route(
        "/api/monitor/status",
        methods=["GET"]
    )
    def monitor_status():

        return jsonify({

            "success":
                True,

            "enabled":
                collector.enabled,

            "requests_inspected":
                collector.requests_inspected,

            "attacks_detected":
                collector.attacks_detected,

            "critical_incidents":
                collector.critical_incidents,

            "allowed_hosts":
                list(
                    collector.allowed_hosts
                )
        })

    # =========================================================
    # REAL-TIME MONITOR ON / OFF
    # =========================================================

    @app.route(
        "/api/monitor/toggle",
        methods=["POST"]
    )
    def monitor_toggle():

        data = (
            request.get_json(
                silent=True
            )
            or {}
        )

        enabled = bool(
            data.get(
                "enabled",
                False
            )
        )

        if enabled:

            collector.start()

        else:

            collector.stop()

        return jsonify({

            "success":
                True,

            "enabled":
                collector.enabled,

            "message": (

                "Real-time monitoring enabled"

                if collector.enabled

                else

                "Real-time monitoring disabled"
            )
        })

    # =========================================================
    # AUTHORIZED WEBSITE PAGE MONITOR
    # =========================================================

    @app.route(
        "/api/website-monitor/scan",
        methods=["POST"]
    )
    def website_monitor_scan():

        data = (
            request.get_json(
                silent=True
            )
            or {}
        )

        website_url = data.get(
            "url",
            ""
        ).strip()

        if not website_url:

            return jsonify({
                "success": False,
                "message": "Website URL is required."
            }), 400

        result = website_monitor.scan(
            website_url
        )

        return jsonify(result)

    return app


# =============================================================
# START ZEROATTACK
# =============================================================

if __name__ == "__main__":

    app = create_app()

    # Start real-time monitoring
    collector.start()

    port = int(
        os.getenv(
            "PORT",
            5000
        )
    )

    print(
        "================================================================"
    )

    print(
        "[*] ZeroAttack Cyber Defense System starting..."
    )

    print(
        f"[*] Access dashboard: "
        f"http://127.0.0.1:{port}"
    )

    print(
        "[*] Real-time monitor: ENABLED"
    )

    print(
        "[*] Authorized monitoring mode: LOCALHOST"
    )

    print(
        "================================================================"
    )

    # IMPORTANT:
    # Keep debug=False so the collector
    # is not started twice.
    app.run(
        host="0.0.0.0",
        port=port,
        debug=False
    )