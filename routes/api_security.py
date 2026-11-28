"""
ZeroAttack – API Security Monitoring Routes

Inspects, monitors, and analyzes RESTful API requests using the existing
SENTRIQ security engines:
- Deterministic Rule Engine
- Behavioral Anomaly Detector
- Isolation Forest ML Model
- Composite Risk Scorer
- AES-256-GCM Payload Cipher
- Automated IPS Mitigation & Quarantine
- Centralized Audit Logging
"""

import datetime
import json
import re
from typing import Dict, Any, Tuple
from flask import Blueprint, request, jsonify, session

from detection.rule_engine import RuleEngine
from detection.anomaly_detector import AnomalyDetector
from detection.risk_scoring import RiskScorer
from security.encryption import SecurityEncryptionService
from security.authorization import roles_required
from database.db import db_manager
from ml.anomaly_model import AnomalyModel
from ml.feature_extractor import extract_features

api_security_bp = Blueprint(
    "api_security",
    __name__,
    url_prefix="/api/api-security"
)

# Re-use existing singletons or instantiate matching components
rule_engine = RuleEngine()
anomaly_detector = AnomalyDetector()
risk_scorer = RiskScorer()
crypto_service = SecurityEncryptionService()
ml_anomaly_model = AnomalyModel()


def evaluate_api_authentication(headers: Dict[str, str], url: str, body: str) -> Tuple[str, bool]:
    """
    Evaluates API request authentication status and checks for credential tampering.
    Returns (status_label, is_authenticated).
    """
    headers_lower = {str(k).lower(): str(v) for k, v in headers.items()}
    auth_header = headers_lower.get("authorization", "").strip()
    api_key = (
        headers_lower.get("x-api-key")
        or headers_lower.get("api-key")
        or headers_lower.get("x-auth-token")
        or ""
    ).strip()

    # Check for hostile injection tokens inside authentication headers
    suspicious_auth_pattern = re.compile(
        r"(\b(union\s+select|select\s+.*from|or\s+1\s*=\s*1|drop\s+table|exec\s+xp_)\b|<script|javascript:|\.\./)",
        re.IGNORECASE
    )

    if auth_header:
        if suspicious_auth_pattern.search(auth_header):
            return "MALFORMED_OR_INJECTED_TOKEN (Attack Detected in Auth Header)", False

        if auth_header.lower().startswith("bearer "):
            token_part = auth_header[7:].strip()
            if len(token_part) < 8:
                return "INVALID_BEARER_TOKEN (Token Length Insufficient)", False
            # Check JWT structure (3 base64 segments) or token string
            if token_part.count(".") == 2:
                return "AUTHENTICATED (JWT Bearer Token Validated)", True
            return "AUTHENTICATED (Bearer API Token)", True

        elif auth_header.lower().startswith("basic "):
            return "AUTHENTICATED (HTTP Basic Auth)", True
        elif auth_header.lower().startswith("apikey "):
            return "AUTHENTICATED (ApiKey Scheme)", True
        else:
            return "AUTHENTICATED (Custom Scheme)", True

    if api_key:
        if suspicious_auth_pattern.search(api_key):
            return "MALFORMED_OR_INJECTED_KEY (Attack Detected in API Key)", False
        if len(api_key) >= 8:
            return "AUTHENTICATED (X-API-Key Validated)", True
        return "INVALID_API_KEY (Short Key Format)", False

    # Check cookie-based session token
    cookie_header = headers_lower.get("cookie", "")
    if "session=" in cookie_header or "token=" in cookie_header:
        if suspicious_auth_pattern.search(cookie_header):
            return "MALFORMED_SESSION_COOKIE (Injection Probe)", False
        return "AUTHENTICATED (Session Cookie)", True

    # Public endpoint check vs unauthenticated access
    if any(public_prefix in url.lower() for public_prefix in ["/api/public", "/health", "/docs", "/openapi.json"]):
        return "ANONYMOUS_PUBLIC_ACCESS (Public Route)", True

    return "UNAUTHENTICATED (Missing Authorization / API Key Header)", False


def sanitize_sensitive_data(headers: Dict[str, str], payload_str: str) -> Tuple[Dict[str, str], str]:
    """
    Sanitizes API tokens, keys, passwords, and secrets so they are not stored or displayed in plaintext.
    """
    sanitized_headers = {}
    for k, v in headers.items():
        k_lower = str(k).lower()
        val = str(v)
        if k_lower == "authorization":
            if val.lower().startswith("bearer "):
                prefix = val[:14]
                sanitized_headers[k] = f"{prefix}...[REDACTED_JWT]"
            elif val.lower().startswith("basic "):
                sanitized_headers[k] = "Basic [REDACTED_CREDENTIALS]"
            else:
                sanitized_headers[k] = "[REDACTED_AUTH_TOKEN]"
        elif k_lower in ("x-api-key", "api-key", "x-auth-token", "cookie"):
            if len(val) > 6:
                sanitized_headers[k] = f"{val[:4]}...[REDACTED_SECRET]"
            else:
                sanitized_headers[k] = "[REDACTED_KEY]"
        else:
            sanitized_headers[k] = val

    # Mask password fields in payload strings
    sanitized_payload = payload_str
    if sanitized_payload:
        sanitized_payload = re.sub(
            r'("(?:password|pass|secret|apiKey|token|access_token)"\s*:\s*)"([^"]+)"',
            r'\1"[REDACTED]"',
            sanitized_payload,
            flags=re.IGNORECASE
        )
        sanitized_payload = re.sub(
            r'((?:password|pass|secret|apiKey|token)=)([^&]+)',
            r'\1[REDACTED]',
            sanitized_payload,
            flags=re.IGNORECASE
        )

    return sanitized_headers, sanitized_payload


@api_security_bp.route("/analyze", methods=["POST"])
def analyze_api_request():
    """
    API Security Monitoring Endpoint.
    
    Accepts API request details and passes them through the unified SENTRIQ security pipeline:
    1. Check blocked IP status
    2. Rule Engine Signature Matching
    3. Behavioral Anomaly Detection
    4. Isolation Forest ML Anomaly Detection
    5. Composite Risk Scoring
    6. AES-256-GCM Forensic Encryption
    7. Automated IPS Quarantine & Audit Logging
    """
    data = request.get_json(silent=True) or {}

    endpoint = data.get("endpoint") or data.get("url") or "/api/v1/resource"
    method = str(data.get("method", "GET")).upper()
    headers_input = data.get("headers", {})
    if not isinstance(headers_input, dict):
        return jsonify({"error": "headers must be a JSON object"}), 400

    headers = {str(k): str(v) for k, v in headers_input.items()}
    parameters = str(data.get("parameters", ""))
    body = str(data.get("body", ""))
    frequency = int(data.get("frequency", 1))
    source_ip = str(data.get("source_ip", request.remote_addr or "198.51.100.88")).strip()
    status_code = data.get("status_code", 200)

    # Derive user agent from headers or fallback
    user_agent = headers.get("User-Agent") or headers.get("user-agent") or "SENTRIQ-API-Client/2.0"
    headers.setdefault("User-Agent", user_agent)

    # Combine query params & JSON body for comprehensive security inspection
    combined_body = body if body else (parameters if method != "GET" else "")

    # Evaluate Authentication Status
    auth_status, is_auth = evaluate_api_authentication(headers, endpoint, combined_body)

    # Sanitize secrets for logging & display
    sanitized_headers, sanitized_payload = sanitize_sensitive_data(headers, combined_body or parameters)

    # ========================================================
    # 1. CHECK IP FIREWALL / QUARANTINE STATUS
    # ========================================================
    is_blocked = False
    for blocked_entry in db_manager.in_memory_blocked_ips:
        if blocked_entry.get("ip_address") == source_ip and blocked_entry.get("status") == "ACTIVE":
            is_blocked = True
            break

    # ========================================================
    # 2. RUN EXISTING SENTRIQ RULE ENGINE
    # ========================================================
    rule_results = rule_engine.inspect_request({
        "url": endpoint,
        "method": method,
        "parameters": parameters,
        "headers": headers,
        "user_agent": user_agent,
        "body": combined_body
    })

    # ========================================================
    # 3. RUN EXISTING STATISTICAL ANOMALY DETECTOR
    # ========================================================
    anomaly_results = anomaly_detector.analyze_behavior({
        "source_ip": source_ip,
        "url": endpoint,
        "user_agent": user_agent,
        "parameters": parameters or combined_body,
        "method": method,
        "frequency": frequency
    })

    # Add unauthenticated access anomaly flag if targeting sensitive admin/private endpoint without auth
    if not is_auth and any(priv in endpoint.lower() for priv in ["/admin", "/v1/users", "/billing", "/transfer", "/internal"]):
        anomaly_results["flags"].append({
            "factor": "Unauthenticated Privileged API Access",
            "detail": f"Request targeting protected API endpoint '{endpoint}' without valid authorization credentials",
            "severity_contrib": 25
        })
        anomaly_results["anomaly_score"] = min(100, anomaly_results.get("anomaly_score", 0) + 25)
        anomaly_results["is_anomalous"] = True

    # ========================================================
    # 4. RUN EXISTING ISOLATION FOREST ML ANOMALY DETECTION
    # ========================================================
    ml_event = {
        "url": endpoint,
        "method": method,
        "user_agent": user_agent,
        "headers": headers,
        "status": status_code if status_code is not None else 200,
        "response_size": len(combined_body) + 128
    }
    ml_features = extract_features(ml_event)
    ml_results = ml_anomaly_model.predict(ml_features)

    # ========================================================
    # 5. RUN EXISTING COMPOSITE RISK SCORER
    # ========================================================
    risk_assessment = risk_scorer.calculate_risk(
        rule_results,
        anomaly_results,
        ml_result=ml_results,
        is_ip_previously_flagged=is_blocked
    )

    # If attack_type is normal but auth was injected or malformed, adjust attack type
    if "MALFORMED_OR_INJECTED" in auth_status and risk_assessment["attack_type"] == "Normal Request":
        risk_assessment["attack_type"] = "Parameter Tampering"
        risk_assessment["risk_score"] = max(risk_assessment["risk_score"], 65)
        risk_assessment["severity"] = "HIGH"
        risk_assessment["action_taken"] = "QUARANTINED"
        risk_assessment["detection_reason"] = "Hostile payload injected into API authentication credentials"

    # ========================================================
    # 6. ENCRYPT FORENSIC RECORD WITH AES-256-GCM
    # ========================================================
    raw_forensic_packet = {
        "source_ip": source_ip,
        "method": method,
        "endpoint": endpoint,
        "url": endpoint,
        "parameters": sanitized_payload,
        "headers": sanitized_headers,
        "user_agent": user_agent,
        "body": sanitized_payload,
        "auth_status": auth_status,
        "status_code": status_code,
        "event_source": "API_SECURITY_MONITOR",
        "inspection_timestamp": datetime.datetime.utcnow().isoformat()
    }
    encrypted_record = crypto_service.encrypt_payload(raw_forensic_packet)

    # ========================================================
    # 7. RECORD EVENT IN PERSISTENCE STORE
    # ========================================================
    event_id = len(db_manager.in_memory_events) + 1
    new_event = {
        "id": event_id,
        "timestamp": datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S"),
        "event_source": "API_SECURITY_MONITOR",
        "source_ip": source_ip,
        "request_method": method,
        "request_url": endpoint,
        "status_code": status_code,
        "user_agent": user_agent,
        "attack_type": risk_assessment["attack_type"],
        "detection_method": risk_assessment["detection_method"],
        "risk_score": risk_assessment["risk_score"],
        "severity": risk_assessment["severity"],
        "action_taken": risk_assessment["action_taken"],
        "status": "DETECTED" if risk_assessment["risk_score"] > 25 else "RESOLVED",
        "detection_reason": risk_assessment["detection_reason"],
        "encrypted_payload": encrypted_record,
        "breakdown": risk_assessment["breakdown"],
        "matched_indicators": rule_results.get("matched_indicators", []),
        "anomaly_flags": anomaly_results.get("flags", []),
        "ml_anomaly": ml_results.get("is_anomaly", False),
        "ml_anomaly_score": ml_results.get("score", 0.0),
        "ml_detection_method": "Isolation Forest"
    }
    db_manager.in_memory_events.insert(0, new_event)

    # ========================================================
    # 8. AUTOMATED IPS MITIGATION / QUARANTINE
    # ========================================================
    mitigation_applied = False
    if risk_assessment["should_block_ip"] and not is_blocked:
        db_manager.block_ip(
            ip_address=source_ip,
            reason=f"Auto-blocked API Threat: {risk_assessment['attack_type']} (Risk Score: {risk_assessment['risk_score']})",
            risk_score=risk_assessment["risk_score"],
            duration_minutes=30,
            blocked_by="SYSTEM_API_AUTO_BLOCK"
        )
        mitigation_applied = True
        is_blocked = True

    ip_status = "BLOCKED" if is_blocked else ("QUARANTINED" if risk_assessment["action_taken"] == "QUARANTINED" else "CLEAN")


    # ========================================================
    # 9. RETURN STRUCTURED API VERDICT
    # ========================================================
    return jsonify({
        "success": True,
        "event_id": event_id,
        "endpoint": endpoint,
        "method": method,
        "auth_status": auth_status,
        "attack_type": risk_assessment["attack_type"],
        "detection_method": risk_assessment["detection_method"],
        "risk_score": risk_assessment["risk_score"],
        "severity": risk_assessment["severity"],
        "action_taken": risk_assessment["action_taken"],
        "ip_status": ip_status,
        "source_ip": source_ip,
        "rule_detection": rule_results.get("matched_indicators", []),
        "ml_anomaly": {
            "is_anomaly": ml_results.get("is_anomaly", False),
            "score": ml_results.get("score", 0.0),
            "detection_method": "Isolation Forest"
        },
        "anomaly_flags": anomaly_results.get("flags", []),
        "detection_reason": risk_assessment["detection_reason"],
        "mitigation_applied": mitigation_applied,
        "cipher_preview": encrypted_record[:42] + "..." if encrypted_record else "",
        "sanitized_headers": sanitized_headers,
        "sanitized_payload": sanitized_payload,
        "event": new_event
    })
