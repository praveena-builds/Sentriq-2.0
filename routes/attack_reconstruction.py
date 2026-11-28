"""
SENTRIQ 2.0 – Graph-Based Multi-Stage Attack Reconstruction API Routes
Provides REST endpoints for retrieving reconstructed multi-stage attack campaigns,
attack graph topology, event timelines, and summary metrics with role-based access control.
"""

from copy import deepcopy
from typing import Any, Dict, List
from flask import Blueprint, jsonify, request, session
from database.db import db_manager
from graph_attack_reconstruction import reconstruction_engine
from security.authorization import roles_required

attack_reconstruction_bp = Blueprint(
    "attack_reconstruction",
    __name__,
    url_prefix="/api/attack-reconstruction"
)


def _mask_ip(ip: str) -> str:
    """Masks IPv4 address octets for sensitive telemetry redaction."""
    if not ip or ip == "N/A":
        return ip
    parts = ip.split(".")
    if len(parts) == 4:
        return f"{parts[0]}.{parts[1]}.***.***"
    return "xxx.xxx.***.***"


def _sanitize_for_viewer(data: Any) -> Any:
    """Recursively redacts IP addresses and sensitive indicators for VIEWER role."""
    if isinstance(data, dict):
        sanitized = {}
        for k, v in data.items():
            if k in ("source_ip", "source_ips", "involved_ips"):
                if isinstance(v, list):
                    sanitized[k] = [_mask_ip(item) for item in v]
                elif isinstance(v, str):
                    sanitized[k] = _mask_ip(v)
                else:
                    sanitized[k] = v
            elif k == "id" and isinstance(v, str) and v.startswith("ip_"):
                raw_ip = v[3:]
                sanitized[k] = f"ip_{_mask_ip(raw_ip)}"
            elif k == "label" and isinstance(v, str) and v.count(".") == 3 and not v.startswith("/"):
                sanitized[k] = _mask_ip(v)
            else:
                sanitized[k] = _sanitize_for_viewer(v)
        return sanitized
    elif isinstance(data, list):
        return [_sanitize_for_viewer(item) for item in data]
    return data


def _get_events_source() -> list:
    """Retrieves security events from the database manager."""
    events = list(db_manager.in_memory_events)
    if not events:
        # Fallback to realistic demonstration events for immediate inspection
        events = [
            {
                "id": 1,
                "source_ip": "198.51.100.42",
                "request_method": "GET",
                "request_url": "/api/users?search=test' UNION SELECT username, password FROM users --",
                "attack_type": "SQL Injection",
                "risk_score": 92,
                "severity": "CRITICAL",
                "timestamp": "2026-11-17 10:15:00",
                "action_taken": "BLOCKED",
                "detection_reason": "SQL UNION SELECT data extraction attempt",
                "fingerprint_id": "FP-9A8B7C6D",
                "matched_indicators": [{"label": "SQLi: UNION SELECT Extraction", "matched_text": "UNION SELECT", "weight": 90}]
            },
            {
                "id": 2,
                "source_ip": "198.51.100.42",
                "request_method": "GET",
                "request_url": "/api/admin/roles?is_admin=1",
                "attack_type": "Parameter Tampering",
                "risk_score": 75,
                "severity": "HIGH",
                "timestamp": "2026-11-17 10:16:30",
                "action_taken": "FLAGGED",
                "detection_reason": "Administrative role override tampering attempt",
                "fingerprint_id": "FP-9A8B7C6D",
                "matched_indicators": [{"label": "Tampering: Administrative Role Override", "matched_text": "is_admin=1", "weight": 65}]
            },
            {
                "id": 3,
                "source_ip": "203.0.113.89",
                "request_method": "POST",
                "request_url": "/login",
                "attack_type": "Brute Force",
                "risk_score": 88,
                "severity": "CRITICAL",
                "timestamp": "2026-11-17 10:20:00",
                "action_taken": "BLOCKED",
                "detection_reason": "Brute-force credential stuffing burst (34 attempts/min)",
                "fingerprint_id": "FP-4E3D2C1B",
                "matched_indicators": [{"label": "Brute-Force Credential Stuffing", "matched_text": "BURST_BURST", "weight": 85}]
            },
            {
                "id": 4,
                "source_ip": "198.51.100.42",
                "request_method": "GET",
                "request_url": "/download?file=../../../../etc/passwd",
                "attack_type": "Parameter Tampering",
                "risk_score": 85,
                "severity": "CRITICAL",
                "timestamp": "2026-11-17 10:25:00",
                "action_taken": "BLOCKED",
                "detection_reason": "Directory traversal payload targeting /etc/passwd",
                "fingerprint_id": "FP-9A8B7C6D",
                "matched_indicators": [{"label": "Tampering: Directory Traversal Path Token", "matched_text": "../", "weight": 80}]
            }
        ]
    return events


@attack_reconstruction_bp.route("/campaigns", methods=["GET"])
@roles_required("ADMIN", "SECURITY ANALYST", "VIEWER")
def get_campaigns():
    """Returns reconstructed multi-stage attack campaigns with RBAC and VIEWER redaction."""
    severity = request.args.get("severity", "ALL")
    min_confidence = float(request.args.get("min_confidence", 0.35))
    campaign_filter = request.args.get("campaign", None)

    events = _get_events_source()
    result = reconstruction_engine.reconstruct(
        raw_events=events,
        severity_filter=severity,
        min_confidence=min_confidence,
        campaign_filter=campaign_filter
    )
    resp = {
        "success": True,
        "total": len(result["campaigns"]),
        "campaigns": result["campaigns"]
    }
    if session.get("user", {}).get("role") == "VIEWER":
        resp = _sanitize_for_viewer(resp)
    return jsonify(resp)


@attack_reconstruction_bp.route("/graph", methods=["GET"])
@roles_required("ADMIN", "SECURITY ANALYST", "VIEWER")
def get_attack_graph():
    """Returns heterogeneous attack graph nodes and edges with explainable confidence and RBAC."""
    severity = request.args.get("severity", "ALL")
    min_confidence = float(request.args.get("min_confidence", 0.35))
    campaign_filter = request.args.get("campaign", None)

    events = _get_events_source()
    result = reconstruction_engine.reconstruct(
        raw_events=events,
        severity_filter=severity,
        min_confidence=min_confidence,
        campaign_filter=campaign_filter
    )
    resp = {
        "success": True,
        "graph": result["graph"],
        "summary": result["summary"]
    }
    if session.get("user", {}).get("role") == "VIEWER":
        resp = _sanitize_for_viewer(resp)
    return jsonify(resp)


@attack_reconstruction_bp.route("/timeline", methods=["GET"])
@roles_required("ADMIN", "SECURITY ANALYST", "VIEWER")
def get_timeline():
    """Returns chronological multi-stage attack timeline with RBAC."""
    severity = request.args.get("severity", "ALL")
    campaign_filter = request.args.get("campaign", None)

    events = _get_events_source()
    result = reconstruction_engine.reconstruct(
        raw_events=events,
        severity_filter=severity,
        campaign_filter=campaign_filter
    )
    resp = {
        "success": True,
        "total": len(result["timeline"]),
        "timeline": result["timeline"]
    }
    if session.get("user", {}).get("role") == "VIEWER":
        resp = _sanitize_for_viewer(resp)
    return jsonify(resp)


@attack_reconstruction_bp.route("/events", methods=["GET"])
@roles_required("ADMIN", "SECURITY ANALYST", "VIEWER")
def get_events():
    """Returns normalized events with stage classifications and confidence metrics with RBAC."""
    severity = request.args.get("severity", "ALL")

    events = _get_events_source()
    result = reconstruction_engine.reconstruct(
        raw_events=events,
        severity_filter=severity
    )
    resp = {
        "success": True,
        "total": len(result["events"]),
        "events": result["events"]
    }
    if session.get("user", {}).get("role") == "VIEWER":
        resp = _sanitize_for_viewer(resp)
    return jsonify(resp)


@attack_reconstruction_bp.route("/summary", methods=["GET"])
def get_summary():
    """Returns overall non-sensitive attack reconstruction summary metrics (publicly viewable)."""
    events = _get_events_source()
    result = reconstruction_engine.reconstruct(raw_events=events)
    return jsonify({
        "success": True,
        "summary": result["summary"]
    })


@attack_reconstruction_bp.route("/reconstruct", methods=["POST"])
@roles_required("ADMIN", "SECURITY ANALYST")
def reconstruct_custom():
    """Dynamic attack reconstruction on submitted event batch (ADMIN/SECURITY ANALYST only)."""
    data = request.get_json(silent=True) or {}
    raw_events = data.get("events")
    if not raw_events:
        raw_events = _get_events_source()

    severity = data.get("severity", "ALL")
    min_confidence = float(data.get("min_confidence", 0.35))

    result = reconstruction_engine.reconstruct(
        raw_events=raw_events,
        severity_filter=severity,
        min_confidence=min_confidence
    )
    return jsonify(result)
