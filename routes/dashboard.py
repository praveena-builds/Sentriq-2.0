"""
SENTRIQ 2.0 – Dashboard Metrics & Visualization Aggregator
Provides real-time metrics, Chart.js datasets, and recent incident snapshots.
"""

from flask import Blueprint, jsonify
from database.db import db_manager
from monitoring.collector import collector
from collections import Counter
import datetime


dashboard_bp = Blueprint(
    "dashboard",
    __name__,
    url_prefix="/api/dashboard"
)


@dashboard_bp.route("/stats", methods=["GET"])
def get_dashboard_stats():

    # ============================================================
    # EVENTS
    # ============================================================

    events = db_manager.in_memory_events

    # Most recent events
    recent_events = events[:8]

    # ============================================================
    # ACTIVE BLOCKED IPS
    # ============================================================

    blocked_ips = [
        b for b in db_manager.in_memory_blocked_ips
        if b.get("status") == "ACTIVE"
    ]

    blocked_count = len(blocked_ips)

    # ============================================================
    # HISTORICAL MONITORING METRICS
    # ============================================================

    total_requests = len(events)

    detected_attacks = len([
        e for e in events
        if e.get("attack_type")
        not in (None, "", "None", "Normal Request")
    ])

    critical_events = len([
        e for e in events
        if e.get("severity") == "CRITICAL"
    ])

    high_events = len([
        e for e in events
        if e.get("severity") == "HIGH"
    ])

    # ============================================================
    # CURRENT / LIVE SECURITY POSTURE
    #
    # IMPORTANT:
    # Do NOT use:
    #     critical_events > 0
    #
    # because that is a historical counter.
    #
    # Instead, evaluate the most recent events.
    # ============================================================

    recent_critical = any(
        e.get("severity") == "CRITICAL"
        for e in recent_events
    )

    recent_high = any(
        e.get("severity") == "HIGH"
        for e in recent_events
    )

    recent_medium = any(
        e.get("severity") == "MEDIUM"
        for e in recent_events
    )

    # Check whether the most recent event is benign.
    latest_event = recent_events[0] if recent_events else None

    latest_severity = (
        latest_event.get("severity")
        if latest_event
        else "LOW"
    )

    # ============================================================
    # CURRENT RISK LEVEL
    # ============================================================

    if latest_severity == "CRITICAL":
        current_risk_level = "ELEVATED (CRITICAL)"
        risk_color = "#ef4444"
        system_status = "ACTIVE_MITIGATION"

    elif latest_severity == "HIGH":
        current_risk_level = "MODERATE (HIGH)"
        risk_color = "#f97316"
        system_status = "HEIGHTENED_ALERT"

    elif latest_severity == "MEDIUM":
        current_risk_level = "GUARDED (MEDIUM)"
        risk_color = "#eab308"
        system_status = "MONITORING"

    else:
        current_risk_level = "NORMAL (LOW)"
        risk_color = "#10b981"
        system_status = "NOMINAL_MONITORING"

    # ============================================================
    # ATTACK TYPE DISTRIBUTION
    # ============================================================

    attack_types = [
        e.get("attack_type", "Unknown")
        for e in events
        if e.get("attack_type") != "Normal Request"
    ]

    type_counts = Counter(attack_types)

    attack_distribution = {
        "labels": list(type_counts.keys()),
        "data": list(type_counts.values())
    }

    # ============================================================
    # SEVERITY DISTRIBUTION
    # ============================================================

    severities = [
        e.get("severity", "LOW")
        for e in events
    ]

    sev_counts = Counter(severities)

    severity_distribution = {
        "labels": [
            "LOW",
            "MEDIUM",
            "HIGH",
            "CRITICAL"
        ],
        "data": [
            sev_counts.get("LOW", 0),
            sev_counts.get("MEDIUM", 0),
            sev_counts.get("HIGH", 0),
            sev_counts.get("CRITICAL", 0)
        ]
    }

    # ============================================================
    # REAL-TIME TIMELINE
    # ============================================================

    now = datetime.datetime.now()

    timeline_labels = [
        (
            now - datetime.timedelta(minutes=i * 10)
        ).strftime("%H:%M")
        for i in reversed(range(6))
    ]

    attacks_timeline = {
        "labels": timeline_labels,
        "requests": [
            0, 0, 0, 0, 0, total_requests
        ],
        "attacks": [
            0, 0, 0, 0, 0, detected_attacks
        ]
    }

    # ============================================================
    # SUSPICIOUS IP ACTIVITY
    # ============================================================

    ip_counter = Counter([
        e.get("source_ip")
        for e in events
        if e.get("attack_type") != "Normal Request"
    ])

    suspicious_ips = [
        {
            "ip": ip,
            "incidents": count,
            "blocked": any(
                b.get("ip_address") == ip
                for b in blocked_ips
            )
        }
        for ip, count in ip_counter.most_common(5)
    ]

    # ============================================================
    # RESPONSE
    # ============================================================

    return jsonify({

        "metrics": {

            # Historical metrics
            "total_requests": total_requests,
            "detected_attacks": detected_attacks,
            "blocked_ips_count": blocked_count,
            "critical_events": critical_events,

            # Current live posture
            "current_risk_level": current_risk_level,
            "risk_color": risk_color,
            "system_status": system_status,

            "monitor_enabled": collector.enabled
        },

        "charts": {

            "attack_type_distribution":
                attack_distribution,

            "severity_distribution":
                severity_distribution,

            "attacks_timeline":
                attacks_timeline,

            "suspicious_ips":
                suspicious_ips
        },

        "recent_events":
            recent_events
    })