"""
ZeroAttack / SENTRIQ 2.0 – Attacker Intelligence API Routes
Provides endpoints for querying behavioral fingerprint clusters, cross-IP correlations,
campaign timelines, analyst recommendations, and administrative review actions.
"""

from flask import Blueprint, request, jsonify, session
from fingerprinting.correlation_engine import correlation_engine
from security.authorization import roles_required
from database.db import db_manager
import datetime

intelligence_bp = Blueprint(
    "intelligence",
    __name__,
    url_prefix="/api/intelligence"
)


@intelligence_bp.route("/fingerprints", methods=["GET"])
def list_fingerprints():
    """
    Returns list of all behavioral fingerprint clusters.
    Optional filters:
      - ?confidence=HIGH|MEDIUM|LOW
      - ?attack_type=SQL%20Injection
      - ?search=198.51.100.10 or FP-XXXX
      - ?multi_ip_only=true
    """
    confidence_filter = request.args.get("confidence", "").upper()
    attack_type_filter = request.args.get("attack_type", "")
    search_query = request.args.get("search", "").lower()
    multi_ip_only = request.args.get("multi_ip_only", "").lower() in ("true", "1", "yes")

    all_clusters = correlation_engine.get_all_clusters()

    filtered = []
    for c in all_clusters:
        if confidence_filter and c.get("confidence_level") != confidence_filter:
            continue

        if attack_type_filter:
            if not any(attack_type_filter.lower() in cat.lower() for cat in c.get("attack_categories", [])):
                continue

        if multi_ip_only and c.get("correlated_ips_count", 0) < 2:
            continue

        if search_query:
            matches_id = search_query in c.get("fingerprint_id", "").lower()
            matches_ip = any(search_query in ip.lower() for ip in c.get("observed_ips", []))
            matches_cat = any(search_query in cat.lower() for cat in c.get("attack_categories", []))
            if not (matches_id or matches_ip or matches_cat):
                continue

        filtered.append(c)

    return jsonify({
        "success": True,
        "total": len(filtered),
        "total_unfiltered": len(all_clusters),
        "fingerprints": filtered
    })


@intelligence_bp.route("/fingerprints/<string:fp_id>", methods=["GET"])
def get_fingerprint_details(fp_id):
    """Returns granular forensics, timelines, and correlated IPs for a cluster."""
    cluster = correlation_engine.get_cluster(fp_id)
    if not cluster:
        return jsonify({
            "success": False,
            "error": f"Fingerprint cluster '{fp_id}' not found."
        }), 404

    # Correlate with current blocked IP statuses
    observed_ips_details = []
    for ip in cluster.get("observed_ips", []):
        is_blocked = db_manager.is_ip_blocked(ip)
        observed_ips_details.append({
            "ip_address": ip,
            "is_blocked": is_blocked,
            "status": "BLOCKED" if is_blocked else "ACTIVE_TRAFFIC"
        })

    cluster["observed_ips_details"] = observed_ips_details
    return jsonify({
        "success": True,
        "fingerprint": cluster
    })


@intelligence_bp.route("/fingerprints/<string:fp_id>/block-ip", methods=["POST"])
@roles_required("ADMIN")
def block_correlated_ip(fp_id):
    """
    Authorized administrative action: Quarantines a single correlated IP from this cluster.
    Preserves audit logging and does not blind-block the rest of the cluster.
    """
    cluster = correlation_engine.get_cluster(fp_id)
    if not cluster:
        return jsonify({"error": f"Fingerprint cluster '{fp_id}' not found"}), 404

    data = request.get_json(silent=True) or {}
    target_ip = data.get("ip_address", "").strip()
    reason = data.get("reason", f"Analyst Review: Correlated to attacker cluster {fp_id}").strip()
    duration = int(data.get("duration_minutes", 60))

    if not target_ip:
        return jsonify({"error": "Target IP address is required"}), 400

    if target_ip not in cluster.get("observed_ips", []):
        return jsonify({"error": f"IP '{target_ip}' is not associated with cluster '{fp_id}'"}), 400

    user = session.get("user", {})
    username = user.get("username", "admin")

    entry = db_manager.block_ip(
        ip_address=target_ip,
        reason=reason,
        risk_score=cluster.get("aggregate_risk", 85),
        duration_minutes=duration,
        blocked_by=username
    )

    # Append audit trail specifically linking to attacker fingerprint intelligence
    db_manager.in_memory_audit_logs.insert(0, {
        "id": len(db_manager.in_memory_audit_logs) + 1,
        "timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
        "username": username,
        "action": "ATTACKER_FINGERPRINT_MITIGATION",
        "target": target_ip,
        "ip_address": target_ip,
        "details": f"Quarantined IP {target_ip} based on Attacker Fingerprint cluster {fp_id} (Aggregate Risk: {cluster.get('aggregate_risk')})"
    })

    return jsonify({
        "success": True,
        "message": f"IP {target_ip} quarantined successfully based on fingerprint correlation.",
        "entry": entry
    }), 201


@intelligence_bp.route("/fingerprints/<string:fp_id>/block-all", methods=["POST"])
@roles_required("ADMIN")
def block_all_correlated_ips(fp_id):
    """
    Authorized administrative action: Explicitly blocks ALL observed IPs in a high-risk cluster.
    Requires ADMIN confirmation and records full forensic audit log.
    """
    cluster = correlation_engine.get_cluster(fp_id)
    if not cluster:
        return jsonify({"error": f"Fingerprint cluster '{fp_id}' not found"}), 404

    data = request.get_json(silent=True) or {}
    reason = data.get("reason", f"Campaign Mitigation: Complete quarantine of cluster {fp_id}").strip()
    duration = int(data.get("duration_minutes", 60))

    user = session.get("user", {})
    username = user.get("username", "admin")

    blocked_entries = []
    for ip in cluster.get("observed_ips", []):
        entry = db_manager.block_ip(
            ip_address=ip,
            reason=reason,
            risk_score=cluster.get("aggregate_risk", 90),
            duration_minutes=duration,
            blocked_by=username
        )
        blocked_entries.append(entry)

    db_manager.in_memory_audit_logs.insert(0, {
        "id": len(db_manager.in_memory_audit_logs) + 1,
        "timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
        "username": username,
        "action": "CAMPAIGN_FULL_QUARANTINE",
        "target": fp_id,
        "ip_address": "MULTIPLE",
        "details": f"Quarantined {len(blocked_entries)} IPs belonging to cluster {fp_id}"
    })

    return jsonify({
        "success": True,
        "message": f"Successfully quarantined {len(blocked_entries)} correlated IP addresses.",
        "blocked_ips": blocked_entries
    }), 201


@intelligence_bp.route("/stats", methods=["GET"])
def get_intelligence_stats():
    """Provides high-level intelligence metrics for dashboard cards and charts."""
    clusters = correlation_engine.get_all_clusters()
    total_clusters = len(clusters)
    multi_ip_clusters = len([c for c in clusters if c.get("correlated_ips_count", 0) > 1])
    high_confidence = len([c for c in clusters if c.get("confidence_level") == "HIGH"])
    medium_confidence = len([c for c in clusters if c.get("confidence_level") == "MEDIUM"])
    recommended_reviews = len([c for c in clusters if c.get("recommend_review")])

    all_scores = [c.get("similarity_score", 0) for c in clusters]
    avg_similarity = round(sum(all_scores) / total_clusters, 1) if total_clusters > 0 else 0.0

    return jsonify({
        "success": True,
        "metrics": {
            "total_fingerprints": total_clusters,
            "multi_ip_campaigns": multi_ip_clusters,
            "high_confidence_clusters": high_confidence,
            "medium_confidence_clusters": medium_confidence,
            "pending_analyst_reviews": recommended_reviews,
            "average_similarity_pct": avg_similarity
        }
    })


@intelligence_bp.route("/correlate", methods=["POST"])
def on_demand_correlation_test():
    """
    On-demand analysis endpoint for testing cross-IP behavioral correlation
    without modifying live events or injecting fake records.
    """
    data = request.get_json(silent=True) or {}
    source_ip = data.get("source_ip", request.remote_addr or "127.0.0.1")
    url = data.get("url", "/")
    method = data.get("method", "GET").upper()
    user_agent = data.get("user_agent", "")
    parameters = data.get("parameters", "")
    headers = data.get("headers", {})
    body = data.get("body", "")

    from detection.rule_engine import RuleEngine
    from detection.anomaly_detector import AnomalyDetector
    from detection.risk_scoring import RiskScorer

    re_engine = RuleEngine()
    an_detector = AnomalyDetector()
    r_scorer = RiskScorer()

    rule_res = re_engine.inspect_request({
        "url": url,
        "method": method,
        "parameters": parameters,
        "user_agent": user_agent,
        "headers": headers,
        "body": body
    })

    an_res = an_detector.analyze_behavior({
        "source_ip": source_ip,
        "url": url,
        "user_agent": user_agent,
        "parameters": parameters,
        "method": method
    })

    risk_res = r_scorer.calculate_risk(rule_res, an_res)

    req_ctx = {
        "source_ip": source_ip,
        "method": method,
        "url": url,
        "parameters": parameters,
        "user_agent": user_agent,
        "headers": headers,
        "body": body
    }

    correlation_result = correlation_engine.correlate_request(
        request_context=req_ctx,
        detection_result={
            "attack_type": risk_res["attack_type"],
            "severity": risk_res["severity"],
            "risk_score": risk_res["risk_score"],
            "matched_indicators": rule_res.get("matched_indicators", [])
        },
        event_id=len(db_manager.in_memory_events) + 1
    )

    return jsonify({
        "success": True,
        "correlation": correlation_result,
        "risk_assessment": risk_res
    })
