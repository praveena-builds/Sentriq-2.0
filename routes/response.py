"""
SentriQ 2.0 – Adaptive Threat Response Blueprint
Provides endpoints for monitoring, configuring, reviewing, and releasing
adaptive threat response actions.
"""

from flask import Blueprint, request, jsonify, session
from detection.adaptive_response import adaptive_response_engine
from security.authorization import roles_required

response_bp = Blueprint("response", __name__, url_prefix="/api/response")


@response_bp.route("/actions", methods=["GET"])
def get_action_history():
    """Returns recent adaptive threat response actions."""
    limit = int(request.args.get("limit", 50))
    actions = adaptive_response_engine.get_action_history(limit)
    return jsonify({
        "success": True,
        "total": len(actions),
        "actions": actions
    })


@response_bp.route("/policies", methods=["GET"])
def get_policies():
    """Returns current adaptive threat response thresholds and policies."""
    policies = adaptive_response_engine.get_policies()
    return jsonify({
        "success": True,
        "policies": policies
    })


@response_bp.route("/policies", methods=["PUT", "POST"])
@roles_required("ADMIN")
def update_policies():
    """Updates adaptive threat response thresholds."""
    data = request.get_json(silent=True) or {}
    user = session.get("user", {})
    username = user.get("username", "admin")
    result = adaptive_response_engine.update_policies(data, updated_by=username)
    return jsonify(result)


@response_bp.route("/review", methods=["POST"])
@roles_required("ADMIN", "SECURITY ANALYST")
def review_incident():
    """Allows an authorized analyst to review a response action."""
    data = request.get_json(silent=True) or {}
    action_id = data.get("action_id")
    disposition = data.get("disposition", "CONFIRMED_MALICIOUS")
    notes = data.get("notes", "")

    if not action_id:
        return jsonify({"error": "action_id is required"}), 400

    user = session.get("user", {})
    username = user.get("username", "analyst")

    result = adaptive_response_engine.review_incident(
        action_id=int(action_id),
        analyst_username=username,
        disposition=disposition,
        notes=notes
    )

    if not result.get("success"):
        return jsonify(result), 404

    return jsonify(result)


@response_bp.route("/release", methods=["POST"])
@roles_required("ADMIN")
def release_quarantined_ip():
    """Allows an administrator to release a quarantined host."""
    data = request.get_json(silent=True) or {}
    ip_address = data.get("ip_address", "").strip()
    reason = data.get("reason", "Manual administrator pardon and quarantine release").strip()

    if not ip_address:
        return jsonify({"error": "ip_address is required"}), 400

    user = session.get("user", {})
    username = user.get("username", "admin")

    result = adaptive_response_engine.release_quarantined_ip(
        ip_address=ip_address,
        admin_username=username,
        reason=reason
    )

    if not result.get("success"):
        return jsonify(result), 404

    return jsonify(result)
