"""
SentriQ 2.0 – ML-to-Rule Distillation API Blueprint
===================================================
Provides REST API endpoints for candidate rule extraction, validation benchmarking,
administrator approval workflows, and distilled rule deactivation.

RBAC:
- Analysts & Administrators can view candidates, status, and run validation.
- Only Administrators can generate, approve, reject, or deactivate rules.
"""

from flask import Blueprint, request, jsonify, session
import datetime
from security.authorization import roles_required, get_current_user
from database.db import db_manager
from detection.ml_rule_distillation import ml_distillation_engine
from routes.events import rule_engine

distillation_bp = Blueprint("distillation", __name__, url_prefix="/api/distillation")


def _record_audit_log(action: str, target: str, details: str, username: str = None):
    """Appends an immutable audit log entry for SecOps tracking."""
    if not username:
        user = session.get("user", {})
        username = user.get("username", "secops_admin")

    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    entry = {
        "id": len(db_manager.in_memory_audit_logs) + 1,
        "timestamp": now,
        "username": username,
        "action": action,
        "target": target,
        "ip_address": request.remote_addr or "127.0.0.1",
        "details": details
    }
    db_manager.in_memory_audit_logs.insert(0, entry)


@distillation_bp.route("/status", methods=["GET"])
def get_distillation_status():
    """
    Returns engine state, candidate counts, surrogate tree stats,
    and category support matrix.
    Accessible to all authenticated SOC roles (Analyst, Admin, Viewer).
    """
    try:
        status_data = ml_distillation_engine.get_status()
        return jsonify({
            "success": True,
            "status": status_data
        }), 200
    except Exception as e:
        return jsonify({
            "success": False,
            "error": f"Failed to retrieve distillation status: {str(e)}"
        }), 500


@distillation_bp.route("/candidates", methods=["GET"])
def get_candidates():
    """
    Returns candidate distilled rules with their conditions, validation metrics,
    and approval state. Accessible to Analysts and Admins.
    """
    try:
        category_filter = request.args.get("category")
        status_filter = request.args.get("status")

        rules = list(ml_distillation_engine.candidate_rules)

        if category_filter:
            rules = [r for r in rules if r.get("attack_type") == category_filter]
        if status_filter:
            rules = [r for r in rules if r.get("status") == status_filter]

        return jsonify({
            "success": True,
            "total": len(rules),
            "candidates": rules
        }), 200
    except Exception as e:
        return jsonify({
            "success": False,
            "error": f"Failed to fetch candidates: {str(e)}"
        }), 500


@distillation_bp.route("/generate", methods=["POST"])
@roles_required("ADMIN")
def generate_candidates():
    """
    Triggers surrogate Decision Tree distillation over ML anomaly vectors
    and recent suspicious traffic to produce new candidate rules.
    Restricted to ADMINISTRATOR role.
    """
    try:
        # Pull recent events from in-memory event store
        recent_events = getattr(db_manager, "in_memory_events", [])

        new_candidates = ml_distillation_engine.generate_candidate_rules(recent_events=recent_events)

        user = session.get("user", {})
        username = user.get("username", "secops_admin")
        _record_audit_log(
            action="DISTILLATION_GENERATE",
            target="ML_SURROGATE_TREE",
            details=f"Generated {len(new_candidates)} new candidate security rules",
            username=username
        )

        return jsonify({
            "success": True,
            "message": f"Successfully generated {len(new_candidates)} candidate rules from ML anomaly patterns.",
            "generated_count": len(new_candidates),
            "new_candidates": new_candidates,
            "total_candidates": len(ml_distillation_engine.candidate_rules)
        }), 200
    except Exception as e:
        return jsonify({
            "success": False,
            "error": f"Rule distillation generation failed: {str(e)}"
        }), 500


@distillation_bp.route("/validate", methods=["POST"])
@roles_required("ADMIN", "SECURITY ANALYST")
def validate_rules():
    """
    Validates one or all candidate rules against labelled benchmark traffic.
    Calculates Precision, Recall, False-Positive Rate, Accuracy, and ML Fidelity.
    Accessible to Administrators and Security Analysts.
    """
    try:
        data = request.get_json(silent=True) or {}
        candidate_id = data.get("candidate_id")

        results = []
        if candidate_id:
            metrics = ml_distillation_engine.validate_candidate_rule(candidate_id)
            results.append({"candidate_id": candidate_id, "metrics": metrics})
        else:
            # Validate all candidate rules that are pending or unvalidated
            for cand in list(ml_distillation_engine.candidate_rules):
                try:
                    metrics = ml_distillation_engine.validate_candidate_rule(cand["id"])
                    results.append({"candidate_id": cand["id"], "metrics": metrics})
                except Exception as inner_err:
                    results.append({"candidate_id": cand["id"], "error": str(inner_err)})

        user = session.get("user", {})
        username = user.get("username", "secops_analyst")
        _record_audit_log(
            action="DISTILLATION_VALIDATE",
            target=candidate_id or "ALL_CANDIDATES",
            details=f"Validated {len(results)} candidate rules against ground truth datasets",
            username=username
        )

        return jsonify({
            "success": True,
            "message": f"Successfully validated {len(results)} candidate rules.",
            "results": results
        }), 200
    except ValueError as ve:
        return jsonify({"success": False, "error": str(ve)}), 404
    except Exception as e:
        return jsonify({"success": False, "error": f"Validation failed: {str(e)}"}), 500


@distillation_bp.route("/approve", methods=["POST"])
@roles_required("ADMIN")
def approve_rule():
    """
    Administrator approves a validated candidate rule and optionally activates it
    in the live RuleEngine. Never permits auto-activation without admin consent.
    Restricted to ADMINISTRATOR role.
    """
    try:
        data = request.get_json(silent=True) or {}
        candidate_id = data.get("candidate_id")
        activate = bool(data.get("activate", False))

        if not candidate_id:
            return jsonify({"success": False, "error": "candidate_id is required"}), 400

        user = session.get("user", {})
        admin_username = user.get("username", "secops_admin")

        approved_rule = ml_distillation_engine.approve_rule(
            candidate_id=candidate_id,
            admin_username=admin_username,
            activate=activate
        )

        # If activated, register with the live RuleEngine
        if activate:
            rule_engine.register_distilled_rule(approved_rule)

        _record_audit_log(
            action="DISTILLATION_APPROVE",
            target=candidate_id,
            details=f"Approved rule '{approved_rule['name']}' (Active: {activate})",
            username=admin_username
        )

        return jsonify({
            "success": True,
            "message": f"Rule '{candidate_id}' successfully approved by administrator.",
            "rule": approved_rule
        }), 200
    except ValueError as ve:
        return jsonify({"success": False, "error": str(ve)}), 400
    except Exception as e:
        return jsonify({"success": False, "error": f"Approval failed: {str(e)}"}), 500


@distillation_bp.route("/reject", methods=["POST"])
@roles_required("ADMIN")
def reject_rule():
    """
    Administrator rejects a candidate rule with an explicit reason.
    Restricted to ADMINISTRATOR role.
    """
    try:
        data = request.get_json(silent=True) or {}
        candidate_id = data.get("candidate_id")
        reason = data.get("reason", "Rejected after SecOps administrator review.")

        if not candidate_id:
            return jsonify({"success": False, "error": "candidate_id is required"}), 400

        user = session.get("user", {})
        admin_username = user.get("username", "secops_admin")

        rejected_rule = ml_distillation_engine.reject_rule(
            candidate_id=candidate_id,
            admin_username=admin_username,
            reason=reason
        )

        # Ensure deactivation in live RuleEngine
        rule_engine.deactivate_distilled_rule(candidate_id)

        _record_audit_log(
            action="DISTILLATION_REJECT",
            target=candidate_id,
            details=f"Rejected rule '{candidate_id}'. Reason: {reason}",
            username=admin_username
        )

        return jsonify({
            "success": True,
            "message": f"Rule '{candidate_id}' was rejected.",
            "rule": rejected_rule
        }), 200
    except ValueError as ve:
        return jsonify({"success": False, "error": str(ve)}), 404
    except Exception as e:
        return jsonify({"success": False, "error": f"Rejection failed: {str(e)}"}), 500


@distillation_bp.route("/deactivate", methods=["POST"])
@roles_required("ADMIN")
def deactivate_rule():
    """
    Deactivates or rolls back an active distilled rule from the detection engine.
    Restricted to ADMINISTRATOR role.
    """
    try:
        data = request.get_json(silent=True) or {}
        rule_id = data.get("rule_id") or data.get("candidate_id")

        if not rule_id:
            return jsonify({"success": False, "error": "rule_id is required"}), 400

        deactivated_rule = ml_distillation_engine.deactivate_rule(rule_id)
        rule_engine.deactivate_distilled_rule(rule_id)

        user = session.get("user", {})
        admin_username = user.get("username", "secops_admin")
        _record_audit_log(
            action="DISTILLATION_DEACTIVATE",
            target=rule_id,
            details=f"Deactivated rule '{rule_id}' from active inspection",
            username=admin_username
        )

        return jsonify({
            "success": True,
            "message": f"Rule '{rule_id}' successfully deactivated and rolled back.",
            "rule": deactivated_rule
        }), 200
    except ValueError as ve:
        return jsonify({"success": False, "error": str(ve)}), 404
    except Exception as e:
        return jsonify({"success": False, "error": f"Deactivation failed: {str(e)}"}), 500
