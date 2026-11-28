"""
SentriQ 2.0 – ML Drift Monitor Blueprint
Provides endpoints for inspecting feature-by-feature PSI drift, status trends,
and administrator-approved retraining.
"""

from flask import Blueprint, jsonify, session
from ml.drift_detector import model_drift_detector
from security.authorization import roles_required

drift_bp = Blueprint("drift", __name__, url_prefix="/api/drift")


@drift_bp.route("/status", methods=["GET"])
def get_drift_status():
    """Returns current model drift metrics, per-feature PSI, and recommendations."""
    analysis = model_drift_detector.analyze_drift()
    return jsonify({
        "success": True,
        **analysis
    })


@drift_bp.route("/retrain", methods=["POST"])
@roles_required("ADMIN")
def trigger_retraining():
    """Admin-approved retraining execution for the Isolation Forest production model."""
    user = session.get("user", {})
    username = user.get("username", "admin")
    result = model_drift_detector.trigger_retraining(admin_username=username)
    return jsonify(result)
