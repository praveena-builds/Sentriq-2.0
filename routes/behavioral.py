"""
SentriQ 2.0 – Behavioural Analytics Blueprint
Provides endpoints for retrieving behavioral baselines, diurnal comparison curves,
and triggering administrative recalibration.
"""

from flask import Blueprint, jsonify, session
from detection.behavioral_baseline import behavioral_baseline_learner
from security.authorization import roles_required

behavioral_bp = Blueprint("behavioral", __name__, url_prefix="/api/behavioral")


@behavioral_bp.route("/baseline", methods=["GET"])
def get_baseline():
    """Returns the learned baseline profile, deviation metrics, and diurnal curves."""
    profile = behavioral_baseline_learner.get_baseline_profile()
    return jsonify(profile)


@behavioral_bp.route("/recalibrate", methods=["POST"])
@roles_required("ADMIN")
def recalibrate_baseline():
    """Triggers recalibration of normal traffic baseline using recent operations data."""
    user = session.get("user", {})
    username = user.get("username", "admin")
    result = behavioral_baseline_learner.recalibrate(updated_by=username)
    return jsonify(result)
