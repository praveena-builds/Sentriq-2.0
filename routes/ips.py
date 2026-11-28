"""
ZeroAttack – Blocked IP Management Routes
Allows administrators and security analysts to view, quarantine, and unblock source IP addresses.
"""

from flask import Blueprint, request, jsonify, session
from security.authorization import roles_required
from database.db import db_manager
import datetime

ips_bp = Blueprint("ips", __name__, url_prefix="/api/ips")

@ips_bp.route("", methods=["GET"])
def get_blocked_ips():
    return jsonify({
        "total": len(db_manager.in_memory_blocked_ips),
        "blocked_ips": db_manager.in_memory_blocked_ips
    })

@ips_bp.route("/block", methods=["POST"])
@roles_required("ADMIN")
def manually_block_ip():
    data = request.get_json(silent=True) or {}
    ip_address = data.get("ip_address", "").strip()
    reason = data.get("reason", "Manual administrative quarantine").strip()
    duration_minutes = int(data.get("duration_minutes", 60))
    risk_score = int(data.get("risk_score", 85))

    if not ip_address:
        return jsonify({"error": "IP address is required"}), 400

    user = session.get("user", {})
    username = user.get("username", "admin")

    entry = db_manager.block_ip(
        ip_address=ip_address,
        reason=reason,
        risk_score=risk_score,
        duration_minutes=duration_minutes,
        blocked_by=username
    )

    return jsonify({"success": True, "entry": entry}), 201

@ips_bp.route("/<string:ip_address>/unblock", methods=["POST"])
@roles_required("ADMIN")
def unblock_ip(ip_address):
    user = session.get("user", {})
    username = user.get("username", "admin")

    success = db_manager.unblock_ip(ip_address, username=username)
    if not success:
        return jsonify({"error": "IP record not found"}), 404

    entry = next((b for b in db_manager.in_memory_blocked_ips if b["ip_address"] == ip_address), None)
    return jsonify({"success": True, "entry": entry})

