"""
SentriQ 2.0 – Forensic Integrity Monitor Blueprint
Provides endpoints for inspecting the SHA-256 hash chain, running cryptographic verification,
and running tamper-detection sandbox simulations.
"""

from flask import Blueprint, jsonify, session
from security.forensic_chain import forensic_hash_chain
from security.authorization import roles_required

forensics_bp = Blueprint("forensics", __name__, url_prefix="/api/forensics")


@forensics_bp.route("/chain", methods=["GET"])
def get_chain():
    """Returns the forensic hash chain summary and recent blocks."""
    summary = forensic_hash_chain.get_chain_summary()
    return jsonify(summary)


@forensics_bp.route("/verify", methods=["POST"])
@roles_required("ADMIN", "SECURITY ANALYST")
def verify_integrity():
    """Executes a full cryptographic integrity verification of the forensic chain."""
    result = forensic_hash_chain.verify_chain()
    return jsonify({
        "success": True,
        "verification": result
    })


@forensics_bp.route("/tamper-test", methods=["POST"])
@roles_required("ADMIN", "SECURITY ANALYST")
def simulate_tamper():
    """Runs a controlled sandbox simulation of log tampering to verify detection."""
    result = forensic_hash_chain.run_tamper_simulation()
    return jsonify(result)
