"""
SentriQ 2.0 – Security Evaluation Lab Blueprint
Provides endpoints for executing detection performance experiments, retrieving comparative metrics,
and exporting evaluation benchmarks as JSON/CSV.
"""

from flask import Blueprint, jsonify, request, Response
from evaluation.evaluation_lab import security_evaluation_lab, EVALUATION_BENCHMARK_CASES

evaluation_bp = Blueprint("evaluation", __name__, url_prefix="/api/evaluation")


@evaluation_bp.route("/datasets", methods=["GET"])
def get_datasets():
    """Lists available ground-truth benchmark evaluation test suites."""
    return jsonify({
        "success": True,
        "datasets": [
            {
                "id": "standard_owasp_benign_v1",
                "name": "Standard OWASP & Benign Baseline Suite",
                "description": "28 curated test samples covering Benign traffic, SQLi, XSS, Path Traversal, Brute Force, and Scanners.",
                "total_cases": len(EVALUATION_BENCHMARK_CASES),
                "benign_cases": len([c for c in EVALUATION_BENCHMARK_CASES if not c["is_attack"]]),
                "attack_cases": len([c for c in EVALUATION_BENCHMARK_CASES if c["is_attack"]])
            }
        ]
    })


@evaluation_bp.route("/run", methods=["POST"])
def run_evaluation():
    """Executes evaluation experiment across Rule-Based, Isolation Forest, and Hybrid engines."""
    data = request.get_json(silent=True) or {}
    dataset_name = data.get("dataset_name", "Standard OWASP & Benign Baseline Suite")
    report = security_evaluation_lab.run_evaluation(dataset_name=dataset_name)
    return jsonify(report)


@evaluation_bp.route("/latest", methods=["GET"])
def get_latest_evaluation():
    """Returns the most recent security evaluation lab results."""
    report = security_evaluation_lab.get_latest_report()
    return jsonify(report)


@evaluation_bp.route("/export", methods=["GET"])
def export_report():
    """Downloads evaluation results as CSV or JSON."""
    format_type = request.args.get("format", "csv").lower()
    if format_type == "json":
        report = security_evaluation_lab.get_latest_report()
        return jsonify(report)

    csv_data = security_evaluation_lab.export_csv()
    return Response(
        csv_data,
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=sentriq_security_evaluation_report.csv"}
    )
