"""
SentriQ 2.0 – Explainable AI (XAI) Blueprint
Provides endpoints for SHAP value computation, feature importance breakdown,
and natural language explanation of HTTP security evaluations.
"""

from flask import Blueprint, request, jsonify
from ml.xai_explainer import XAIExplainer, FEATURE_METADATA
from ml.feature_extractor import extract_features
from routes.events import ml_anomaly_model, rule_engine, anomaly_detector, risk_scorer

xai_bp = Blueprint("xai", __name__, url_prefix="/api/xai")
xai_explainer = XAIExplainer(ml_anomaly_model)


@xai_bp.route("/features", methods=["GET"])
def get_features_metadata():
    """Returns metadata for all 15 features analyzed by the XAI module."""
    return jsonify({
        "total_features": len(FEATURE_METADATA),
        "features": FEATURE_METADATA
    })


@xai_bp.route("/explain", methods=["POST"])
def explain_request():
    """
    Computes an XAI explanation for an arbitrary or simulated HTTP request.
    Extracts features, runs rule and ML inspection, computes SHAP values,
    and returns feature attributions with narrative explanation.
    """
    data = request.get_json(silent=True) or {}

    url = data.get("url", "/")
    method = data.get("method", "GET").upper()
    parameters = data.get("parameters", "")
    user_agent = data.get("user_agent", request.headers.get("User-Agent", "Mozilla/5.0"))
    headers = data.get("headers", {})
    body = data.get("body", "")
    source_ip = data.get("source_ip", request.remote_addr or "127.0.0.1")
    frequency = data.get("frequency", 1)
    status_code = data.get("status_code", 200)
    response_size = data.get("response_size", len(body))

    # 1. Rule Engine
    rule_results = rule_engine.inspect_request({
        "url": url,
        "method": method,
        "parameters": parameters,
        "user_agent": user_agent,
        "headers": headers,
        "body": body
    })

    # 2. Anomaly Detector
    anomaly_results = anomaly_detector.analyze_behavior({
        "source_ip": source_ip,
        "url": url,
        "user_agent": user_agent,
        "parameters": parameters,
        "method": method,
        "frequency": frequency
    })

    # 3. ML Feature Extraction & Isolation Forest
    ml_event = {
        "url": url,
        "method": method,
        "user_agent": user_agent,
        "headers": headers,
        "status": status_code,
        "response_size": response_size
    }
    ml_features = extract_features(ml_event)
    ml_result = ml_anomaly_model.predict(ml_features)

    # 4. Composite Risk Scoring
    risk_assessment = risk_scorer.calculate_risk(
        rule_results,
        anomaly_results,
        ml_result=ml_result,
        is_ip_previously_flagged=False
    )

    # 5. XAI SHAP Explanation
    explanation = xai_explainer.explain(
        features=ml_features,
        rule_results=rule_results,
        risk_assessment=risk_assessment,
        ml_result=ml_result
    )

    return jsonify({
        "success": True,
        "explanation": explanation,
        "rule_results": rule_results,
        "anomaly_results": anomaly_results,
        "ml_result": ml_result,
        "risk_assessment": risk_assessment
    })
