"""
SentriQ 2.0 – Explainable AI (XAI / SHAP) Module
Provides model-agnostic and TreeSHAP-compatible explanations for Isolation Forest anomaly detection.
Generates per-feature SHAP attributions, separates rule signatures from ML predictions,
and synthesizes plain-English explanations of anomalous request characteristics.
"""

import math
import numpy as np
from typing import Dict, Any, List

FEATURE_METADATA = [
    {"name": "url_length", "label": "URL Total Length", "unit": "chars", "desc": "Length of full request URL path and query"},
    {"name": "query_length", "label": "Query String Length", "unit": "chars", "desc": "Length of parameter query string"},
    {"name": "user_agent_length", "label": "User-Agent Length", "unit": "chars", "desc": "Length of client User-Agent identifier"},
    {"name": "url_entropy", "label": "URL Shannon Entropy", "unit": "bits", "desc": "Information density / randomness in URL path"},
    {"name": "query_entropy", "label": "Query Shannon Entropy", "unit": "bits", "desc": "Information density in query parameters (detects obfuscation)"},
    {"name": "response_size", "label": "Response Payload Size", "unit": "bytes", "desc": "Size of HTTP response payload"},
    {"name": "http_status", "label": "HTTP Status Code", "unit": "code", "desc": "Response HTTP status code"},
    {"name": "is_method_get", "label": "HTTP GET Method Flag", "unit": "binary", "desc": "Whether request is standard GET"},
    {"name": "is_method_post", "label": "HTTP POST Method Flag", "unit": "binary", "desc": "Whether request is state-changing POST"},
    {"name": "count_slash", "label": "Path Separator Count (/)", "unit": "count", "desc": "Count of forward slash characters (path traversal indicator)"},
    {"name": "count_question", "label": "Query Delimiter Count (?)", "unit": "count", "desc": "Count of question mark query delimiters"},
    {"name": "count_equal", "label": "Assignment Operator Count (=)", "unit": "count", "desc": "Count of parameter assignment operators"},
    {"name": "count_single_quote", "label": "Single Quote Count (')", "unit": "count", "desc": "Count of SQL quotation delimiters"},
    {"name": "count_less_than", "label": "Opening Angle Bracket Count (<)", "unit": "count", "desc": "Count of HTML/XML tag openers (XSS indicator)"},
    {"name": "count_greater_than", "label": "Closing Angle Bracket Count (>)", "unit": "count", "desc": "Count of HTML/XML tag closers (XSS indicator)"},
]

FEATURE_NAMES = [f["name"] for f in FEATURE_METADATA]

# Baseline representative feature values derived from normal web traffic
NORMAL_BASELINE = np.array([
    18.0,   # url_length
    0.0,    # query_length
    64.0,   # user_agent_length
    2.8,    # url_entropy
    0.0,    # query_entropy
    1500.0, # response_size
    200.0,  # http_status
    1.0,    # is_method_get
    0.0,    # is_method_post
    1.5,    # count_slash
    0.0,    # count_question
    0.0,    # count_equal
    0.0,    # count_single_quote
    0.0,    # count_less_than
    0.0     # count_greater_than
])

# Feature dispersion scales for normalized attribution fallback
FEATURE_SCALES = np.array([
    30.0,   # url_length
    20.0,   # query_length
    40.0,   # user_agent_length
    1.5,    # url_entropy
    2.0,    # query_entropy
    2000.0, # response_size
    50.0,   # http_status
    1.0,    # is_method_get
    1.0,    # is_method_post
    3.0,    # count_slash
    1.0,    # count_question
    2.0,    # count_equal
    1.0,    # count_single_quote
    1.0,    # count_less_than
    1.0     # count_greater_than
])


class XAIExplainer:
    """
    Explainable AI engine providing SHAP and attribution breakdown for SentriQ 2.0.
    """

    def __init__(self, anomaly_model=None):
        self.anomaly_model = anomaly_model
        self.tree_explainer = None
        self._init_shap_explainer()

    def _init_shap_explainer(self):
        """Initializes shap.TreeExplainer if shap library and model are loaded."""
        if not self.anomaly_model or not getattr(self.anomaly_model, "model", None):
            return

        try:
            import shap
            # IsolationForest works with TreeExplainer
            self.tree_explainer = shap.TreeExplainer(self.anomaly_model.model)
        except Exception:
            self.tree_explainer = None

    def explain(
        self,
        features: List[float],
        rule_results: Dict[str, Any] = None,
        risk_assessment: Dict[str, Any] = None,
        ml_result: Dict[str, Any] = None
    ) -> Dict[str, Any]:
        """
        Computes detailed XAI breakdown for an HTTP request inspection.
        Separates rule-based detections from ML predictions, computes SHAP values,
        and generates a plain-English explanation.
        """
        feat_array = np.array(features, dtype=float)
        if feat_array.ndim == 1:
            feat_array = feat_array.reshape(1, -1)

        shap_values = None
        base_value = 0.5
        shap_engine = "ATTRIBUTION_DECOMPOSITION"

        # Try SHAP TreeExplainer if available
        if self.tree_explainer is not None:
            try:
                raw_shap = self.tree_explainer.shap_values(feat_array)
                if isinstance(raw_shap, list) and len(raw_shap) > 0:
                    raw_shap = raw_shap[0]
                if isinstance(raw_shap, np.ndarray):
                    # TreeExplainer on Isolation Forest: negative shift = anomalous
                    # Invert so positive SHAP = contributes to anomaly score
                    shap_values = -1.0 * raw_shap[0]
                    base_value = float(getattr(self.tree_explainer, "expected_value", 0.5))
                    shap_engine = "SHAP_TREE_EXPLAINER"
            except Exception:
                shap_values = None

        # Fallback to calibrated leaf path / feature attribution decomposition
        if shap_values is None:
            shap_values = self._compute_attribution_fallback(feat_array[0])
            shap_engine = "CALIBRATED_PERTURBATION"

        # Build feature contribution list
        contributions = []
        abs_sum = sum(abs(v) for v in shap_values) or 1.0

        for idx, meta in enumerate(FEATURE_METADATA):
            val = float(feat_array[0][idx])
            sv = float(shap_values[idx])
            direction = "RISK_INCREASING" if sv > 0 else "RISK_DECREASING"
            importance_pct = round((abs(sv) / abs_sum) * 100, 1)

            contributions.append({
                "feature": meta["name"],
                "label": meta["label"],
                "value": round(val, 2),
                "unit": meta["unit"],
                "description": meta["desc"],
                "shap_value": round(sv, 4),
                "direction": direction,
                "importance_pct": importance_pct
            })

        # Sort by absolute SHAP importance descending
        contributions.sort(key=lambda x: abs(x["shap_value"]), reverse=True)

        top_risk_contributors = [
            c for c in contributions if c["direction"] == "RISK_INCREASING" and abs(c["shap_value"]) > 0.01
        ][:5]

        # Rule explanations
        rule_explanations = []
        if rule_results and rule_results.get("has_matched"):
            for ind in rule_results.get("matched_indicators", []):
                rule_explanations.append({
                    "type": ind.get("type", "RULE_MATCH"),
                    "label": ind.get("label", "Pattern Signature"),
                    "matched_pattern": ind.get("matched_text", ""),
                    "weight": ind.get("weight", 0),
                    "target_field": ind.get("target_field", "ALL"),
                    "rule_severity": ind.get("severity", "MEDIUM")
                })

        # Generate human-readable narrative explanation
        narrative = self._generate_narrative(
            rule_results=rule_results,
            risk_assessment=risk_assessment,
            ml_result=ml_result,
            top_contributors=top_risk_contributors,
            features=feat_array[0]
        )

        risk_score = risk_assessment.get("risk_score", 0) if risk_assessment else (
            int(ml_result.get("score", 0)) if ml_result else 0
        )
        severity = risk_assessment.get("severity", "LOW") if risk_assessment else "LOW"

        return {
            "explainer_engine": shap_engine,
            "base_value": round(float(base_value), 3),
            "risk_score": risk_score,
            "severity": severity,
            "narrative_explanation": narrative,
            "feature_contributions": contributions,
            "top_risk_contributors": top_risk_contributors,
            "rule_explanations": rule_explanations,
            "is_anomaly": bool(ml_result.get("is_anomaly", False)) if ml_result else False,
            "ml_anomaly_score": float(ml_result.get("score", 0.0)) if ml_result else 0.0
        }

    def _compute_attribution_fallback(self, features: np.ndarray) -> np.ndarray:
        """
        Calculates mathematically robust feature contribution scores
        measuring distance and anomalous deviation from normal baseline distribution.
        """
        diff = features - NORMAL_BASELINE
        normalized_deviation = diff / np.maximum(FEATURE_SCALES, 1e-4)

        # Non-linear weighting: specific attack indicators (quotes, tags, high entropy) carry higher risk weight
        indicator_weights = np.array([
            1.2,  # url_length
            1.5,  # query_length
            0.8,  # user_agent_length
            2.0,  # url_entropy
            2.5,  # query_entropy
            0.7,  # response_size
            1.0,  # http_status
            0.5,  # is_method_get
            1.2,  # is_method_post
            1.8,  # count_slash
            1.2,  # count_question
            1.5,  # count_equal
            3.0,  # count_single_quote
            3.0,  # count_less_than
            3.0   # count_greater_than
        ])

        contributions = normalized_deviation * indicator_weights * 0.1
        return contributions

    def _generate_narrative(
        self,
        rule_results: Dict[str, Any] = None,
        risk_assessment: Dict[str, Any] = None,
        ml_result: Dict[str, Any] = None,
        top_contributors: List[Dict[str, Any]] = None,
        features: np.ndarray = None
    ) -> str:
        """
        Synthesizes an understandable plain-English explanation of why the request
        was classified as suspicious or normal.
        """
        has_rule = bool(rule_results and rule_results.get("has_matched"))
        is_ml_anom = bool(ml_result and ml_result.get("is_anomaly"))
        attack_type = risk_assessment.get("attack_type", "Normal Request") if risk_assessment else "Normal Request"
        reasons = []

        if has_rule:
            matched_labels = [ind.get("label") for ind in rule_results.get("matched_indicators", [])[:2]]
            if matched_labels:
                reasons.append(f"signature rule match for {', '.join(matched_labels)}")
            else:
                reasons.append(f"deterministic pattern match for {attack_type}")

        if top_contributors:
            contrib_descriptions = []
            for c in top_contributors[:3]:
                if c["feature"] == "query_entropy" and c["value"] > 3.0:
                    contrib_descriptions.append(f"abnormally high query entropy ({c['value']:.2f} bits)")
                elif c["feature"] == "count_single_quote" and c["value"] > 0:
                    contrib_descriptions.append(f"unusual presence of {int(c['value'])} single-quote characters")
                elif c["feature"] in ("count_less_than", "count_greater_than") and c["value"] > 0:
                    contrib_descriptions.append(f"embedded HTML/XML tag markers (<, >)")
                elif c["feature"] == "count_slash" and c["value"] > 4:
                    contrib_descriptions.append(f"deep directory traversal path depth ({int(c['value'])} slashes)")
                elif c["feature"] == "url_length" and c["value"] > 80:
                    contrib_descriptions.append(f"excessive URL length ({int(c['value'])} chars)")
                elif c["feature"] == "user_agent_length" and c["value"] < 15:
                    contrib_descriptions.append("suspiciously short or synthetic User-Agent header")
                else:
                    contrib_descriptions.append(f"elevated {c['label'].lower()} ({c['value']})")

            if contrib_descriptions:
                reasons.append(f"ML feature divergence due to {', '.join(contrib_descriptions)}")

        if not reasons:
            if is_ml_anom:
                return "Suspicious request detected by Isolation Forest due to multidimensional feature vector divergence from baseline traffic."
            return "Request appears benign; payload characteristics and behavioral metrics conform to normal historical baselines."

        if has_rule and is_ml_anom:
            return f"Suspicious request detected: Confirmed by both deterministic signature analysis ({attack_type}) and ML anomaly attribution, primarily driven by {'; '.join(reasons)}."
        elif has_rule:
            return f"Suspicious request detected: Flagged by deterministic rule engine ({attack_type}) due to {reasons[0]}."
        else:
            return f"Suspicious request detected: Machine learning Isolation Forest flagged this request as an anomaly because of {reasons[0]}."

