"""
SENTRIQ 2.0 – Impact Analysis: Impact Analyzer
Classifies the impact of detected attacks into one of three evidence-based categories.

CLASSIFICATION RULES:

CONFIRMED IMPACT:
    - Direct evidence exists that the attack reached and was processed by a known asset.
    - Conditions: action_taken in [BLOCKED, QUARANTINED]
                  AND matched_indicators is non-empty (direct rule match)
                  AND asset is known (criticality > 0)
    - Interpretation: "The WAF/IPS detected and acted on a real attack pattern
                       against a known application asset."

POTENTIAL IMPACT:
    - Attack signals are present but no direct compromise evidence is available.
    - Conditions: (risk_score >= 30 AND any of ml_anomaly/anomaly_flags/rule_match)
                  AND NOT already CONFIRMED
    - Also: any attack on a CRITICAL/HIGH asset where action was not BLOCKED.
    - Interpretation: "The request exhibited attack characteristics targeting a
                       known asset. Possible impact cannot be ruled out."

UNKNOWN IMPACT:
    - Insufficient information to classify impact.
    - Conditions: asset is unknown (endpoint not in registry)
                  OR attack_type == "Normal Request"
                  OR risk_score < 25 AND no detection signals
    - Interpretation: "Insufficient evidence or asset information to assess impact."

IMPORTANT: A detected attack is NEVER classified as a confirmed successful
compromise. CONFIRMED IMPACT means "attack was confirmed as real and reached
the asset", not "asset was successfully compromised by the attacker."
"""

from dataclasses import dataclass, field
from typing import List, Optional

from impact_analysis.asset_mapper import AssetInfo, UNKNOWN_ASSET
from impact_analysis.evidence_collector import EvidenceBundle


# ===========================================================================
# CONSTANTS
# ===========================================================================

CLASSIFICATION_CONFIRMED = "CONFIRMED IMPACT"
CLASSIFICATION_POTENTIAL = "POTENTIAL IMPACT"
CLASSIFICATION_UNKNOWN   = "UNKNOWN IMPACT"

# Actions that indicate the system processed a real attack
BLOCKING_ACTIONS = {"BLOCKED", "QUARANTINED"}

# Attack types that have no impact (normal traffic)
NON_ATTACK_TYPES = {"Normal Request", "None", "", None}


# ===========================================================================
# DATA STRUCTURES
# ===========================================================================

@dataclass
class ImpactFinding:
    """
    The complete evidence-based impact assessment for a single security event.
    Every field is populated; nothing is left as a vague placeholder.
    """
    # --- Identity ---
    event_id: int
    attack_type: str
    affected_asset: str
    asset_criticality: str              # CRITICAL / HIGH / MEDIUM / LOW / UNKNOWN

    # --- Evidence basis ---
    evidence_source: List[str]          # Which signals supported this classification
    has_direct_rule_match: bool
    has_anomaly_signal: bool
    has_ml_signal: bool
    action_was_blocking: bool

    # --- Classification ---
    impact_classification: str          # CONFIRMED_IMPACT / POTENTIAL_IMPACT / UNKNOWN_IMPACT
    confidence_level: float             # 0.0–1.0
    reasoning: str                      # Human-readable explanation (never vague)

    # --- Context ---
    source_ip: str
    target_endpoint: str
    timestamp: str
    risk_score: float
    severity: str
    action_taken: str

    # --- Recommendation seed ---
    recommended_action: str             # Short advisory action string


# ===========================================================================
# IMPACT ANALYZER
# ===========================================================================

class ImpactAnalyzer:
    """
    Classifies detected attack events into evidence-based impact categories.

    Takes an EvidenceBundle and an AssetInfo and produces an ImpactFinding.
    Does not modify any events or database state.
    """

    def analyze(
        self,
        evidence: EvidenceBundle,
        asset: AssetInfo
    ) -> ImpactFinding:
        """
        Performs impact classification for a single evidence bundle.

        Args:
            evidence: Non-sensitive evidence from an existing security event.
            asset: Asset info for the targeted endpoint.

        Returns:
            ImpactFinding with classification, reasoning, and context.
        """
        attack_type = evidence.attack_type
        is_normal = attack_type in NON_ATTACK_TYPES
        asset_known = asset.is_known

        action_blocking = evidence.action_taken in BLOCKING_ACTIONS
        has_rule_match  = evidence.has_rule_match
        has_anomaly     = evidence.has_anomaly
        has_ml          = evidence.ml_anomaly
        risk_score      = evidence.risk_score

        # ==================================================================
        # CLASSIFICATION LOGIC
        # ==================================================================

        # --- UNKNOWN: Normal request (no attack evidence) ---
        if is_normal and risk_score < 25 and not has_rule_match:
            return self._build(
                evidence, asset,
                classification=CLASSIFICATION_UNKNOWN,
                confidence=0.0,
                reasoning=(
                    "Event is classified as a normal request with no attack indicators, "
                    "no rule matches, and a risk score below the detection threshold. "
                    "No impact assessment is possible."
                ),
                recommended_action="No action required. Event is benign."
            )

        # --- UNKNOWN: Asset not registered ---
        if not asset_known:
            confidence = min(0.3, evidence.confidence_score)
            return self._build(
                evidence, asset,
                classification=CLASSIFICATION_UNKNOWN,
                confidence=confidence,
                reasoning=(
                    f"The targeted endpoint '{evidence.request_url}' does not match any "
                    f"registered application asset. Without asset identity, the potential "
                    f"impact on application components cannot be assessed. "
                    f"Evidence of attack activity is present (risk_score={risk_score:.0f}), "
                    f"but impact scope is undetermined."
                ),
                recommended_action=(
                    "Register the asset for this endpoint in impact_analysis/asset_mapper.py "
                    "to enable accurate impact classification. Manually investigate what "
                    f"service handles '{evidence.request_url}'."
                )
            )

        # --- CONFIRMED: Blocking action + rule match + known asset ---
        if action_blocking and has_rule_match and asset_known:
            matched_labels = [ind.label for ind in evidence.matched_indicators[:3]]
            matched_str = "; ".join(matched_labels) if matched_labels else "pattern match"
            confidence = min(1.0, 0.6 + evidence.confidence_score * 0.4)

            reasoning = (
                f"The WAF/IPS detected and {evidence.action_taken.lower()} a request "
                f"targeting '{asset.name}' ({asset.criticality_label} asset). "
                f"Rule engine matched: [{matched_str}]. "
                f"Risk score: {risk_score:.0f}/100 ({evidence.severity}). "
                f"The attack pattern reached the asset and triggered an automated response. "
                f"NOTE: This confirms the attack was real and was processed by the system — "
                f"it does NOT confirm that the asset was successfully compromised."
            )

            if evidence.ml_anomaly:
                reasoning += (
                    f" Isolation Forest ML independently flagged this request "
                    f"as anomalous (score: {evidence.ml_anomaly_score:.3f})."
                )

            recommended = self._build_confirmed_recommendation(asset)

            return self._build(
                evidence, asset,
                classification=CLASSIFICATION_CONFIRMED,
                confidence=round(confidence, 2),
                reasoning=reasoning,
                recommended_action=recommended
            )

        # --- CONFIRMED: Blocking action + ML signal + known CRITICAL/HIGH asset ---
        if action_blocking and has_ml and asset.criticality >= 3 and asset_known:
            confidence = min(0.85, 0.5 + evidence.confidence_score * 0.35)
            reasoning = (
                f"The IPS {evidence.action_taken.lower()} a request targeting "
                f"'{asset.name}' ({asset.criticality_label}). "
                f"Isolation Forest ML flagged this request as anomalous "
                f"(score: {evidence.ml_anomaly_score:.3f}). "
                f"Risk score: {risk_score:.0f}/100. "
                f"The combination of automated blocking and ML anomaly detection "
                f"provides strong evidence that this attack reached the target asset."
            )
            return self._build(
                evidence, asset,
                classification=CLASSIFICATION_CONFIRMED,
                confidence=round(confidence, 2),
                reasoning=reasoning,
                recommended_action=self._build_confirmed_recommendation(asset)
            )

        # --- POTENTIAL: Risk >= 30 + any detection signal + known asset ---
        if risk_score >= 30 and (has_rule_match or has_anomaly or has_ml) and asset_known:
            signals = []
            if has_rule_match:
                signals.append(f"rule engine match ({len(evidence.matched_indicators)} indicators)")
            if has_anomaly:
                signals.append(f"behavioral anomaly ({len(evidence.anomaly_flags)} flags)")
            if has_ml:
                signals.append(f"ML anomaly (score: {evidence.ml_anomaly_score:.3f})")

            signal_str = "; ".join(signals) or "risk scoring"
            confidence = round(min(0.65, evidence.confidence_score * 0.8), 2)

            reasoning = (
                f"Attack signals detected targeting '{asset.name}' ({asset.criticality_label}): "
                f"{signal_str}. Risk score: {risk_score:.0f}/100 ({evidence.severity}). "
                f"Action taken: {evidence.action_taken}. "
                f"While attack characteristics are present, insufficient direct evidence "
                f"exists to confirm that the asset was affected. "
                f"Impact is possible but unconfirmed."
            )

            recommended = (
                f"Review access logs for '{evidence.request_url}' around "
                f"{evidence.timestamp}. Verify no unauthorized access occurred. "
                f"If further evidence emerges, escalate to CONFIRMED IMPACT."
            )

            return self._build(
                evidence, asset,
                classification=CLASSIFICATION_POTENTIAL,
                confidence=confidence,
                reasoning=reasoning,
                recommended_action=recommended
            )

        # --- POTENTIAL: CRITICAL/HIGH asset targeted even with low-medium signals ---
        if asset.criticality >= 3 and (has_rule_match or has_anomaly) and asset_known:
            confidence = round(min(0.45, evidence.confidence_score * 0.6), 2)
            reasoning = (
                f"A known CRITICAL/HIGH application asset '{asset.name}' was targeted. "
                f"Detection signals present (risk_score={risk_score:.0f}), but evidence "
                f"strength is below the confirmation threshold. "
                f"Given the asset criticality, potential impact warrants investigation."
            )
            return self._build(
                evidence, asset,
                classification=CLASSIFICATION_POTENTIAL,
                confidence=confidence,
                reasoning=reasoning,
                recommended_action=(
                    f"Manually review access patterns for '{evidence.request_url}'. "
                    f"Verify the integrity of '{asset.name}' service."
                )
            )

        # --- UNKNOWN: Catch-all for low signals or unclassifiable events ---
        confidence = round(min(0.2, evidence.confidence_score * 0.3), 2)
        return self._build(
            evidence, asset,
            classification=CLASSIFICATION_UNKNOWN,
            confidence=confidence,
            reasoning=(
                f"Insufficient evidence to classify impact. "
                f"Risk score: {risk_score:.0f}, "
                f"rule matches: {len(evidence.matched_indicators)}, "
                f"anomaly flags: {len(evidence.anomaly_flags)}, "
                f"ML anomaly: {evidence.ml_anomaly}. "
                f"Evidence does not meet any classification threshold."
            ),
            recommended_action=(
                "Continue monitoring. No immediate action required. "
                "Re-evaluate if additional signals emerge."
            )
        )

    # -----------------------------------------------------------------------
    # HELPERS
    # -----------------------------------------------------------------------

    def _build_confirmed_recommendation(self, asset: AssetInfo) -> str:
        """Builds an appropriate recommendation for a CONFIRMED IMPACT finding."""
        rec = (
            f"Investigate '{asset.name}' for signs of unauthorized access, "
            f"data modification, or service disruption. "
            f"Review server-side access logs for the targeted endpoint. "
        )
        if asset.criticality == 4:
            rec += (
                "This is a CRITICAL asset — notify your security team lead immediately. "
                "Verify active sessions and check for privilege escalation attempts."
            )
        elif asset.criticality == 3:
            rec += (
                "This is a HIGH criticality asset. Confirm the attack was mitigated "
                "and no residual access remains."
            )
        return rec

    def _build(
        self,
        evidence: EvidenceBundle,
        asset: AssetInfo,
        classification: str,
        confidence: float,
        reasoning: str,
        recommended_action: str
    ) -> ImpactFinding:
        """Constructs a fully populated ImpactFinding."""
        return ImpactFinding(
            event_id=evidence.event_id,
            attack_type=evidence.attack_type,
            affected_asset=asset.name,
            asset_criticality=asset.criticality_label,
            evidence_source=list(evidence.evidence_sources),
            has_direct_rule_match=evidence.has_rule_match,
            has_anomaly_signal=evidence.has_anomaly,
            has_ml_signal=evidence.ml_anomaly,
            action_was_blocking=evidence.action_taken in BLOCKING_ACTIONS,
            impact_classification=classification,
            confidence_level=confidence,
            reasoning=reasoning,
            source_ip=evidence.source_ip,
            target_endpoint=evidence.request_url,
            timestamp=evidence.timestamp,
            risk_score=evidence.risk_score,
            severity=evidence.severity,
            action_taken=evidence.action_taken,
            recommended_action=recommended_action
        )


# Module-level singleton
impact_analyzer = ImpactAnalyzer()
