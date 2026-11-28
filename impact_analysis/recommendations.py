"""
SENTRIQ 2.0 – Impact Analysis: Investigation Recommendations Engine
Generates prioritized, evidence-based investigation and containment
recommendations from impact findings and blast radius results.

DESIGN PRINCIPLES:
- Recommendations are derived ONLY from available evidence.
- Priority levels: IMMEDIATE, HIGH, MEDIUM, LOW.
- Each recommendation includes:
    1. What to do (action)
    2. Why (reasoning based on evidence)
    3. Urgency level
- Never fabricates evidence or assumes compromise without proof.
- Distinguishes "investigate" from "contain" from "monitor".
"""

from dataclasses import dataclass, field
from typing import List, Optional

from impact_analysis.impact_analyzer import (
    ImpactFinding,
    CLASSIFICATION_CONFIRMED,
    CLASSIFICATION_POTENTIAL,
    CLASSIFICATION_UNKNOWN
)
from impact_analysis.blast_radius import (
    BlastRadiusResult,
    SCOPE_WIDE,
    SCOPE_MODERATE,
    SCOPE_LOCAL,
    SCOPE_UNKNOWN
)


# ===========================================================================
# CONSTANTS
# ===========================================================================

PRIORITY_IMMEDIATE = "IMMEDIATE"
PRIORITY_HIGH      = "HIGH"
PRIORITY_MEDIUM    = "MEDIUM"
PRIORITY_LOW       = "LOW"

PRIORITY_ORDER = {
    PRIORITY_IMMEDIATE: 0,
    PRIORITY_HIGH: 1,
    PRIORITY_MEDIUM: 2,
    PRIORITY_LOW: 3
}

CATEGORY_INVESTIGATE  = "INVESTIGATE"
CATEGORY_CONTAIN      = "CONTAIN"
CATEGORY_MONITOR      = "MONITOR"
CATEGORY_REMEDIATE    = "REMEDIATE"


# ===========================================================================
# DATA STRUCTURES
# ===========================================================================

@dataclass
class Recommendation:
    """A single prioritized recommendation for the security analyst."""
    priority: str                   # IMMEDIATE / HIGH / MEDIUM / LOW
    category: str                   # INVESTIGATE / CONTAIN / MONITOR / REMEDIATE
    action: str                     # What to do (short directive)
    reasoning: str                  # Why (evidence-based explanation)
    target_asset: str               # Which asset this recommendation concerns
    evidence_basis: List[str]       # Evidence sources supporting this recommendation

    def to_dict(self) -> dict:
        return {
            "priority": self.priority,
            "category": self.category,
            "action": self.action,
            "reasoning": self.reasoning,
            "target_asset": self.target_asset,
            "evidence_basis": self.evidence_basis,
            "priority_order": PRIORITY_ORDER.get(self.priority, 99)
        }


@dataclass
class RecommendationSet:
    """Complete set of recommendations for a campaign or finding."""
    event_id: int
    total_recommendations: int = 0
    recommendations: List[Recommendation] = field(default_factory=list)
    summary: str = ""

    def to_dict(self) -> dict:
        sorted_recs = sorted(
            self.recommendations,
            key=lambda r: PRIORITY_ORDER.get(r.priority, 99)
        )
        return {
            "event_id": self.event_id,
            "total_recommendations": self.total_recommendations,
            "recommendations": [r.to_dict() for r in sorted_recs],
            "summary": self.summary
        }


# ===========================================================================
# RECOMMENDATION ENGINE
# ===========================================================================

class RecommendationEngine:
    """
    Generates prioritized investigation and containment recommendations
    based on impact findings and blast radius analysis.

    All recommendations are traceable to specific evidence signals.
    """

    def generate(
        self,
        finding: ImpactFinding,
        blast_radius: BlastRadiusResult
    ) -> RecommendationSet:
        """
        Generates a complete recommendation set for a single event.

        Args:
            finding: The ImpactFinding from ImpactAnalyzer.
            blast_radius: The BlastRadiusResult from BlastRadiusTracer.

        Returns:
            RecommendationSet with prioritized recommendations.
        """
        recs: List[Recommendation] = []

        # --- CONFIRMED IMPACT recommendations ---
        if finding.impact_classification == CLASSIFICATION_CONFIRMED:
            recs.extend(self._confirmed_recommendations(finding, blast_radius))

        # --- POTENTIAL IMPACT recommendations ---
        elif finding.impact_classification == CLASSIFICATION_POTENTIAL:
            recs.extend(self._potential_recommendations(finding, blast_radius))

        # --- UNKNOWN IMPACT recommendations ---
        else:
            recs.extend(self._unknown_recommendations(finding))

        # --- Blast radius scope recommendations ---
        if blast_radius.scope in (SCOPE_WIDE, SCOPE_MODERATE):
            recs.extend(self._scope_recommendations(finding, blast_radius))

        # --- Multi-IP correlation recommendations ---
        if finding.source_ip and finding.source_ip not in ("127.0.0.1", ""):
            recs.append(Recommendation(
                priority=PRIORITY_MEDIUM if finding.impact_classification == CLASSIFICATION_CONFIRMED else PRIORITY_LOW,
                category=CATEGORY_INVESTIGATE,
                action=f"Review all recent activity from source IP {finding.source_ip}.",
                reasoning=(
                    f"Source IP '{finding.source_ip}' was involved in a "
                    f"{finding.impact_classification.lower()} event. "
                    f"Checking for additional suspicious activity from the same source "
                    f"can reveal coordinated attack patterns."
                ),
                target_asset=finding.affected_asset,
                evidence_basis=["Source IP correlation"]
            ))

        # Build summary
        immediate_count = sum(1 for r in recs if r.priority == PRIORITY_IMMEDIATE)
        high_count = sum(1 for r in recs if r.priority == PRIORITY_HIGH)

        if immediate_count > 0:
            summary = (
                f"{immediate_count} IMMEDIATE and {high_count} HIGH priority "
                f"recommendations generated for {finding.affected_asset}. "
                f"Impact classification: {finding.impact_classification}."
            )
        elif high_count > 0:
            summary = (
                f"{high_count} HIGH priority recommendations generated for "
                f"{finding.affected_asset}. "
                f"Impact classification: {finding.impact_classification}."
            )
        else:
            summary = (
                f"{len(recs)} recommendations generated for {finding.affected_asset}. "
                f"No immediate action required. Continue monitoring."
            )

        return RecommendationSet(
            event_id=finding.event_id,
            total_recommendations=len(recs),
            recommendations=recs,
            summary=summary
        )

    # -----------------------------------------------------------------------
    # CONFIRMED IMPACT
    # -----------------------------------------------------------------------

    def _confirmed_recommendations(
        self, finding: ImpactFinding, blast_radius: BlastRadiusResult
    ) -> List[Recommendation]:
        recs = []

        # 1. Investigate the targeted asset
        recs.append(Recommendation(
            priority=PRIORITY_IMMEDIATE if finding.asset_criticality in ("CRITICAL", "HIGH") else PRIORITY_HIGH,
            category=CATEGORY_INVESTIGATE,
            action=(
                f"Investigate '{finding.affected_asset}' for signs of unauthorized "
                f"access, data modification, or service disruption."
            ),
            reasoning=(
                f"The WAF/IPS detected and {finding.action_taken.lower()} a confirmed attack "
                f"({finding.attack_type}) targeting '{finding.affected_asset}' "
                f"({finding.asset_criticality} criticality). "
                f"Risk score: {finding.risk_score:.0f}/100. "
                f"Evidence sources: {', '.join(finding.evidence_source)}. "
                f"NOTE: Confirmed impact means the attack was real and processed — "
                f"it does NOT confirm successful compromise."
            ),
            target_asset=finding.affected_asset,
            evidence_basis=list(finding.evidence_source)
        ))

        # 2. Review server-side logs
        recs.append(Recommendation(
            priority=PRIORITY_HIGH,
            category=CATEGORY_INVESTIGATE,
            action=(
                f"Review server-side access logs for '{finding.target_endpoint}' "
                f"around {finding.timestamp}."
            ),
            reasoning=(
                f"The confirmed attack targeted endpoint '{finding.target_endpoint}'. "
                f"Server-side logs may reveal whether any unauthorized access "
                f"succeeded beyond the WAF/IPS detection layer."
            ),
            target_asset=finding.affected_asset,
            evidence_basis=["Endpoint-level log review"]
        ))

        # 3. Contain if blocking action was needed
        if finding.action_was_blocking:
            recs.append(Recommendation(
                priority=PRIORITY_HIGH,
                category=CATEGORY_CONTAIN,
                action=(
                    f"Verify the {finding.action_taken} action on source IP "
                    f"{finding.source_ip} is still active and effective."
                ),
                reasoning=(
                    f"The automated response {finding.action_taken.lower()} the "
                    f"attacking IP. Verify this mitigation remains in effect and "
                    f"that no evasion (IP rotation) has occurred."
                ),
                target_asset="IP Management",
                evidence_basis=["Automated Mitigation Action"]
            ))

        # 4. Critical asset escalation
        if finding.asset_criticality == "CRITICAL":
            recs.append(Recommendation(
                priority=PRIORITY_IMMEDIATE,
                category=CATEGORY_CONTAIN,
                action=(
                    "Notify security team lead immediately. CRITICAL asset under confirmed attack."
                ),
                reasoning=(
                    f"'{finding.affected_asset}' is a CRITICAL infrastructure asset. "
                    f"Confirmed attack activity warrants immediate escalation "
                    f"per incident response procedures."
                ),
                target_asset=finding.affected_asset,
                evidence_basis=["Critical asset classification", "Confirmed impact"]
            ))

        return recs

    # -----------------------------------------------------------------------
    # POTENTIAL IMPACT
    # -----------------------------------------------------------------------

    def _potential_recommendations(
        self, finding: ImpactFinding, blast_radius: BlastRadiusResult
    ) -> List[Recommendation]:
        recs = []

        # 1. Investigate for potential impact
        recs.append(Recommendation(
            priority=PRIORITY_HIGH if finding.asset_criticality in ("CRITICAL", "HIGH") else PRIORITY_MEDIUM,
            category=CATEGORY_INVESTIGATE,
            action=(
                f"Review access logs for '{finding.target_endpoint}' to determine "
                f"if the {finding.attack_type} attack succeeded."
            ),
            reasoning=(
                f"Attack signals detected targeting '{finding.affected_asset}' "
                f"({finding.asset_criticality}). "
                f"Evidence: {', '.join(finding.evidence_source)}. "
                f"Risk score: {finding.risk_score:.0f}/100. "
                f"Impact is possible but unconfirmed — direct evidence of compromise is lacking."
            ),
            target_asset=finding.affected_asset,
            evidence_basis=list(finding.evidence_source)
        ))

        # 2. Monitor for follow-up activity
        recs.append(Recommendation(
            priority=PRIORITY_MEDIUM,
            category=CATEGORY_MONITOR,
            action=(
                f"Monitor '{finding.affected_asset}' for additional suspicious "
                f"activity from {finding.source_ip} or similar attack patterns."
            ),
            reasoning=(
                f"A potential {finding.attack_type} attack was detected but not confirmed. "
                f"Continued monitoring may reveal escalation or repeated attempts."
            ),
            target_asset=finding.affected_asset,
            evidence_basis=["Pattern monitoring"]
        ))

        return recs

    # -----------------------------------------------------------------------
    # UNKNOWN IMPACT
    # -----------------------------------------------------------------------

    def _unknown_recommendations(self, finding: ImpactFinding) -> List[Recommendation]:
        recs = []

        if finding.risk_score >= 25:
            recs.append(Recommendation(
                priority=PRIORITY_LOW,
                category=CATEGORY_MONITOR,
                action=(
                    f"Continue monitoring endpoint '{finding.target_endpoint}'. "
                    f"No immediate action required."
                ),
                reasoning=(
                    f"Insufficient evidence to classify impact. "
                    f"Risk score: {finding.risk_score:.0f}/100. "
                    f"Re-evaluate if additional signals emerge."
                ),
                target_asset=finding.affected_asset,
                evidence_basis=["Insufficient evidence"]
            ))
        else:
            recs.append(Recommendation(
                priority=PRIORITY_LOW,
                category=CATEGORY_MONITOR,
                action="No action required. Event appears benign.",
                reasoning=(
                    f"Event classified as unknown impact with low risk score "
                    f"({finding.risk_score:.0f}/100). No attack indicators detected."
                ),
                target_asset=finding.affected_asset,
                evidence_basis=["No detection signals"]
            ))

        return recs

    # -----------------------------------------------------------------------
    # SCOPE-BASED RECOMMENDATIONS
    # -----------------------------------------------------------------------

    def _scope_recommendations(
        self, finding: ImpactFinding, blast_radius: BlastRadiusResult
    ) -> List[Recommendation]:
        recs = []
        dep_names = [c.asset_name for c in blast_radius.affected_components]
        dep_str = ", ".join(dep_names[:5])

        if blast_radius.scope == SCOPE_WIDE:
            recs.append(Recommendation(
                priority=PRIORITY_HIGH,
                category=CATEGORY_INVESTIGATE,
                action=(
                    f"Audit dependent services: {dep_str}. "
                    f"WIDE blast radius detected."
                ),
                reasoning=(
                    f"'{finding.affected_asset}' has {len(dep_names)} registered "
                    f"downstream dependencies. If the origin asset is compromised, "
                    f"connected services may be at risk. These are POTENTIAL impacts "
                    f"based on architecture dependencies, not confirmed compromises."
                ),
                target_asset=finding.affected_asset,
                evidence_basis=["Architecture dependency map", "Wide blast radius"]
            ))
        elif blast_radius.scope == SCOPE_MODERATE:
            recs.append(Recommendation(
                priority=PRIORITY_MEDIUM,
                category=CATEGORY_INVESTIGATE,
                action=(
                    f"Review dependent services: {dep_str}. "
                    f"Moderate blast radius scope."
                ),
                reasoning=(
                    f"'{finding.affected_asset}' has {len(dep_names)} registered "
                    f"dependencies. Verify these services are unaffected."
                ),
                target_asset=finding.affected_asset,
                evidence_basis=["Architecture dependency map", "Moderate blast radius"]
            ))

        return recs


# Module-level singleton
recommendation_engine = RecommendationEngine()
