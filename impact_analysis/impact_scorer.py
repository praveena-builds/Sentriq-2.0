"""
SENTRIQ 2.0 – Impact Analysis: Impact Scorer
Calculates an explainable, evidence-based impact score from 0 to 100.

SCORING METHODOLOGY:

This score is DISTINCT from the existing risk_score:
  - risk_score   = probability and severity of the detected attack (detection engine output)
  - impact_score = estimated scope of potential damage to application assets

The impact score has four independent components:

  Component 1 — Asset Criticality (max 30 points)
    How critical is the asset that was targeted?
    CRITICAL (4) → 30 pts
    HIGH     (3) → 20 pts
    MEDIUM   (2) → 10 pts
    LOW      (1) →  5 pts
    UNKNOWN  (0) →  0 pts

  Component 2 — Evidence Strength (max 30 points)
    How strong is the evidence that an attack actually occurred?
    Each matched indicator contributes 5 pts (capped at 25 pts total)
    ML anomaly confirmation adds 5 pts bonus
    Maximum: 30 pts

  Component 3 — Attack Severity (max 20 points)
    How severe is the detected attack type?
    CRITICAL → 20 pts
    HIGH     → 15 pts
    MEDIUM   →  8 pts
    LOW      →  3 pts

  Component 4 — Blast Radius Scope (max 20 points)
    How many assets are potentially affected?
    WIDE     → 20 pts
    MODERATE → 12 pts
    LOCAL    →  5 pts
    UNKNOWN  →  0 pts

  Total = C1 + C2 + C3 + C4  (range: 0–100)

Interpretation:
  0–19:   Minimal impact potential
  20–39:  Low impact potential
  40–59:  Moderate impact potential
  60–79:  High impact potential
  80–100: Critical impact potential
"""

from dataclasses import dataclass, field
from typing import Dict

from impact_analysis.evidence_collector import EvidenceBundle
from impact_analysis.asset_mapper import AssetInfo
from impact_analysis.blast_radius import BlastRadiusResult, SCOPE_WIDE, SCOPE_MODERATE, SCOPE_LOCAL


# ===========================================================================
# CONSTANTS
# ===========================================================================

CRITICALITY_SCORES = {4: 30, 3: 20, 2: 10, 1: 5, 0: 0}
SEVERITY_SCORES    = {"CRITICAL": 20, "HIGH": 15, "MEDIUM": 8, "LOW": 3}
SCOPE_SCORES       = {SCOPE_WIDE: 20, SCOPE_MODERATE: 12, SCOPE_LOCAL: 5, "UNKNOWN": 0}

INTERPRETATION_BANDS = [
    (80, "Critical impact potential — immediate investigation required"),
    (60, "High impact potential — escalate to security analyst"),
    (40, "Moderate impact potential — investigate and monitor"),
    (20, "Low impact potential — monitor for recurring patterns"),
    (0,  "Minimal impact potential — no immediate action required"),
]

METHODOLOGY_NOTE = (
    "Impact score methodology: "
    "Asset Criticality (max 30) + Evidence Strength (max 30) + "
    "Attack Severity (max 20) + Blast Radius Scope (max 20) = Total (max 100). "
    "This score reflects potential damage scope and is independent of the "
    "existing risk_score, which measures attack detection confidence."
)


# ===========================================================================
# DATA STRUCTURES
# ===========================================================================

@dataclass
class ImpactScore:
    """
    The result of the impact scoring calculation.
    All components and the total are explicitly documented.
    """
    total: int                              # 0–100
    component_asset_criticality: int        # 0–30
    component_evidence_strength: int        # 0–30
    component_attack_severity: int          # 0–20
    component_blast_radius_scope: int       # 0–20
    breakdown: Dict[str, int] = field(default_factory=dict)
    interpretation: str = ""
    methodology_note: str = METHODOLOGY_NOTE

    def to_dict(self) -> dict:
        return {
            "total": self.total,
            "breakdown": {
                "asset_criticality":   self.component_asset_criticality,
                "evidence_strength":   self.component_evidence_strength,
                "attack_severity":     self.component_attack_severity,
                "blast_radius_scope":  self.component_blast_radius_scope,
            },
            "interpretation": self.interpretation,
            "methodology_note": self.methodology_note
        }


# ===========================================================================
# IMPACT SCORER
# ===========================================================================

class ImpactScorer:
    """
    Calculates an explainable 0–100 impact score for a security event.

    Takes evidence, asset info, and blast radius data to produce a
    transparent, component-based score with full breakdown.
    """

    def score(
        self,
        evidence: EvidenceBundle,
        asset: AssetInfo,
        blast_radius: BlastRadiusResult
    ) -> ImpactScore:
        """
        Calculates the impact score.

        Args:
            evidence: Non-sensitive evidence from the event.
            asset: Asset information for the targeted endpoint.
            blast_radius: Blast radius analysis result.

        Returns:
            ImpactScore with total, breakdown, and interpretation.
        """

        # --- Component 1: Asset Criticality (0–30) ---
        c1 = CRITICALITY_SCORES.get(asset.criticality, 0)

        # --- Component 2: Evidence Strength (0–30) ---
        # Each matched rule indicator contributes 5 pts, capped at 25
        indicator_pts = min(25, len(evidence.matched_indicators) * 5)
        ml_bonus = 5 if evidence.ml_anomaly else 0
        c2 = min(30, indicator_pts + ml_bonus)

        # --- Component 3: Attack Severity (0–20) ---
        c3 = SEVERITY_SCORES.get(evidence.severity.upper(), 3)

        # --- Component 4: Blast Radius Scope (0–20) ---
        c4 = SCOPE_SCORES.get(blast_radius.scope, 0)

        total = c1 + c2 + c3 + c4

        # --- Interpretation ---
        interpretation = self._interpret(total)

        return ImpactScore(
            total=total,
            component_asset_criticality=c1,
            component_evidence_strength=c2,
            component_attack_severity=c3,
            component_blast_radius_scope=c4,
            breakdown={
                "asset_criticality":  c1,
                "evidence_strength":  c2,
                "attack_severity":    c3,
                "blast_radius_scope": c4,
            },
            interpretation=interpretation,
            methodology_note=METHODOLOGY_NOTE
        )

    @staticmethod
    def _interpret(total: int) -> str:
        """Returns a human-readable interpretation for the impact score."""
        for threshold, text in INTERPRETATION_BANDS:
            if total >= threshold:
                return text
        return INTERPRETATION_BANDS[-1][1]


# Module-level singleton
impact_scorer = ImpactScorer()
