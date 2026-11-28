"""
SENTRIQ 2.0 – Explainable Confidence Scorer
Computes traceable, multi-factor confidence scores for attack graph relationships
and sequence progressions without arbitrary probability assumptions.
"""

from typing import Dict, Any, List, Optional
from .event_normalizer import NormalizedSecurityEvent
from .models import AttackStage, RelationshipType


class ConfidenceScorer:
    """
    Computes explainable, multi-dimensional confidence scores for graph relationships.
    Strictly prevents linking disparate IPs based on fingerprint similarity alone.
    """

    def __init__(self):
        # Base signal weights (sum to 1.0)
        self.w_temporal = 0.20
        self.w_session = 0.25
        self.w_behavior = 0.20
        self.w_progression = 0.15
        self.w_endpoint = 0.10
        self.w_quality = 0.10

    @staticmethod
    def evaluate_stage_progression(stage_a: AttackStage, stage_b: AttackStage) -> float:
        """
        Evaluates the logical consistency of an attack stage transition according
        to common cyber kill-chain / MITRE ATT&CK patterns.
        """
        # Identical stage (repeated probing / ongoing stage): valid
        if stage_a == stage_b and stage_a != AttackStage.UNKNOWN:
            return 0.75

        # Forward progression transitions
        forward_matrix = {
            (AttackStage.INITIAL_ACCESS, AttackStage.RECONNAISSANCE): 0.90,
            (AttackStage.INITIAL_ACCESS, AttackStage.AUTHENTICATION_ABUSE): 0.85,
            (AttackStage.RECONNAISSANCE, AttackStage.AUTHENTICATION_ABUSE): 0.95,
            (AttackStage.RECONNAISSANCE, AttackStage.PRIVILEGE_ESCALATION): 0.85,
            (AttackStage.RECONNAISSANCE, AttackStage.SENSITIVE_RESOURCE_ACCESS): 0.80,
            (AttackStage.AUTHENTICATION_ABUSE, AttackStage.PRIVILEGE_ESCALATION): 0.95,
            (AttackStage.AUTHENTICATION_ABUSE, AttackStage.SENSITIVE_RESOURCE_ACCESS): 0.90,
            (AttackStage.PRIVILEGE_ESCALATION, AttackStage.SENSITIVE_RESOURCE_ACCESS): 0.95,
            (AttackStage.PRIVILEGE_ESCALATION, AttackStage.DATA_EXFILTRATION): 0.90,
            (AttackStage.SENSITIVE_RESOURCE_ACCESS, AttackStage.DATA_EXFILTRATION): 0.95,
        }

        if (stage_a, stage_b) in forward_matrix:
            return forward_matrix[(stage_a, stage_b)]

        # Check order indices
        idx_a = stage_a.order_index
        idx_b = stage_b.order_index

        if idx_b > idx_a and idx_a < 99 and idx_b < 99:
            # General forward progression across multiple stage jumps
            return 0.70
        elif idx_b < idx_a and idx_b < 99:
            # Backward loop (e.g. privilege escalation failed, restarting reconnaissance)
            return 0.40
        else:
            return 0.20

    def compute_relationship_confidence(
        self,
        event_a: NormalizedSecurityEvent,
        event_b: NormalizedSecurityEvent,
        rel_type: RelationshipType,
        temporal_score: float,
        behavioral_similarity: float = 0.0,
        same_session: bool = False,
        same_ip: bool = False,
        same_endpoint: bool = False,
    ) -> Dict[str, Any]:
        """
        Calculates explainable confidence score with full component breakdown
        and traceable supporting evidence.
        """
        # 1. Temporal consistency (Neutralize fallback timestamps)
        traceable_evidence: List[str] = []
        if getattr(event_a, "is_timestamp_fallback", False) or getattr(event_b, "is_timestamp_fallback", False):
            s_temporal = 0.20
            traceable_evidence.append("Fallback timestamp provenance (temporal score neutralized to 0.20)")
        else:
            s_temporal = max(0.0, min(1.0, temporal_score))

        # 2. Shared session evidence
        s_session = 1.0 if (same_session and event_a.session_id and event_a.session_id == event_b.session_id) else (0.5 if same_ip else 0.0)

        # 3. Behavioral similarity
        s_behavior = max(0.0, min(1.0, behavioral_similarity))

        # 4. Progression consistency
        s_progression = self.evaluate_stage_progression(event_a.stage, event_b.stage)

        # 5. Endpoint locality
        s_endpoint = 1.0 if same_endpoint else (0.6 if event_a.normalized_endpoint.split("/")[1:2] == event_b.normalized_endpoint.split("/")[1:2] else 0.2)

        # 6. Evidence quality (rule certainty & indicator weights)
        quality_a = 1.0 if event_a.matched_indicators else (0.7 if event_a.risk_score >= 50 else 0.4)
        quality_b = 1.0 if event_b.matched_indicators else (0.7 if event_b.risk_score >= 50 else 0.4)
        s_quality = (quality_a + quality_b) / 2.0

        is_cross_ip = not same_ip

        if same_ip:
            traceable_evidence.append(f"Matching source IP ({event_a.source_ip})")
        if same_session and event_a.session_id:
            traceable_evidence.append(f"Shared session identifier ({event_a.session_id})")
        if same_endpoint:
            traceable_evidence.append(f"Targeting identical endpoint ({event_a.normalized_endpoint})")
        if event_a.stage != AttackStage.UNKNOWN and event_b.stage != AttackStage.UNKNOWN:
            traceable_evidence.append(
                f"Logical attack progression: {event_a.stage.display_name} -> {event_b.stage.display_name}"
            )
        if behavioral_similarity >= 0.70:
            traceable_evidence.append(
                f"High behavioral fingerprint similarity ({behavioral_similarity*100:.1f}%)"
            )

        # MANDATORY REQUIREMENT 5:
        # Do not link different IP addresses based only on fingerprint similarity.
        # Requires corroborating signals: (behavioral similarity >= 0.75) AND (endpoint match OR logical progression >= 0.70 OR session link).
        if is_cross_ip:
            corroborating_signals = 0
            if behavioral_similarity >= 0.75:
                corroborating_signals += 1
            if same_endpoint:
                corroborating_signals += 1
            if s_progression >= 0.80:
                corroborating_signals += 1
            if same_session:
                corroborating_signals += 1

            if corroborating_signals < 2:
                # Insufficient corroboration across disparate IPs -> reject/penalize confidence
                composite_score = 0.15
                traceable_evidence.append(
                    "Cross-IP correlation lacked corroborating signals (fingerprint alone is insufficient)"
                )
                explanation = (
                    f"Weak association between {event_a.source_ip} and {event_b.source_ip}: "
                    "Fingerprint similarity alone without complementary endpoint/progression evidence cannot establish an attack campaign."
                )
                return {
                    "confidence_score": round(composite_score, 4),
                    "is_acceptable": False,
                    "component_scores": {
                        "temporal": round(s_temporal, 3),
                        "session": round(s_session, 3),
                        "behavioral": round(s_behavior, 3),
                        "progression": round(s_progression, 3),
                        "endpoint": round(s_endpoint, 3),
                        "evidence_quality": round(s_quality, 3),
                    },
                    "traceable_evidence": traceable_evidence,
                    "explanation": explanation,
                }

        # Weighted calculation
        raw_composite = (
            (self.w_temporal * s_temporal)
            + (self.w_session * s_session)
            + (self.w_behavior * s_behavior)
            + (self.w_progression * s_progression)
            + (self.w_endpoint * s_endpoint)
            + (self.w_quality * s_quality)
        )

        composite_score = max(0.05, min(0.99, raw_composite))

        explanation = (
            f"Relationship '{rel_type.value}' supported by: "
            + "; ".join(traceable_evidence)
            + f" (Temporal: {s_temporal:.2f}, Progression: {s_progression:.2f}, Quality: {s_quality:.2f})."
        )

        return {
            "confidence_score": round(composite_score, 4),
            "is_acceptable": composite_score >= 0.40,
            "component_scores": {
                "temporal": round(s_temporal, 3),
                "session": round(s_session, 3),
                "behavioral": round(s_behavior, 3),
                "progression": round(s_progression, 3),
                "endpoint": round(s_endpoint, 3),
                "evidence_quality": round(s_quality, 3),
            },
            "traceable_evidence": traceable_evidence,
            "explanation": explanation,
        }
