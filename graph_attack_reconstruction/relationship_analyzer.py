"""
SENTRIQ 2.0 – Relationship Analyzer
Detects structural and behavioral relationships between security events, endpoints,
and sessions. Integrates existing Behavioral Fingerprinting for multi-signal analysis.
"""

from typing import Any, Dict, List, Optional, Tuple

from fingerprinting.feature_extractor import BehavioralFeatureExtractor
from fingerprinting.similarity import FingerprintSimilarityCalculator
from .confidence_scorer import ConfidenceScorer
from .event_normalizer import NormalizedSecurityEvent
from .models import AttackStage, GraphEdge, RelationshipType
from .temporal_analyzer import TemporalAnalyzer


class RelationshipAnalyzer:
    """Analyzes links between events, evaluating multi-signal evidence."""

    def __init__(
        self,
        temporal_analyzer: Optional[TemporalAnalyzer] = None,
        confidence_scorer: Optional[ConfidenceScorer] = None,
    ):
        self.temporal_analyzer = temporal_analyzer or TemporalAnalyzer()
        self.confidence_scorer = confidence_scorer or ConfidenceScorer()
        self.feature_extractor = BehavioralFeatureExtractor()
        self.similarity_calculator = FingerprintSimilarityCalculator()

    def extract_behavioral_similarity(
        self, event_a: NormalizedSecurityEvent, event_b: NormalizedSecurityEvent
    ) -> float:
        """
        Uses existing SentriQ 2.0 Behavioral Feature Extractor & Similarity Calculator
        to compute orthogonal multi-signal behavioral similarity with caching.
        """
        # If both events already have matching fingerprint_id from the correlation engine
        if (
            event_a.fingerprint_id
            and event_b.fingerprint_id
            and event_a.fingerprint_id == event_b.fingerprint_id
            and event_a.fingerprint_id not in ("None", "")
        ):
            return 0.88

        try:
            feat_a = getattr(event_a, "_behavioral_features", None)
            if feat_a is None:
                raw_a = event_a.raw_event
                feat_a = self.feature_extractor.extract(
                    request_data={
                        "method": event_a.method,
                        "url": event_a.url,
                        "parameters": raw_a.get("parameters", ""),
                        "headers": raw_a.get("headers", {}),
                        "user_agent": raw_a.get("user_agent", ""),
                        "body": raw_a.get("body", ""),
                        "source_ip": event_a.source_ip,
                    },
                    detection_result={
                        "attack_type": event_a.attack_type,
                        "severity": event_a.severity,
                        "matched_indicators": event_a.matched_indicators,
                    },
                )
                setattr(event_a, "_behavioral_features", feat_a)

            feat_b = getattr(event_b, "_behavioral_features", None)
            if feat_b is None:
                raw_b = event_b.raw_event
                feat_b = self.feature_extractor.extract(
                    request_data={
                        "method": event_b.method,
                        "url": event_b.url,
                        "parameters": raw_b.get("parameters", ""),
                        "headers": raw_b.get("headers", {}),
                        "user_agent": raw_b.get("user_agent", ""),
                        "body": raw_b.get("body", ""),
                        "source_ip": event_b.source_ip,
                    },
                    detection_result={
                        "attack_type": event_b.attack_type,
                        "severity": event_b.severity,
                        "matched_indicators": event_b.matched_indicators,
                    },
                )
                setattr(event_b, "_behavioral_features", feat_b)

            sim_res = self.similarity_calculator.calculate_similarity(feat_a, feat_b)
            return float(sim_res.get("similarity_score", 0.0))
        except Exception:
            # Fallback heuristic similarity if raw payloads are unavailable
            same_atk = 0.5 if event_a.attack_type == event_b.attack_type else 0.0
            same_ua = 0.3 if event_a.user_agent_category == event_b.user_agent_category else 0.0
            return same_atk + same_ua

    def analyze_pair(
        self, event_earlier: NormalizedSecurityEvent, event_later: NormalizedSecurityEvent
    ) -> List[GraphEdge]:
        """
        Examines two chronological events and returns all valid, evidence-backed GraphEdges.
        Does not emit edges for unrelated events.
        """
        edges: List[GraphEdge] = []

        temporal_eval = self.temporal_analyzer.evaluate_sequence_relationship(
            event_earlier, event_later
        )

        # If outside the campaign correlation window (e.g. > 1 hr apart), do not link
        if not temporal_eval["is_within_window"]:
            return edges

        same_ip = event_earlier.source_ip == event_later.source_ip
        same_session = bool(
            event_earlier.session_id
            and event_later.session_id
            and event_earlier.session_id == event_later.session_id
        )
        same_endpoint = event_earlier.normalized_endpoint == event_later.normalized_endpoint

        # Extract behavioral similarity
        behav_sim = self.extract_behavioral_similarity(event_earlier, event_later)

        # Filter out completely unrelated normal requests
        if (
            event_earlier.attack_type == "Normal Request"
            and event_later.attack_type == "Normal Request"
            and not same_session
        ):
            return edges

        # 1. Check SAME_IP relationship
        if same_ip and (event_earlier.attack_type != "Normal Request" or event_later.attack_type != "Normal Request"):
            conf_data = self.confidence_scorer.compute_relationship_confidence(
                event_earlier,
                event_later,
                RelationshipType.SAME_IP,
                temporal_eval["temporal_score"],
                behavioral_similarity=behav_sim,
                same_ip=True,
                same_endpoint=same_endpoint,
            )
            if conf_data["is_acceptable"]:
                edges.append(
                    GraphEdge(
                        source=f"ev_{event_earlier.event_id}",
                        target=f"ev_{event_later.event_id}",
                        relationship_type=RelationshipType.SAME_IP,
                        confidence_score=conf_data["confidence_score"],
                        evidence={
                            "source_ip": event_earlier.source_ip,
                            "delta_seconds": temporal_eval["delta_seconds"],
                            "components": conf_data["component_scores"],
                            "traceable_evidence": conf_data["traceable_evidence"],
                        },
                        timestamp=event_later.timestamp_str,
                        explanation=conf_data["explanation"],
                    )
                )

        # 2. Check SAME_SESSION relationship
        if same_session:
            conf_data = self.confidence_scorer.compute_relationship_confidence(
                event_earlier,
                event_later,
                RelationshipType.SAME_SESSION,
                temporal_eval["temporal_score"],
                behavioral_similarity=behav_sim,
                same_session=True,
                same_ip=same_ip,
                same_endpoint=same_endpoint,
            )
            if conf_data["is_acceptable"]:
                edges.append(
                    GraphEdge(
                        source=f"ev_{event_earlier.event_id}",
                        target=f"ev_{event_later.event_id}",
                        relationship_type=RelationshipType.SAME_SESSION,
                        confidence_score=conf_data["confidence_score"],
                        evidence={
                            "session_id": event_earlier.session_id,
                            "delta_seconds": temporal_eval["delta_seconds"],
                            "components": conf_data["component_scores"],
                            "traceable_evidence": conf_data["traceable_evidence"],
                        },
                        timestamp=event_later.timestamp_str,
                        explanation=conf_data["explanation"],
                    )
                )

        # 3. Check SIMILAR_BEHAVIOR (Cross-IP correlation)
        if not same_ip and behav_sim >= 0.70:
            conf_data = self.confidence_scorer.compute_relationship_confidence(
                event_earlier,
                event_later,
                RelationshipType.SIMILAR_BEHAVIOR,
                temporal_eval["temporal_score"],
                behavioral_similarity=behav_sim,
                same_ip=False,
                same_endpoint=same_endpoint,
            )
            # Only emit if confidence scorer found corroborating evidence (Requirement 5)
            if conf_data["is_acceptable"]:
                edges.append(
                    GraphEdge(
                        source=f"ev_{event_earlier.event_id}",
                        target=f"ev_{event_later.event_id}",
                        relationship_type=RelationshipType.SIMILAR_BEHAVIOR,
                        confidence_score=conf_data["confidence_score"],
                        evidence={
                            "ip_a": event_earlier.source_ip,
                            "ip_b": event_later.source_ip,
                            "behavioral_similarity": round(behav_sim, 3),
                            "delta_seconds": temporal_eval["delta_seconds"],
                            "components": conf_data["component_scores"],
                            "traceable_evidence": conf_data["traceable_evidence"],
                        },
                        timestamp=event_later.timestamp_str,
                        explanation=conf_data["explanation"],
                    )
                )

        # 4. Check POSSIBLE_ATTACK_PROGRESSION
        # Check if the stages form a logical transition
        stage_a = event_earlier.stage
        stage_b = event_later.stage
        if (
            stage_a != AttackStage.UNKNOWN
            and stage_b != AttackStage.UNKNOWN
            and (same_ip or same_session or (behav_sim >= 0.75 and same_endpoint))
        ):
            prog_score = self.confidence_scorer.evaluate_stage_progression(stage_a, stage_b)
            if prog_score >= 0.70:
                conf_data = self.confidence_scorer.compute_relationship_confidence(
                    event_earlier,
                    event_later,
                    RelationshipType.POSSIBLE_ATTACK_PROGRESSION,
                    temporal_eval["temporal_score"],
                    behavioral_similarity=behav_sim,
                    same_ip=same_ip,
                    same_session=same_session,
                    same_endpoint=same_endpoint,
                )
                if conf_data["is_acceptable"]:
                    edges.append(
                        GraphEdge(
                            source=f"ev_{event_earlier.event_id}",
                            target=f"ev_{event_later.event_id}",
                            relationship_type=RelationshipType.POSSIBLE_ATTACK_PROGRESSION,
                            confidence_score=conf_data["confidence_score"],
                            evidence={
                                "from_stage": stage_a.value,
                                "to_stage": stage_b.value,
                                "progression_consistency": prog_score,
                                "delta_seconds": temporal_eval["delta_seconds"],
                                "components": conf_data["component_scores"],
                                "traceable_evidence": conf_data["traceable_evidence"],
                            },
                            timestamp=event_later.timestamp_str,
                            explanation=(
                                f"Possible attack progression from {stage_a.display_name} to {stage_b.display_name}: "
                                + conf_data["explanation"]
                            ),
                        )
                    )

        return edges
