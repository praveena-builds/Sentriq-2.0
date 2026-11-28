"""
ZeroAttack / SENTRIQ 2.0 – Behavioral Correlation Engine
Tracks behavioral fingerprint clusters across multiple IP addresses, computes
confidence levels (LOW, MEDIUM, HIGH), aggregates threat risk, and manages
analyst intelligence insights.
"""

import hashlib
import datetime
import time
from typing import Dict, Any, List, Optional
from collections import defaultdict

from .feature_extractor import BehavioralFeatureExtractor, SafeRequestFeatures
from .similarity import FingerprintSimilarityCalculator


class FingerprintCluster:
    """Represents a correlated behavioral cluster of security events."""

    def __init__(
        self,
        cluster_id: str,
        initial_features: SafeRequestFeatures,
        initial_event_id: int,
        initial_ip: str,
        initial_risk: int,
        timestamp: str,
    ):
        self.cluster_id = cluster_id
        self.representative_features = initial_features
        self.observed_ips = [initial_ip] if initial_ip else []
        self.event_ids = [initial_event_id]
        self.attack_categories = (
            [initial_features.detection_category]
            if initial_features.detection_category not in ("Normal Request", "None", "")
            else []
        )
        self.first_seen = timestamp
        self.last_seen = timestamp
        self.highest_individual_risk = initial_risk
        self.confidence_level = "LOW"
        self.latest_similarity_score = 1.0
        self.correlated_signals = []
        self.activity_timeline = [
            {
                "event_id": initial_event_id,
                "timestamp": timestamp,
                "ip_address": initial_ip,
                "method": initial_features.method,
                "endpoint_category": initial_features.endpoint_category,
                "attack_type": initial_features.detection_category,
                "risk_score": initial_risk,
                "severity": initial_features.detection_severity,
                "similarity_to_cluster": 1.0,
            }
        ]

    def add_event(
        self,
        event_id: int,
        features: SafeRequestFeatures,
        ip_address: str,
        risk_score: int,
        timestamp: str,
        sim_result: Dict[str, Any],
    ):
        """Adds a correlated event to the behavioral cluster."""
        if event_id not in self.event_ids:
            self.event_ids.insert(0, event_id)

        if ip_address and ip_address not in self.observed_ips:
            self.observed_ips.append(ip_address)

        cat = features.detection_category
        if cat not in ("Normal Request", "None", "") and cat not in self.attack_categories:
            self.attack_categories.append(cat)

        self.last_seen = timestamp
        self.latest_similarity_score = sim_result["similarity_score"]
        self.highest_individual_risk = max(self.highest_individual_risk, risk_score)

        for sig in sim_result.get("independent_signals", []):
            if sig not in self.correlated_signals:
                self.correlated_signals.append(sig)

        # Update confidence level
        self._recalculate_confidence(sim_result)

        self.activity_timeline.insert(0, {
            "event_id": event_id,
            "timestamp": timestamp,
            "ip_address": ip_address,
            "method": features.method,
            "endpoint_category": features.endpoint_category,
            "attack_type": features.detection_category,
            "risk_score": risk_score,
            "severity": features.detection_severity,
            "similarity_to_cluster": sim_result["similarity_score"],
        })

    def _recalculate_confidence(self, latest_sim: Dict[str, Any]):
        """
        Calculates cluster confidence based on multi-signal requirements:
        - HIGH: >= 3 independent matching signals + cross-IP spread (or identical exploit mutations)
        - MEDIUM: 2 independent matching signals + similarity >= 0.60
        - LOW: 1 signal or weak similarity
        """
        sig_count = len(self.correlated_signals)
        unique_ips = len(self.observed_ips)
        score = latest_sim.get("similarity_score", 0.0)

        if sig_count >= 3 and score >= 0.72:
            self.confidence_level = "HIGH"
        elif (sig_count >= 2 and score >= 0.58) or (sig_count >= 3):
            self.confidence_level = "MEDIUM"
        else:
            self.confidence_level = "LOW"

    def calculate_aggregate_risk(self) -> int:
        """
        Computes the aggregate campaign risk based on:
        - Highest individual event risk
        - Multi-IP breadth amplifier (campaign coordination bonus)
        - Confidence multiplier
        """
        base = self.highest_individual_risk
        ip_bonus = min(20, (len(self.observed_ips) - 1) * 8) if len(self.observed_ips) > 1 else 0
        conf_bonus = 10 if self.confidence_level == "HIGH" else (5 if self.confidence_level == "MEDIUM" else 0)
        return min(100, max(base, base + ip_bonus + conf_bonus))

    def should_recommend_analyst_review(self) -> bool:
        """Determines if the cluster warrants high-priority analyst investigation."""
        return (
            self.calculate_aggregate_risk() >= 60
            or (len(self.observed_ips) >= 2 and self.confidence_level in ("MEDIUM", "HIGH"))
            or ("CRITICAL" in [t.get("severity") for t in self.activity_timeline[:5]])
        )

    def to_dict(self) -> Dict[str, Any]:
        """Serializes cluster into JSON-ready structure for APIs and Dashboard."""
        agg_risk = self.calculate_aggregate_risk()
        return {
            "fingerprint_id": self.cluster_id,
            "confidence_level": self.confidence_level,
            "similarity_score": round(self.latest_similarity_score * 100, 1),
            "similarity_ratio": self.latest_similarity_score,
            "correlated_ips_count": len(self.observed_ips),
            "observed_ips": self.observed_ips,
            "associated_event_ids": self.event_ids,
            "total_events": len(self.event_ids),
            "attack_categories": self.attack_categories if self.attack_categories else ["Suspicious Behavioral Anomalies"],
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "highest_risk": self.highest_individual_risk,
            "aggregate_risk": agg_risk,
            "recommend_review": self.should_recommend_analyst_review(),
            "correlated_signals": self.correlated_signals,
            "activity_timeline": self.activity_timeline[:25],
            "representative_traits": {
                "method": self.representative_features.method,
                "endpoint_category": self.representative_features.endpoint_category,
                "user_agent_category": self.representative_features.user_agent_category,
                "payload_syntax_mask": self.representative_features.payload_syntax_mask[:30],
                "payload_token_shape": self.representative_features.payload_token_shape,
                "mutations": self.representative_features.mutation_characteristics,
            }
        }


class BehavioralCorrelationEngine:
    """Manages fingerprint cluster lifecycle and correlates incoming security events."""

    def __init__(self):
        self.extractor = BehavioralFeatureExtractor()
        self.calculator = FingerprintSimilarityCalculator()
        # In-memory dictionary: cluster_id -> FingerprintCluster
        self.clusters: Dict[str, FingerprintCluster] = {}
        # IP inter-arrival tracker: IP -> last timestamp (seconds)
        self.ip_last_seen_times: Dict[str, float] = {}

    @staticmethod
    def generate_fingerprint_id(features: SafeRequestFeatures) -> str:
        """
        Generates a stable, reproducible base fingerprint identifier
        from invariant structural characteristics (independent of IP).
        """
        key_parts = [
            features.method,
            features.endpoint_category,
            features.user_agent_category,
            features.payload_token_shape,
            features.payload_syntax_mask[:24],
            features.header_order_hash,
            ",".join(features.mutation_characteristics),
            features.detection_category,
        ]
        seed = "|".join(key_parts)
        hash_digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:12]
        return f"FP-{hash_digest.upper()}"

    def correlate_request(
        self,
        request_context: Dict[str, Any],
        detection_result: Dict[str, Any],
        event_id: int,
    ) -> Dict[str, Any]:
        """
        Main entry point:
        1. Extracts privacy-safe behavioral features.
        2. Calculates timing interval delta.
        3. Compares against existing clusters.
        4. Links to best cluster or creates a new stable cluster.
        5. Returns correlation summary with Fingerprint ID, confidence, and similarity.
        """
        now_ts = time.time()
        client_ip = str(request_context.get("source_ip") or "127.0.0.1")

        # 1. Compute timing delta for this client IP
        last_time = self.ip_last_seen_times.get(client_ip)
        timing_delta = (now_ts - last_time) if last_time else 0.0
        self.ip_last_seen_times[client_ip] = now_ts

        # 2. Extract safe features
        features = self.extractor.extract(
            request_context=request_context,
            detection_result=detection_result,
            timing_delta=timing_delta,
        )

        iso_timestamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        risk_score = int(detection_result.get("risk_score") or 0)

        # 3. Search for matching cluster
        best_match_cluster: Optional[FingerprintCluster] = None
        best_sim_result: Dict[str, Any] = {
            "similarity_score": 0.0,
            "percentage": 0.0,
            "breakdown": {},
            "independent_signals": [],
            "signal_count": 0,
        }

        # Candidate threshold for behavioral correlation
        SIMILARITY_THRESHOLD = 0.58

        for cluster in self.clusters.values():
            sim = self.calculator.calculate_similarity(features, cluster.representative_features)
            score = sim["similarity_score"]
            if score > best_sim_result["similarity_score"]:
                best_sim_result = sim
                best_match_cluster = cluster

        # Check if best match qualifies for correlation
        # Require both: score >= threshold AND at least 1 independent signal (or same exploit signature)
        is_correlated = (
            best_match_cluster is not None
            and best_sim_result["similarity_score"] >= SIMILARITY_THRESHOLD
            and (best_sim_result["signal_count"] >= 1 or features.detection_category != "Normal Request")
        )

        if is_correlated and best_match_cluster is not None:
            # Update existing cluster
            best_match_cluster.add_event(
                event_id=event_id,
                features=features,
                ip_address=client_ip,
                risk_score=risk_score,
                timestamp=iso_timestamp,
                sim_result=best_sim_result,
            )
            matched_cluster = best_match_cluster
        else:
            # Create a new stable cluster
            cluster_id = self.generate_fingerprint_id(features)
            # If an existing cluster shares the exact ID, reuse or suffix
            if cluster_id in self.clusters:
                matched_cluster = self.clusters[cluster_id]
                matched_cluster.add_event(
                    event_id=event_id,
                    features=features,
                    ip_address=client_ip,
                    risk_score=risk_score,
                    timestamp=iso_timestamp,
                    sim_result={
                        "similarity_score": 1.0,
                        "percentage": 100.0,
                        "independent_signals": ["IDENTICAL_BEHAVIORAL_SIGNATURE"],
                        "signal_count": 3,
                    },
                )
            else:
                matched_cluster = FingerprintCluster(
                    cluster_id=cluster_id,
                    initial_features=features,
                    initial_event_id=event_id,
                    initial_ip=client_ip,
                    initial_risk=risk_score,
                    timestamp=iso_timestamp,
                )
                self.clusters[cluster_id] = matched_cluster
            best_sim_result = {
                "similarity_score": 1.0,
                "percentage": 100.0,
                "independent_signals": ["BASELINE_CLUSTER_SIGNATURE"],
                "signal_count": 2,
            }

        return {
            "fingerprint_id": matched_cluster.cluster_id,
            "confidence_level": matched_cluster.confidence_level,
            "similarity_score": best_sim_result["similarity_score"],
            "similarity_percentage": best_sim_result.get("percentage", 100.0),
            "similarity_breakdown": best_sim_result.get("breakdown", {}),
            "independent_signals": best_sim_result.get("independent_signals", []),
            "correlated_ips": list(matched_cluster.observed_ips),
            "correlated_ips_count": len(matched_cluster.observed_ips),
            "aggregate_risk": matched_cluster.calculate_aggregate_risk(),
            "recommend_review": matched_cluster.should_recommend_analyst_review(),
        }

    def get_all_clusters(self) -> List[Dict[str, Any]]:
        """Returns all clusters sorted by aggregate risk and event count."""
        clusters_list = [c.to_dict() for c in self.clusters.values()]
        clusters_list.sort(key=lambda x: (x["aggregate_risk"], x["total_events"]), reverse=True)
        return clusters_list

    def get_cluster(self, cluster_id: str) -> Optional[Dict[str, Any]]:
        """Retrieves a single cluster by ID."""
        c = self.clusters.get(cluster_id)
        return c.to_dict() if c else None

    def clear(self):
        """Clears in-memory clusters (useful for test isolations)."""
        self.clusters.clear()
        self.ip_last_seen_times.clear()


# Global singleton engine instance
correlation_engine = BehavioralCorrelationEngine()
