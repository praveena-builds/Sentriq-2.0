"""
ZeroAttack / SENTRIQ 2.0 – Fingerprint Similarity Calculator
Computes weighted multi-signal behavioral similarity between request feature profiles.

Safeguards:
- Anti-collision: Unrelated users sharing the same browser/UA are never clustered.
- Multi-signal requirement: Requires independent signals (syntax, headers, mutations, indicators)
  rather than a single isolated match.
"""

from typing import Dict, Any, List, Tuple
from .feature_extractor import SafeRequestFeatures


class FingerprintSimilarityCalculator:
    """Calculates granular similarity scores across independent behavioral dimensions."""

    def __init__(self):
        # Weights across orthogonal behavioral signals
        self.w_syntax = 0.30       # Payload syntactic token shape & mutation style
        self.w_headers = 0.25      # HTTP header names sequence & presence
        self.w_attack = 0.20       # Attack indicators & exploit signature overlap
        self.w_endpoint = 0.15     # Endpoint category, path structure & method
        self.w_ua_timing = 0.10    # Client family and timing interval cadence

    @staticmethod
    def jaccard_similarity(set_a: set, set_b: set) -> float:
        """Computes Jaccard index between two sets."""
        if not set_a and not set_b:
            return 1.0
        if not set_a or not set_b:
            return 0.0
        intersection = len(set_a.intersection(set_b))
        union = len(set_a.union(set_b))
        return intersection / union if union > 0 else 0.0

    @staticmethod
    def sequence_similarity(seq_a: List[str], seq_b: List[str]) -> float:
        """Computes bigram Jaccard similarity to preserve ordering information."""
        if not seq_a and not seq_b:
            return 1.0
        if not seq_a or not seq_b:
            return 0.0
        if seq_a == seq_b:
            return 1.0

        # Build bigrams
        bigrams_a = {f"{seq_a[i]}->{seq_a[i+1]}" for i in range(len(seq_a) - 1)}
        bigrams_b = {f"{seq_b[i]}->{seq_b[i+1]}" for i in range(len(seq_b) - 1)}

        if not bigrams_a and not bigrams_b:
            return 1.0 if seq_a == seq_b else 0.5

        return FingerprintSimilarityCalculator.jaccard_similarity(bigrams_a, bigrams_b)

    def calculate_similarity(
        self,
        features_a: SafeRequestFeatures,
        features_b: SafeRequestFeatures,
    ) -> Dict[str, Any]:
        """
        Calculates composite similarity and per-signal breakdown.
        Returns a dictionary with total similarity (0.0 to 1.0),
        individual component scores, and independent matching signal count.
        """
        # ==============================================================
        # 1. PAYLOAD SYNTAX & MUTATION SIMILARITY
        # ==============================================================
        syntax_sim = 0.0
        both_empty = (features_a.payload_syntax_mask == "EMPTY_PAYLOAD" and features_b.payload_syntax_mask == "EMPTY_PAYLOAD")

        if both_empty:
            # Both are empty benign requests; neutral low score to prevent false clustering
            syntax_sim = 0.20
        else:
            token_match = 1.0 if features_a.payload_token_shape == features_b.payload_token_shape and features_a.payload_token_shape != "GENERIC_STRUCTURE" else 0.0
            
            # Syntax mask bigram similarity
            mask_a = list(features_a.payload_syntax_mask)
            mask_b = list(features_b.payload_syntax_mask)
            mask_sim = self.sequence_similarity(mask_a, mask_b)

            # Mutation characteristics overlap
            mut_a = set(features_a.mutation_characteristics)
            mut_b = set(features_b.mutation_characteristics)
            mut_sim = self.jaccard_similarity(mut_a, mut_b) if (mut_a or mut_b) else (0.5 if token_match > 0 else 0.0)

            # Entropy proximity
            ent_diff = abs(features_a.payload_entropy - features_b.payload_entropy)
            ent_sim = max(0.0, 1.0 - (ent_diff / 4.0))

            syntax_sim = (token_match * 0.40) + (mask_sim * 0.35) + (mut_sim * 0.15) + (ent_sim * 0.10)

        # ==============================================================
        # 2. HTTP HEADER NAMES & ORDERING SIMILARITY
        # ==============================================================
        header_sim = self.sequence_similarity(
            features_a.header_names_ordered,
            features_b.header_names_ordered
        )

        # ==============================================================
        # 3. ATTACK PATTERN & DETECTED INDICATOR SIMILARITY
        # ==============================================================
        attack_sim = 0.0
        both_normal = (
            features_a.detection_category in ("Normal Request", "None", "")
            and features_b.detection_category in ("Normal Request", "None", "")
        )

        if both_normal:
            attack_sim = 0.0  # Normal requests have 0 attack similarity
        elif features_a.detection_category == features_b.detection_category:
            attack_sim = 0.60
            # Check indicator label overlap
            inds_a = set(features_a.detection_indicators)
            inds_b = set(features_b.detection_indicators)
            if inds_a and inds_b:
                attack_sim += 0.40 * self.jaccard_similarity(inds_a, inds_b)
            else:
                attack_sim += 0.20
        else:
            # Different attack categories (e.g. SQLi vs XSS) have very low similarity
            attack_sim = 0.0

        # ==============================================================
        # 4. ENDPOINT & METHOD ALIGNMENT
        # ==============================================================
        endpoint_sim = 0.0
        if features_a.method == features_b.method:
            endpoint_sim += 0.30
        if features_a.endpoint_category == features_b.endpoint_category:
            endpoint_sim += 0.40
        if features_a.normalized_path == features_b.normalized_path:
            endpoint_sim += 0.30
        elif features_a.path_depth == features_b.path_depth:
            endpoint_sim += 0.15

        # ==============================================================
        # 5. USER-AGENT FAMILY & TIMING INTERVAL CADENCE
        # ==============================================================
        ua_sim = 0.0
        if features_a.user_agent_category == features_b.user_agent_category and features_a.user_agent_category != "EMPTY_OR_ABSENT":
            ua_sim = 0.70
            ent_diff = abs(features_a.user_agent_entropy - features_b.user_agent_entropy)
            if ent_diff < 0.5:
                ua_sim += 0.30

        # Timing consistency (if both have timing delta recorded)
        timing_sim = 0.5  # Neutral default
        if features_a.timing_delta > 0 and features_b.timing_delta > 0:
            diff = abs(features_a.timing_delta - features_b.timing_delta)
            avg = (features_a.timing_delta + features_b.timing_delta) / 2.0
            ratio = diff / max(avg, 0.1)
            timing_sim = max(0.0, 1.0 - min(1.0, ratio))

        ua_timing_combined = (ua_sim * 0.7) + (timing_sim * 0.3)

        # ==============================================================
        # TLS FINGERPRINT BONUS (IF TRUSTED REVERSE PROXY FORWARDED)
        # ==============================================================
        tls_bonus = 0.0
        if (
            features_a.tls_fingerprint
            and features_b.tls_fingerprint
            and features_a.tls_fingerprint == features_b.tls_fingerprint
        ):
            tls_bonus = 0.10

        # ==============================================================
        # COMPOSITE WEIGHTED SCORE
        # ==============================================================
        composite = (
            (self.w_syntax * syntax_sim)
            + (self.w_headers * header_sim)
            + (self.w_attack * attack_sim)
            + (self.w_endpoint * endpoint_sim)
            + (self.w_ua_timing * ua_timing_combined)
            + tls_bonus
        )
        composite = min(1.0, max(0.0, composite))

        # ==============================================================
        # ANTI-COLLISION & INDEPENDENT SIGNAL COUNTING
        # ==============================================================
        # Count independent strong matching signals
        independent_signals = []
        if syntax_sim >= 0.70 and not both_empty:
            independent_signals.append("PAYLOAD_SYNTAX_MATCH")
        if header_sim >= 0.80:
            independent_signals.append("HEADER_ORDER_MATCH")
        if attack_sim >= 0.75:
            independent_signals.append("ATTACK_SIGNATURE_MATCH")
        if endpoint_sim >= 0.70:
            independent_signals.append("ENDPOINT_STRUCTURE_MATCH")
        if len(features_a.mutation_characteristics) > 0 and set(features_a.mutation_characteristics).intersection(set(features_b.mutation_characteristics)):
            independent_signals.append("EXPLOIT_MUTATION_MATCH")
        if tls_bonus > 0:
            independent_signals.append("TLS_FINGERPRINT_MATCH")

        # Crucial safeguard:
        # If requests are benign normal traffic (no attack signals, no exploit mutations),
        # cap composite score to prevent accidental clustering of legitimate users
        # just because they use the same standard browser.
        if both_normal and len(independent_signals) < 2:
            composite = min(composite, 0.35)

        return {
            "similarity_score": round(composite, 4),
            "percentage": round(composite * 100, 1),
            "breakdown": {
                "syntax_similarity": round(syntax_sim, 3),
                "header_similarity": round(header_sim, 3),
                "attack_similarity": round(attack_sim, 3),
                "endpoint_similarity": round(endpoint_sim, 3),
                "client_timing_similarity": round(ua_timing_combined, 3),
                "tls_bonus": round(tls_bonus, 3),
            },
            "independent_signals": independent_signals,
            "signal_count": len(independent_signals),
        }
