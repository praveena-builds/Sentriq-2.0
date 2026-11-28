"""
SENTRIQ 2.0 – Temporal Sequence Analyzer
Handles chronological ordering, out-of-order event ingestion, time delta calculations,
cadence detection (burst vs slow-and-low), and exponential temporal decay.
"""

import math
from typing import Dict, Any, List, Tuple
from .event_normalizer import NormalizedSecurityEvent


class TemporalAnalyzer:
    """Analyzes time-series relationships between security events."""

    def __init__(
        self,
        campaign_window_sec: float = 3600.0,    # 1 hour standard campaign window
        burst_threshold_sec: float = 3.0,       # <= 3s indicates automated tooling burst
        slow_low_threshold_sec: float = 300.0,  # >= 5m indicates deliberate stealth pacing
        decay_constant_tau: float = 1800.0      # 30-minute decay half-life
    ):
        self.campaign_window_sec = campaign_window_sec
        self.burst_threshold_sec = burst_threshold_sec
        self.slow_low_threshold_sec = slow_low_threshold_sec
        self.decay_constant_tau = decay_constant_tau

    def sort_events_chronologically(
        self, events: List[NormalizedSecurityEvent]
    ) -> List[NormalizedSecurityEvent]:
        """
        Sorts events strictly by timestamp epoch.
        Guarantees deterministic order even if events arrive out of sequence.
        """
        return sorted(events, key=lambda ev: (ev.timestamp_epoch, ev.event_id))

    def calculate_delta(
        self, event_a: NormalizedSecurityEvent, event_b: NormalizedSecurityEvent
    ) -> float:
        """Computes absolute time difference in seconds between two events."""
        return abs(event_b.timestamp_epoch - event_a.timestamp_epoch)

    def is_within_campaign_window(
        self, event_a: NormalizedSecurityEvent, event_b: NormalizedSecurityEvent
    ) -> bool:
        """Checks if two events fall within the campaign correlation time window."""
        return self.calculate_delta(event_a, event_b) <= self.campaign_window_sec

    def compute_temporal_score(self, delta_sec: float) -> float:
        """
        Computes exponential temporal proximity score (0.0 to 1.0).
        Closer events receive higher scores; older events decay smoothly.
        """
        if delta_sec < 0:
            delta_sec = abs(delta_sec)
        # Score decays with delta, bounded between 0.1 and 1.0 within the campaign window
        decay = math.exp(-delta_sec / self.decay_constant_tau)
        return max(0.05, min(1.0, decay))

    def evaluate_sequence_relationship(
        self, event_earlier: NormalizedSecurityEvent, event_later: NormalizedSecurityEvent
    ) -> Dict[str, Any]:
        """
        Evaluates the temporal relationship between an earlier and later event.
        Returns score, timing classification, and verifiable explanation.
        Strictly prevents artificial burst inflation on fallback timestamps.
        """
        # Distinguish observed vs fallback timestamp provenance
        if getattr(event_earlier, "is_timestamp_fallback", False) or getattr(event_later, "is_timestamp_fallback", False):
            return {
                "delta_seconds": 0.0,
                "is_chronological": False,
                "is_within_window": True,
                "temporal_score": 0.20,
                "cadence": "UNVERIFIED_TIMESTAMP",
                "explanation": (
                    f"Event #{event_earlier.event_id} or #{event_later.event_id} has unverified fallback timestamp. "
                    "Temporal proximity neutralized to baseline (0.20) to prevent artificial sequence inflation."
                ),
            }

        delta = event_later.timestamp_epoch - event_earlier.timestamp_epoch
        is_forward = delta >= 0
        abs_delta = abs(delta)
        in_window = abs_delta <= self.campaign_window_sec

        temporal_score = self.compute_temporal_score(abs_delta) if in_window else 0.05

        if abs_delta <= self.burst_threshold_sec:
            cadence = "AUTOMATED_BURST"
        elif abs_delta >= self.slow_low_threshold_sec:
            cadence = "SLOW_AND_LOW"
        else:
            cadence = "STANDARD_INTERACTIVE"

        explanation = (
            f"Event #{event_later.event_id} occurred {abs_delta:.1f}s after Event #{event_earlier.event_id} "
            f"({cadence.replace('_', ' ').lower()}), within the {int(self.campaign_window_sec/60)}m campaign window."
            if in_window
            else f"Time delta ({abs_delta:.1f}s) exceeds maximum campaign correlation window."
        )

        return {
            "delta_seconds": round(abs_delta, 2),
            "is_chronological": is_forward,
            "is_within_window": in_window,
            "temporal_score": round(temporal_score, 4),
            "cadence": cadence,
            "explanation": explanation,
        }
