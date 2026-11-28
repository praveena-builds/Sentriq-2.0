"""
SENTRIQ 2.0 – Impact Analysis: Evidence Collector
Extracts non-sensitive forensic evidence from stored security events.

DESIGN PRINCIPLES:
- Read-only access to db_manager.in_memory_events — no writes.
- Only non-sensitive metadata fields are collected.
- Passwords, cookies, tokens, auth headers, and encrypted payload
  contents are NEVER collected or returned.
- Returns a structured EvidenceBundle with a confidence score
  reflecting the completeness of available evidence.
"""

import datetime
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


# ===========================================================================
# DATA STRUCTURES
# ===========================================================================

@dataclass
class MatchedIndicator:
    """A rule match indicator from the detection engine."""
    indicator_type: str
    label: str
    matched_text: str
    weight: float


@dataclass
class AnomalyFlag:
    """An anomaly signal from the behavioral detector."""
    factor: str
    detail: str
    severity_contrib: float


@dataclass
class EvidenceBundle:
    """
    A structured collection of non-sensitive evidence fields
    extracted from a single security event.

    Fields included:
        - Event metadata (ID, timestamps, source, URL, method)
        - Attack classification (type, severity, risk_score)
        - Detection artifacts (rule matches, anomaly flags, ML verdict)
        - Action and status (what was done about the event)
        - Fingerprint context (cluster association if available)

    Fields intentionally excluded:
        - encrypted_payload contents (forensic packet cipher)
        - Any decoded request body, passwords, tokens, or cookies
    """
    # --- Event identity ---
    event_id: int
    timestamp: str
    event_source: str                   # REAL_HTTP / REAL_LOG / SIMULATOR

    # --- Network metadata ---
    source_ip: str
    request_url: str
    request_method: str
    user_agent: str

    # --- Attack classification ---
    attack_type: str
    severity: str
    risk_score: float
    detection_method: str
    detection_reason: str

    # --- Rule engine evidence ---
    matched_indicators: List[MatchedIndicator] = field(default_factory=list)
    has_rule_match: bool = False

    # --- Anomaly detector evidence ---
    anomaly_flags: List[AnomalyFlag] = field(default_factory=list)
    has_anomaly: bool = False

    # --- ML evidence ---
    ml_anomaly: bool = False
    ml_anomaly_score: float = 0.0

    # --- Response action ---
    action_taken: str = "MONITORED"     # MONITORED / FLAGGED / QUARANTINED / BLOCKED
    status: str = "RESOLVED"

    # --- Fingerprint context (optional) ---
    fingerprint_id: Optional[str] = None
    fingerprint_confidence: Optional[str] = None
    fingerprint_similarity: Optional[float] = None
    correlated_ips_count: int = 1

    # --- Evidence quality ---
    confidence_score: float = 0.0       # 0.0–1.0: how complete the evidence is
    evidence_sources: List[str] = field(default_factory=list)   # which signals contributed


# ===========================================================================
# EVIDENCE COLLECTOR
# ===========================================================================

class EvidenceCollector:
    """
    Extracts structured, non-sensitive evidence from stored security events.

    Operates read-only on db_manager.in_memory_events.
    Does not modify, delete, or add any events.
    """

    # Fields that are explicitly excluded from collection
    _EXCLUDED_FIELDS = {
        "encrypted_payload",   # AES-256-GCM ciphertext — never expose
        "decrypted_payload",   # Decrypted plaintext — never expose
        "password",
        "token",
        "cookie",
        "authorization",
        "body",                # May contain sensitive POST data
    }

    def collect(self, event: Dict[str, Any]) -> Optional[EvidenceBundle]:
        """
        Extracts evidence from a single event dictionary.

        Args:
            event: A raw event dict from db_manager.in_memory_events.

        Returns:
            EvidenceBundle if event is valid, None if event is missing
            required fields (event_id).
        """
        if not event or not event.get("id"):
            return None

        event_id = int(event.get("id", 0))

        # --- Extract rule engine matches ---
        raw_indicators = event.get("matched_indicators", []) or []
        matched_indicators = []
        for ind in raw_indicators:
            if isinstance(ind, dict):
                matched_indicators.append(MatchedIndicator(
                    indicator_type=str(ind.get("type", "")),
                    label=str(ind.get("label", "")),
                    matched_text=str(ind.get("matched_text", ind.get("matchedText", ""))),
                    weight=float(ind.get("weight", 0))
                ))

        # --- Extract anomaly flags ---
        raw_flags = event.get("anomaly_flags", []) or []
        anomaly_flags = []
        for flag in raw_flags:
            if isinstance(flag, dict):
                anomaly_flags.append(AnomalyFlag(
                    factor=str(flag.get("factor", "")),
                    detail=str(flag.get("detail", "")),
                    severity_contrib=float(flag.get("severity_contrib",
                                                     flag.get("severityContrib", 0)))
                ))

        has_rule_match = bool(matched_indicators)
        has_anomaly = bool(anomaly_flags)
        ml_anomaly = bool(event.get("ml_anomaly", False))
        ml_score = float(event.get("ml_anomaly_score", 0))
        risk_score = float(event.get("risk_score", 0))
        action_taken = str(event.get("action_taken", "MONITORED"))

        # --- Determine evidence sources and confidence ---
        evidence_sources = []
        confidence = 0.0

        if has_rule_match:
            evidence_sources.append("Rule Engine Match")
            confidence += 0.4

        if has_anomaly:
            evidence_sources.append("Behavioral Anomaly Detector")
            confidence += 0.2

        if ml_anomaly:
            evidence_sources.append("Isolation Forest ML")
            confidence += 0.2

        if action_taken in ("BLOCKED", "QUARANTINED"):
            evidence_sources.append("Automated Mitigation Action")
            confidence += 0.1

        if risk_score >= 70:
            evidence_sources.append("High Risk Score")
            confidence += 0.1
        elif risk_score >= 30:
            evidence_sources.append("Moderate Risk Score")
            confidence += 0.05

        confidence = min(1.0, round(confidence, 2))

        return EvidenceBundle(
            event_id=event_id,
            timestamp=str(event.get("timestamp", "")),
            event_source=str(event.get("event_source", "SIMULATOR")),
            source_ip=str(event.get("source_ip", "")),
            request_url=str(event.get("request_url", "/")),
            request_method=str(event.get("request_method", "GET")),
            user_agent=str(event.get("user_agent", "")),
            attack_type=str(event.get("attack_type", "Normal Request")),
            severity=str(event.get("severity", "LOW")),
            risk_score=risk_score,
            detection_method=str(event.get("detection_method", "RULE_BASED")),
            detection_reason=str(event.get("detection_reason", "")),
            matched_indicators=matched_indicators,
            has_rule_match=has_rule_match,
            anomaly_flags=anomaly_flags,
            has_anomaly=has_anomaly,
            ml_anomaly=ml_anomaly,
            ml_anomaly_score=ml_score,
            action_taken=action_taken,
            status=str(event.get("status", "RESOLVED")),
            fingerprint_id=event.get("fingerprint_id"),
            fingerprint_confidence=event.get("fingerprint_confidence"),
            fingerprint_similarity=event.get("fingerprint_similarity"),
            correlated_ips_count=int(event.get("correlated_ips_count", 1)),
            confidence_score=confidence,
            evidence_sources=evidence_sources
        )

    def collect_by_id(self, event_id: int, events_store: List[Dict]) -> Optional[EvidenceBundle]:
        """
        Finds and collects evidence for a specific event ID.

        Args:
            event_id: The integer ID of the target event.
            events_store: The in-memory events list from db_manager.

        Returns:
            EvidenceBundle if event found and valid, None otherwise.
        """
        event = next(
            (e for e in events_store if e.get("id") == event_id),
            None
        )
        if not event:
            return None
        return self.collect(event)

    def collect_all(self, events_store: List[Dict],
                    limit: int = 100) -> List[EvidenceBundle]:
        """
        Collects evidence bundles for all events in the store,
        up to the specified limit.

        Args:
            events_store: The in-memory events list from db_manager.
            limit: Maximum number of events to process.

        Returns:
            List of EvidenceBundle objects (skips None results).
        """
        results = []
        for event in events_store[:limit]:
            bundle = self.collect(event)
            if bundle:
                results.append(bundle)
        return results


# Module-level singleton
evidence_collector = EvidenceCollector()
