"""
SENTRIQ 2.0 – Event Normalizer
Extracts standardized, privacy-preserving security event records and maps them
to analytical multi-stage attack phases without sensitive credential collection.
"""

import datetime
import hashlib
import re
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from .models import AttackStage, StageClassification, TimestampProvenance


class NormalizedSecurityEvent:
    """Standardized representation of a security incident for graph modeling."""

    def __init__(
        self,
        event_id: int,
        timestamp_str: str,
        timestamp_epoch: float,
        source_ip: str,
        method: str,
        url: str,
        normalized_endpoint: str,
        attack_type: str,
        risk_score: int,
        severity: str,
        action_taken: str,
        detection_reason: str,
        matched_indicators: List[Dict[str, Any]],
        stage: AttackStage,
        classification: StageClassification,
        fingerprint_id: Optional[str] = None,
        session_id: Optional[str] = None,
        user_agent_category: str = "GENERIC_BROWSER",
        raw_event: Optional[Dict[str, Any]] = None,
        timestamp_provenance: TimestampProvenance = TimestampProvenance.OBSERVED,
    ):
        self.event_id = event_id
        self.timestamp_str = timestamp_str
        self.timestamp_epoch = timestamp_epoch
        self.source_ip = source_ip
        self.method = method.upper()
        self.url = url
        self.normalized_endpoint = normalized_endpoint
        self.attack_type = attack_type
        self.risk_score = risk_score
        self.severity = severity.upper()
        self.action_taken = action_taken.upper()
        self.detection_reason = detection_reason
        self.matched_indicators = matched_indicators
        self.stage = stage
        self.classification = classification
        self.fingerprint_id = fingerprint_id
        self.session_id = session_id
        self.user_agent_category = user_agent_category
        self.raw_event = raw_event or {}
        self.timestamp_provenance = timestamp_provenance

    @property
    def is_timestamp_fallback(self) -> bool:
        """True if timestamp was generated from fallback clock rather than observed event telemetry."""
        return self.timestamp_provenance == TimestampProvenance.FALLBACK

    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp_str,
            "timestamp_epoch": self.timestamp_epoch,
            "timestamp_provenance": self.timestamp_provenance.value,
            "is_timestamp_fallback": self.is_timestamp_fallback,
            "source_ip": self.source_ip,
            "method": self.method,
            "url": self.url,
            "normalized_endpoint": self.normalized_endpoint,
            "attack_type": self.attack_type,
            "risk_score": self.risk_score,
            "severity": self.severity,
            "action_taken": self.action_taken,
            "detection_reason": self.detection_reason,
            "matched_indicators": self.matched_indicators,
            "stage": self.stage.value,
            "stage_display": self.stage.display_name,
            "classification": self.classification.value,
            "fingerprint_id": self.fingerprint_id,
            "session_id": self.session_id,
            "user_agent_category": self.user_agent_category,
        }


class EventNormalizer:
    """Normalizes heterogeneous events from log collectors, simulators, and live WAF."""

    @staticmethod
    def parse_timestamp(ts_value: Any) -> tuple[str, float, TimestampProvenance]:
        """Safely parses timestamps into formatted UTC string, epoch seconds, and provenance flag."""
        if not ts_value:
            now = datetime.datetime.now(datetime.timezone.utc)
            return now.strftime("%Y-%m-%d %H:%M:%S"), now.timestamp(), TimestampProvenance.FALLBACK

        if isinstance(ts_value, (int, float)):
            try:
                dt = datetime.datetime.fromtimestamp(ts_value, tz=datetime.timezone.utc)
                return dt.strftime("%Y-%m-%d %H:%M:%S"), float(ts_value), TimestampProvenance.OBSERVED
            except (ValueError, OverflowError, OSError):
                now = datetime.datetime.now(datetime.timezone.utc)
                return now.strftime("%Y-%m-%d %H:%M:%S"), now.timestamp(), TimestampProvenance.FALLBACK

        ts_str = str(ts_value).strip()
        formats = [
            "%Y-%m-%d %H:%M:%S",
            "%Y-%m-%dT%H:%M:%S",
            "%Y-%m-%dT%H:%M:%SZ",
            "%Y-%m-%d %H:%M:%S.%f",
            "%Y-%m-%dT%H:%M:%S.%f",
            "%Y-%m-%dT%H:%M:%S.%fZ",
        ]
        clean_str = ts_str.split("+")[0]
        for fmt in formats:
            try:
                dt = datetime.datetime.strptime(clean_str, fmt)
                dt = dt.replace(tzinfo=datetime.timezone.utc)
                return dt.strftime("%Y-%m-%d %H:%M:%S"), dt.timestamp(), TimestampProvenance.OBSERVED
            except ValueError:
                continue

        # Fallback to current UTC if unparseable
        now = datetime.datetime.now(datetime.timezone.utc)
        return now.strftime("%Y-%m-%d %H:%M:%S"), now.timestamp(), TimestampProvenance.FALLBACK

    @staticmethod
    def normalize_endpoint(url: str) -> str:
        """Strips query parameters and groups REST endpoints into canonical paths."""
        if not url:
            return "/"
        parsed = urlparse(url)
        path = parsed.path or "/"
        segments = [s for s in path.split("/") if s]
        if not segments:
            return "/"
        # Group dynamic numeric IDs: /api/events/14 -> /api/events/:id
        normalized = []
        for seg in segments:
            if seg.isdigit() or len(seg) >= 32:
                normalized.append(":id")
            else:
                normalized.append(seg)
        return "/" + "/".join(normalized)

    @classmethod
    def map_to_attack_stage(
        cls,
        attack_type: str,
        url: str,
        indicators: List[Dict[str, Any]],
        method: str = "GET",
        risk_score: int = 0
    ) -> AttackStage:
        """
        Maps a security event to one of the 6 analytical attack stages.
        Carefully evaluates attack detection evidence and payload indicators
        before generic endpoint matching to avoid stage shadowing.
        """
        atk_lower = (attack_type or "").lower()
        url_lower = (url or "").lower()
        method_upper = (method or "GET").upper()

        labels = " ".join([ind.get("label", "") + " " + ind.get("matched_text", "") for ind in indicators]).lower()

        # 1. DATA EXFILTRATION INDICATORS (Exfiltration / Extraction payloads)
        if (
            "union select" in labels
            or "union all select" in labels
            or "data extraction" in labels
            or "schema dump" in labels
            or (atk_lower == "sql injection" and "select" in labels and ("from" in labels or "pass" in labels))
        ):
            return AttackStage.DATA_EXFILTRATION

        # 2. PRIVILEGE ESCALATION ATTEMPTS (Role elevation, admin override, stacked commands)
        if (
            "administrative role override" in labels
            or "privilege" in labels
            or "is_admin" in url_lower
            or "isadmin" in url_lower
            or "role=admin" in url_lower
            or "stacked query" in labels
            or ("grant" in labels or "exec" in labels or "truncate" in labels)
        ):
            return AttackStage.PRIVILEGE_ESCALATION

        # 3. AUTHENTICATION ABUSE (Credential attacks, login brute force)
        if (
            "brute force" in atk_lower
            or "credential" in atk_lower
            or "burst" in labels
            or "/login" in url_lower
            or "/auth" in url_lower
            or "/token" in url_lower
            or (method_upper == "POST" and ("password" in url_lower or "auth" in url_lower))
        ):
            return AttackStage.AUTHENTICATION_ABUSE

        # 4. RECONNAISSANCE (Probes, scanners, directory traversal, schema enumeration)
        if (
            "scanner" in labels
            or "schema reconnaissance" in labels
            or "information_schema" in labels
            or "directory traversal" in labels
            or "traversal" in labels
            or "path token" in labels
            or "enumeration" in labels
            or "nikto" in labels
            or "sqlmap" in labels
            or "../" in url_lower
            or "..\\" in url_lower
            or atk_lower in ("scanner", "enumeration")
        ):
            return AttackStage.RECONNAISSANCE

        # 5. INITIAL ACCESS ATTEMPTS (Exploitation of web input: SQLi tautology, XSS, parameter tampering)
        if (
            "boolean-based tautology" in labels
            or "script tag" in labels
            or "dom event" in labels
            or "payload" in labels
            or atk_lower in ("sql injection", "cross-site scripting (xss)", "parameter tampering")
        ):
            return AttackStage.INITIAL_ACCESS

        # 6. SENSITIVE RESOURCE ACCESS (Direct object access to sensitive files or administrative endpoints without exploit payloads)
        if (
            "/etc/passwd" in labels
            or "/etc/shadow" in labels
            or "win.ini" in labels
            or "boot.ini" in labels
            or "sensitive file probe" in labels
            or "/api/admin" in url_lower
            or "/api/users" in url_lower
            or "/download" in url_lower
            or "/backup" in url_lower
        ):
            return AttackStage.SENSITIVE_RESOURCE_ACCESS

        if atk_lower in ("normal request", "none", ""):
            return AttackStage.UNKNOWN

        return AttackStage.INITIAL_ACCESS

    @classmethod
    def normalize(cls, raw: Dict[str, Any]) -> NormalizedSecurityEvent:
        """Converts raw event dictionary into strongly validated NormalizedSecurityEvent."""
        event_id = int(raw.get("id") or raw.get("event_id") or 0)
        ts_str, ts_epoch, provenance = cls.parse_timestamp(raw.get("timestamp") or raw.get("source_timestamp"))
        source_ip = raw.get("source_ip", "127.0.0.1")
        method = raw.get("request_method") or raw.get("method") or "GET"
        url = raw.get("request_url") or raw.get("url") or "/"
        normalized_endpoint = cls.normalize_endpoint(url)
        attack_type = raw.get("attack_type") or "Normal Request"
        risk_score = int(raw.get("risk_score") or 0)
        severity = raw.get("severity") or "LOW"
        action_taken = raw.get("action_taken") or ("BLOCKED" if risk_score >= 80 else "MONITORED")
        detection_reason = raw.get("detection_reason") or ""
        matched_indicators = raw.get("matched_indicators") or []
        fingerprint_id = raw.get("fingerprint_id")

        # Classify analytical attack stage
        stage = cls.map_to_attack_stage(
            attack_type=attack_type,
            url=url,
            indicators=matched_indicators,
            method=method,
            risk_score=risk_score
        )

        # Distinguish observed vs confirmed outcome vs unknown
        if action_taken in ("BLOCKED", "QUARANTINED"):
            classification = StageClassification.CONFIRMED_OUTCOME
        elif attack_type != "Normal Request" or risk_score >= 30:
            classification = StageClassification.OBSERVED
        else:
            classification = StageClassification.UNKNOWN_ACTIVITY

        # Safe session token extraction (never stores cookies or auth tokens)
        session_id = raw.get("session_id")
        if not session_id and raw.get("headers"):
            # Derive deterministic session hash only if a non-sensitive session cookie exists
            cookie = raw["headers"].get("Cookie", "") or raw["headers"].get("cookie", "")
            if "session=" in cookie:
                m = re.search(r"session=([a-zA-Z0-9_\-]+)", cookie)
                if m:
                    session_id = f"sess_{hashlib.sha256(m.group(1).encode()).hexdigest()[:12]}"

        # User-agent category
        ua = raw.get("user_agent", "")
        if any(tool in ua.lower() for tool in ("sqlmap", "nikto", "nmap", "gobuster", "curl", "python")):
            ua_cat = "AUTOMATED_TOOL"
        elif "mobile" in ua.lower():
            ua_cat = "MOBILE_BROWSER"
        else:
            ua_cat = "DESKTOP_BROWSER"

        return NormalizedSecurityEvent(
            event_id=event_id,
            timestamp_str=ts_str,
            timestamp_epoch=ts_epoch,
            source_ip=source_ip,
            method=method,
            url=url,
            normalized_endpoint=normalized_endpoint,
            attack_type=attack_type,
            risk_score=risk_score,
            severity=severity,
            action_taken=action_taken,
            detection_reason=detection_reason,
            matched_indicators=matched_indicators,
            stage=stage,
            classification=classification,
            fingerprint_id=fingerprint_id,
            session_id=session_id,
            user_agent_category=ua_cat,
            raw_event=raw,
            timestamp_provenance=provenance
        )
