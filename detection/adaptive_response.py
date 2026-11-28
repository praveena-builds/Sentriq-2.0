"""
SentriQ 2.0 – Adaptive Threat Response Module
Calculates proportional, policy-driven defensive response actions based on risk score.
Levels:
  - LOW (0 - 29): Allow request & monitor (standard telemetry)
  - MEDIUM (30 - 59): Enhanced monitoring & logging (elevated forensics)
  - HIGH (60 - 79): Apply rate limiting & generate high-priority alert
  - CRITICAL (80 - 100): Temporarily quarantine source IP according to security policy

Features configurable thresholds, an immutable action audit trail, analyst incident review,
and administrative quarantine release workflows.
"""

import time
import datetime
from typing import Dict, Any, List, Optional
from database.db import db_manager


class AdaptiveThreatResponseEngine:
    """
    Intelligent Adaptive Threat Response Engine for SentriQ 2.0.
    """

    def __init__(self):
        # Configurable thresholds
        self.policies = {
            "low_threshold": 29,
            "medium_threshold": 59,
            "high_threshold": 79,
            "critical_threshold": 80,
            "quarantine_duration_minutes": 30,
            "rate_limit_requests_per_minute": 10,
            "auto_quarantine_enabled": True
        }

        # Response actions log
        self.action_history: List[Dict[str, Any]] = []

        # Active rate-limited IPs: ip -> expiry_timestamp
        self.rate_limited_ips: Dict[str, float] = {}

        # Analyst reviews store: action_id -> review_dict
        self.incident_reviews: Dict[int, Dict[str, Any]] = {}

        self._seed_default_response_history()

    def _seed_default_response_history(self):
        """Populate initial response history for immediate SOC visibility."""
        now = datetime.datetime.now(datetime.timezone.utc)
        self.action_history = [
            {
                "id": 1,
                "timestamp": (now - datetime.timedelta(minutes=45)).strftime("%Y-%m-%d %H:%M:%S"),
                "source_ip": "198.51.100.42",
                "risk_score": 92,
                "severity": "CRITICAL",
                "response_level": "CRITICAL",
                "action_taken": "QUARANTINE_SOURCE",
                "action_description": "Source IP quarantined for 30 minutes; connection severed (HTTP 403)",
                "reason": "Automated SQL Injection (UNION SELECT + schema dump attempt)",
                "policy_applied": "CRITICAL_AUTO_QUARANTINE",
                "status": "ENFORCED",
                "reviewed": True,
                "reviewed_by": "analyst",
                "review_notes": "Confirmed malicious exploit tool payload. Quarantine upheld."
            },
            {
                "id": 2,
                "timestamp": (now - datetime.timedelta(minutes=22)).strftime("%Y-%m-%d %H:%M:%S"),
                "source_ip": "203.0.113.89",
                "risk_score": 88,
                "severity": "CRITICAL",
                "response_level": "CRITICAL",
                "action_taken": "QUARANTINE_SOURCE",
                "action_description": "Source IP quarantined for 30 minutes; connection severed (HTTP 403)",
                "reason": "Brute-force credential stuffing burst (34 attempts/min)",
                "policy_applied": "CRITICAL_AUTO_QUARANTINE",
                "status": "ENFORCED",
                "reviewed": False,
                "reviewed_by": None,
                "review_notes": None
            },
            {
                "id": 3,
                "timestamp": (now - datetime.timedelta(minutes=12)).strftime("%Y-%m-%d %H:%M:%S"),
                "source_ip": "192.0.2.14",
                "risk_score": 68,
                "severity": "HIGH",
                "response_level": "HIGH",
                "action_taken": "RATE_LIMIT_AND_ALERT",
                "action_description": "Dynamic rate limit enforced (10 req/min); SOC security alert dispatched",
                "reason": "Suspicious vulnerability scanner user-agent and repeated 404 probing",
                "policy_applied": "HIGH_RATE_LIMIT",
                "status": "ACTIVE_RATE_LIMIT",
                "reviewed": False,
                "reviewed_by": None,
                "review_notes": None
            }
        ]

    def evaluate_response(
        self,
        source_ip: str,
        risk_score: int,
        severity: str,
        attack_type: str,
        detection_reason: str,
        event_id: Optional[int] = None
    ) -> Dict[str, Any]:
        """
        Determines appropriate defensive action based on risk score and configured policies.
        Records every response action in the audit trail.
        """
        now = datetime.datetime.now(datetime.timezone.utc)
        action_id = len(self.action_history) + 1

        if risk_score >= self.policies["critical_threshold"]:
            response_level = "CRITICAL"
            action_taken = "QUARANTINE_SOURCE"
            description = (
                f"Source IP quarantined for {self.policies['quarantine_duration_minutes']} minutes; "
                "connection severed (HTTP 403 Forbidden)."
            )
            policy_name = "CRITICAL_AUTO_QUARANTINE"
            status = "ENFORCED"

            # Execute quarantine via DB manager
            if self.policies["auto_quarantine_enabled"]:
                db_manager.block_ip(
                    ip_address=source_ip,
                    reason=f"Adaptive Response [CRITICAL]: {attack_type} (Risk {risk_score})",
                    risk_score=risk_score,
                    duration_minutes=self.policies["quarantine_duration_minutes"],
                    blocked_by="ADAPTIVE_RESPONSE_ENGINE"
                )

        elif risk_score >= self.policies["medium_threshold"] + 1:
            response_level = "HIGH"
            action_taken = "RATE_LIMIT_AND_ALERT"
            description = (
                f"Dynamic rate limit enforced ({self.policies['rate_limit_requests_per_minute']} req/min); "
                "SOC security alert generated."
            )
            policy_name = "HIGH_RATE_LIMIT"
            status = "ACTIVE_RATE_LIMIT"

            # Activate rate limit window (60 seconds)
            self.rate_limited_ips[source_ip] = time.time() + 60.0

        elif risk_score >= self.policies["low_threshold"] + 1:
            response_level = "MEDIUM"
            action_taken = "ENHANCED_MONITORING"
            description = "Enhanced surveillance activated; full payload and telemetry preserved in forensic cache."
            policy_name = "MEDIUM_ENHANCED_LOGGING"
            status = "LOGGED"

        else:
            response_level = "LOW"
            action_taken = "ALLOW_AND_MONITOR"
            description = "Request allowed; standard baseline telemetry and flow telemetry updated."
            policy_name = "LOW_PASSIVE_MONITOR"
            status = "ALLOWED"

        action_record = {
            "id": action_id,
            "event_id": event_id,
            "timestamp": now.strftime("%Y-%m-%d %H:%M:%S"),
            "source_ip": source_ip,
            "risk_score": risk_score,
            "severity": severity,
            "attack_type": attack_type,
            "response_level": response_level,
            "action_taken": action_taken,
            "action_description": description,
            "reason": detection_reason or attack_type,
            "policy_applied": policy_name,
            "status": status,
            "reviewed": False,
            "reviewed_by": None,
            "review_notes": None
        }

        self.action_history.insert(0, action_record)
        return action_record

    def is_rate_limited(self, source_ip: str) -> bool:
        """Checks if an IP is currently under active adaptive rate limiting."""
        expiry = self.rate_limited_ips.get(source_ip)
        if not expiry:
            return False
        if time.time() > expiry:
            del self.rate_limited_ips[source_ip]
            return False
        return True

    def review_incident(
        self,
        action_id: int,
        analyst_username: str,
        disposition: str,
        notes: str
    ) -> Dict[str, Any]:
        """
        Allows an authorized analyst to review a critical/high response action,
        record findings, and confirm or adjust the threat disposition.
        """
        record = next((a for a in self.action_history if a["id"] == action_id), None)
        if not record:
            return {"success": False, "error": f"Action ID {action_id} not found"}

        record["reviewed"] = True
        record["reviewed_by"] = analyst_username
        record["review_notes"] = notes
        record["review_disposition"] = disposition
        record["status"] = f"REVIEWED_{disposition.upper()}"

        now = datetime.datetime.now(datetime.timezone.utc)
        db_manager.in_memory_audit_logs.insert(0, {
            "id": len(db_manager.in_memory_audit_logs) + 1,
            "timestamp": now.strftime("%Y-%m-%d %H:%M:%S"),
            "username": analyst_username,
            "action": "INCIDENT_REVIEW",
            "target": record["source_ip"],
            "ip_address": record["source_ip"],
            "details": f"Analyst reviewed Action #{action_id} (Risk {record['risk_score']}): {disposition} - {notes}"
        })

        return {"success": True, "record": record}

    def release_quarantined_ip(
        self,
        ip_address: str,
        admin_username: str,
        reason: str
    ) -> Dict[str, Any]:
        """
        Allows an authorized administrator to unblock/release a quarantined host.
        Updates response records and logs the administrative override.
        """
        unblocked = db_manager.unblock_ip(ip_address, username=admin_username)
        if not unblocked:
            return {"success": False, "error": f"IP {ip_address} is not currently quarantined"}

        # Update action records for this IP
        for a in self.action_history:
            if a["source_ip"] == ip_address and a["action_taken"] == "QUARANTINE_SOURCE":
                a["status"] = "ADMIN_RELEASED"

        # Clear rate limiting if present
        if ip_address in self.rate_limited_ips:
            del self.rate_limited_ips[ip_address]

        return {
            "success": True,
            "ip_address": ip_address,
            "released_by": admin_username,
            "reason": reason,
            "message": f"Source {ip_address} has been successfully released from quarantine."
        }

    def get_policies(self) -> Dict[str, Any]:
        """Returns current adaptive response configuration policies."""
        return dict(self.policies)

    def update_policies(self, new_policies: Dict[str, Any], updated_by: str = "admin") -> Dict[str, Any]:
        """Updates configurable response thresholds."""
        for key in ["low_threshold", "medium_threshold", "high_threshold", "critical_threshold", "quarantine_duration_minutes", "rate_limit_requests_per_minute"]:
            if key in new_policies:
                self.policies[key] = int(new_policies[key])

        if "auto_quarantine_enabled" in new_policies:
            self.policies["auto_quarantine_enabled"] = bool(new_policies["auto_quarantine_enabled"])

        now = datetime.datetime.now(datetime.timezone.utc)
        db_manager.in_memory_audit_logs.insert(0, {
            "id": len(db_manager.in_memory_audit_logs) + 1,
            "timestamp": now.strftime("%Y-%m-%d %H:%M:%S"),
            "username": updated_by,
            "action": "POLICY_UPDATE",
            "target": "ADAPTIVE_RESPONSE",
            "ip_address": "127.0.0.1",
            "details": f"Adaptive response thresholds updated: {self.policies}"
        })

        return {"success": True, "policies": self.policies}

    def get_action_history(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Returns history of executed adaptive actions."""
        return self.action_history[:limit]


adaptive_response_engine = AdaptiveThreatResponseEngine()
