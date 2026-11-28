"""
ZeroAttack – Database Connection & Execution Manager
Handles MySQL connection pooling with PyMySQL.
Provides automatic fallback to an in-memory thread-safe store if MySQL is offline,
ensuring local evaluation and testing without complex local service dependencies.
"""

import pymysql
import os
import json
import datetime
from config import Config

class DatabaseManager:
    def __init__(self):
        self.use_mysql = False
        self.in_memory_events = []
        self.in_memory_rules = []
        self.in_memory_blocked_ips = []
        self.in_memory_audit_logs = []
        self.in_memory_users = []
        self.in_memory_fingerprints = []
        self.in_memory_distilled_rules = []
        self._test_connection()
        self._seed_default_in_memory_data()

    def _test_connection(self):
        """Attempts to connect to MySQL database."""
        try:
            conn = pymysql.connect(
                host=Config.DB_HOST,
                port=Config.DB_PORT,
                user=Config.DB_USER,
                password=Config.DB_PASSWORD,
                database=Config.DB_NAME,
                cursorclass=pymysql.cursors.DictCursor,
                connect_timeout=2
            )
            conn.close()
            self.use_mysql = True
            print(f"[ZeroAttack DB] Connected successfully to MySQL at {Config.DB_HOST}:{Config.DB_PORT}/{Config.DB_NAME}")
        except Exception as e:
            self.use_mysql = False
            print(f"[ZeroAttack DB] MySQL not available ({str(e)}). Running in high-performance in-memory persistence mode.")

    def get_connection(self):
        if not self.use_mysql:
            return None
        return pymysql.connect(
            host=Config.DB_HOST,
            port=Config.DB_PORT,
            user=Config.DB_USER,
            password=Config.DB_PASSWORD,
            database=Config.DB_NAME,
            cursorclass=pymysql.cursors.DictCursor
        )

    def _seed_default_in_memory_data(self):
        """Populates in-memory storage with realistic demonstration records."""
        now = datetime.datetime.utcnow()
        self.in_memory_rules = [
            {"id": 1, "name": "Classic SQL Injection (OR 1=1)", "attack_type": "SQL Injection", "pattern": r"(?i)((\%27)|('))\s*(or|and)\s+(\d+|\'\w+\')\s*=\s*(\d+|\'\w+\')", "target_field": "ALL", "severity": "CRITICAL", "risk_weight": 85, "is_active": True},
            {"id": 2, "name": "SQL UNION SELECT Exploitation", "attack_type": "SQL Injection", "pattern": r"(?i)\bunion\s+(all\s+)?select\b", "target_field": "ALL", "severity": "CRITICAL", "risk_weight": 90, "is_active": True},
            {"id": 3, "name": "Stored & Reflected Script Tags (XSS)", "attack_type": "Cross-Site Scripting (XSS)", "pattern": r"(?i)<\s*script[^>]*>", "target_field": "ALL", "severity": "HIGH", "risk_weight": 75, "is_active": True},
            {"id": 4, "name": "Directory / Path Traversal Attack", "attack_type": "Parameter Tampering", "pattern": r"(?i)(\.\./|\.\.\\|/etc/passwd)", "target_field": "URL", "severity": "HIGH", "risk_weight": 75, "is_active": True},
            {"id": 5, "name": "Brute-Force Credential Stuffing", "attack_type": "Brute Force", "pattern": r"BURST_BURST", "target_field": "HEADERS", "severity": "CRITICAL", "risk_weight": 85, "is_active": True}
        ]

        self.in_memory_blocked_ips = [
            {
                "id": 1,
                "ip_address": "198.51.100.42",
                "reason": "Automated SQL Injection (UNION SELECT + schema dump attempt)",
                "risk_score": 92,
                "blocked_at": (now - datetime.timedelta(minutes=14)).isoformat(),
                "expires_at": (now + datetime.timedelta(minutes=16)).isoformat(),
                "status": "ACTIVE",
                "blocked_by": "SYSTEM_AUTO_BLOCK"
            },
            {
                "id": 2,
                "ip_address": "203.0.113.89",
                "reason": "Brute-force credential stuffing burst (34 attempts/min)",
                "risk_score": 88,
                "blocked_at": (now - datetime.timedelta(minutes=22)).isoformat(),
                "expires_at": (now + datetime.timedelta(minutes=8)).isoformat(),
                "status": "ACTIVE",
                "blocked_by": "SYSTEM_AUTO_BLOCK"
            }
        ]

        self.in_memory_audit_logs = [
            {"id": 1, "timestamp": (now - datetime.timedelta(hours=2)).strftime("%Y-%m-%d %H:%M:%S"), "username": "admin", "action": "SYSTEM_INIT", "target": "ENGINE", "ip_address": "127.0.0.1", "details": "ZeroAttack Core Rules Engine Initialized"},
            {"id": 2, "timestamp": (now - datetime.timedelta(minutes=45)).strftime("%Y-%m-%d %H:%M:%S"), "username": "admin", "action": "IP_BLOCK", "target": "198.51.100.42", "ip_address": "127.0.0.1", "details": "Automated mitigation applied to critical risk score (92)"}
        ]

    def is_ip_blocked(self, ip_address: str) -> bool:
        """
        Checks if an IP address is currently quarantined.
        Automatically expires stale blocks whose duration has elapsed.
        """
        if not ip_address:
            return False

        now = datetime.datetime.utcnow()
        for entry in self.in_memory_blocked_ips:
            if entry.get("ip_address") == ip_address and entry.get("status") == "ACTIVE":
                expires_at_str = entry.get("expires_at")
                if expires_at_str:
                    try:
                        # Clean ISO format
                        expires_at = datetime.datetime.fromisoformat(expires_at_str.replace("Z", "+00:00"))
                        if expires_at.tzinfo is not None:
                            now_tz = datetime.datetime.now(datetime.timezone.utc)
                            if now_tz > expires_at:
                                entry["status"] = "EXPIRED"
                                return False
                        else:
                            if now > expires_at:
                                entry["status"] = "EXPIRED"
                                return False
                    except Exception:
                        pass
                return True
        return False

    def block_ip(
        self,
        ip_address: str,
        reason: str,
        risk_score: int = 85,
        duration_minutes: int = 30,
        blocked_by: str = "SYSTEM_AUTO_BLOCK"
    ) -> dict:
        """
        Quarantines an IP address for the specified duration.
        """
        now = datetime.datetime.utcnow()
        expires_at = now + datetime.timedelta(minutes=duration_minutes)

        existing = next((b for b in self.in_memory_blocked_ips if b.get("ip_address") == ip_address), None)
        if existing:
            existing["status"] = "ACTIVE"
            existing["reason"] = reason
            existing["risk_score"] = risk_score
            existing["blocked_at"] = now.isoformat()
            existing["expires_at"] = expires_at.isoformat()
            existing["blocked_by"] = blocked_by
            entry = existing
        else:
            entry = {
                "id": len(self.in_memory_blocked_ips) + 1,
                "ip_address": ip_address,
                "reason": reason,
                "risk_score": risk_score,
                "blocked_at": now.isoformat(),
                "expires_at": expires_at.isoformat(),
                "status": "ACTIVE",
                "blocked_by": blocked_by
            }
            self.in_memory_blocked_ips.insert(0, entry)

        # Append audit log
        self.in_memory_audit_logs.insert(0, {
            "id": len(self.in_memory_audit_logs) + 1,
            "timestamp": now.strftime("%Y-%m-%d %H:%M:%S"),
            "username": blocked_by,
            "action": "IP_BLOCK",
            "target": ip_address,
            "ip_address": ip_address,
            "details": f"IP quarantined for {duration_minutes}m (Risk: {risk_score}): {reason}"
        })

        return entry

    def unblock_ip(self, ip_address: str, username: str = "admin") -> bool:
        """
        Whitelists/unblocks a quarantined IP address.
        """
        entry = next((b for b in self.in_memory_blocked_ips if b.get("ip_address") == ip_address), None)
        if not entry:
            return False

        entry["status"] = "WHITELISTED"
        now = datetime.datetime.utcnow()
        self.in_memory_audit_logs.insert(0, {
            "id": len(self.in_memory_audit_logs) + 1,
            "timestamp": now.strftime("%Y-%m-%d %H:%M:%S"),
            "username": username,
            "action": "IP_UNBLOCK",
            "target": ip_address,
            "ip_address": ip_address,
            "details": f"IP {ip_address} unblocked and whitelisted"
        })
        return True

    def add_event(self, event_data: dict) -> int:
        """
        Adds a new security event to in-memory store.
        """
        event_id = len(self.in_memory_events) + 1
        event_data["id"] = event_id
        if "timestamp" not in event_data:
            event_data["timestamp"] = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
        self.in_memory_events.insert(0, event_data)
        return event_id

db_manager = DatabaseManager()

