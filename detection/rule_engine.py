"""
ZeroAttack – Rule Engine
Inspects HTTP request URLs, parameters, headers, and payloads against security rules.
"""

import re
import html
import urllib.parse
from typing import Dict, Any, List
from detection.attack_patterns import (
    SQL_INJECTION_PATTERNS,
    XSS_PATTERNS,
    PARAMETER_TAMPERING_PATTERNS,
    SCANNER_USER_AGENTS,
)

class RuleEngine:
    def __init__(self, custom_rules: List[Dict[str, Any]] = None):
        self.custom_rules = custom_rules or []
        self.distilled_rules: List[Dict[str, Any]] = []

    def register_distilled_rule(self, rule: Dict[str, Any]):
        """Registers an administrator-approved ML-distilled security rule."""
        if not any(r.get("id") == rule.get("id") for r in self.distilled_rules):
            self.distilled_rules.append(rule)

    def deactivate_distilled_rule(self, rule_id: str):
        """Deactivates and removes an ML-distilled rule from active inspection."""
        self.distilled_rules = [r for r in self.distilled_rules if r.get("id") != rule_id]

    def get_distilled_rules(self) -> List[Dict[str, Any]]:
        return self.distilled_rules

    def _normalize_payload(self, text: str) -> str:
        """
        Recursively decodes URL encodings (e.g. %252e%252e%252f -> ../),
        unescapes HTML entities (&lt; -> <), and strips null bytes.
        """
        if not text:
            return ""
        current = str(text)
        # Multi-pass URL unquote
        for _ in range(3):
            unquoted = urllib.parse.unquote(current)
            if unquoted == current:
                break
            current = unquoted
        # HTML unescape
        unescaped = html.unescape(current)
        # Clean null bytes
        cleaned = unescaped.replace("\x00", "")
        return cleaned

    def inspect_request(self, request_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Main inspection entry point.
        Analyzes:
          - IP Address
          - HTTP Method
          - Request URL
          - Parameters / Query string / Body
          - Headers / User-Agent
        """
        url = request_data.get("url", "")
        method = request_data.get("method", "GET").upper()
        params = request_data.get("parameters", "")
        headers = request_data.get("headers", {})
        user_agent = request_data.get("user_agent", "")
        body = request_data.get("body", "")

        norm_url = self._normalize_payload(url)
        norm_params = self._normalize_payload(str(params))
        norm_body = self._normalize_payload(str(body))
        decoded_url = norm_url
        decoded_params = norm_params
        
        # Build comprehensive inspection buffer
        slash_norm_url = norm_url.replace("\\", "/")
        slash_norm_params = norm_params.replace("\\", "/")
        combined_payload = f"{url} {norm_url} {slash_norm_url} {params} {norm_params} {slash_norm_params} {body} {norm_body}".strip()

        matched_indicators = []
        highest_rule_score = 0
        detected_attack_type = "None"


        # 1. SQL Injection Inspection
        for regex_pattern, label, weight in SQL_INJECTION_PATTERNS:
            match = re.search(regex_pattern, combined_payload)
            if match:
                matched_indicators.append({
                    "type": "SQL Injection",
                    "label": label,
                    "matched_text": match.group(0)[:80],
                    "weight": weight
                })
                if weight > highest_rule_score:
                    highest_rule_score = weight
                    detected_attack_type = "SQL Injection"

        # 2. XSS Inspection
        for regex_pattern, label, weight in XSS_PATTERNS:
            match = re.search(regex_pattern, combined_payload)
            if match:
                matched_indicators.append({
                    "type": "Cross-Site Scripting (XSS)",
                    "label": label,
                    "matched_text": match.group(0)[:80],
                    "weight": weight
                })
                if weight > highest_rule_score:
                    highest_rule_score = weight
                    detected_attack_type = "Cross-Site Scripting (XSS)"

        # 3. Parameter Tampering & Path Traversal
        for regex_pattern, label, weight in PARAMETER_TAMPERING_PATTERNS:
            match = re.search(regex_pattern, combined_payload)
            if match:
                matched_indicators.append({
                    "type": "Parameter Tampering",
                    "label": label,
                    "matched_text": match.group(0)[:80],
                    "weight": weight
                })
                if weight > highest_rule_score:
                    highest_rule_score = weight
                    detected_attack_type = "Parameter Tampering"

        # 4. Scanner & Automated User-Agent Inspection
        for regex_pattern, label, weight in SCANNER_USER_AGENTS:
            match = re.search(regex_pattern, user_agent)
            if match:
                matched_indicators.append({
                    "type": "Scanner Fingerprint",
                    "label": label,
                    "matched_text": match.group(0)[:80],
                    "weight": weight
                })
                if weight > highest_rule_score:
                    highest_rule_score = weight
                    detected_attack_type = "Scanner Fingerprint"

        # 5. Dynamic Custom Rules from DB
        for rule in self.custom_rules:
            if not rule.get("is_active", True):
                continue
            rule_pattern = rule.get("pattern", "")
            target_field = rule.get("target_field", "ALL").upper()
            
            test_content = combined_payload
            if target_field == "URL":
                test_content = f"{url} {decoded_url}"
            elif target_field == "PARAMETERS":
                test_content = f"{params} {decoded_params}"
            elif target_field == "HEADERS":
                test_content = f"{user_agent} {str(headers)}"

            try:
                match = re.search(rule_pattern, test_content)
                if match:
                    weight = int(rule.get("risk_weight", 50))
                    matched_indicators.append({
                        "rule_id": rule.get("id"),
                        "type": rule.get("attack_type", "Custom Rule"),
                        "label": rule.get("name", "Custom Signature Match"),
                        "matched_text": match.group(0)[:80],
                        "weight": weight
                    })
                    if weight > highest_rule_score:
                        highest_rule_score = weight
                        detected_attack_type = rule.get("attack_type", "Custom Rule")
            except re.error:
                continue

        # 6. ML-Distilled Rules
        rules_pool = list(self.distilled_rules)
        try:
            from detection.ml_rule_distillation import ml_distillation_engine
            for r in ml_distillation_engine.active_distilled_rules:
                if not any(existing.get("id") == r.get("id") for existing in rules_pool):
                    rules_pool.append(r)
        except Exception:
            pass

        for dist_rule in rules_pool:
            if not dist_rule.get("is_active", True):
                continue
            rule_pattern = dist_rule.get("pattern", "")
            if not rule_pattern:
                continue
            try:
                match = re.search(rule_pattern, combined_payload)
                if match:
                    weight = int(dist_rule.get("risk_weight", 70))
                    matched_indicators.append({
                        "rule_id": dist_rule.get("id"),
                        "type": dist_rule.get("attack_type", "ML-Distilled Rule"),
                        "label": f"[ML-Distilled Rule] {dist_rule.get('name', 'Distilled Signature')}",
                        "matched_text": match.group(0)[:80],
                        "weight": weight,
                        "is_distilled": True
                    })
                    if weight > highest_rule_score:
                        highest_rule_score = weight
                        detected_attack_type = dist_rule.get("attack_type", "ML-Distilled Rule")
            except re.error:
                continue

        # Heuristic check for sensitive paths or method irregularities
        is_post_auth_api = "/api/auth/login" in url.lower() or url.lower().rstrip("/").endswith("/auth/login")
        if is_post_auth_api and method == "GET":
            matched_indicators.append({
                "type": "Method Irregularity",
                "label": "Authentication endpoint called via GET method",
                "matched_text": method,
                "weight": 20
            })

        has_matched = len(matched_indicators) > 0

        return {
            "has_matched": has_matched,
            "detected_attack_type": detected_attack_type if has_matched else "Normal Request",
            "rule_risk_score": highest_rule_score,
            "matched_indicators": matched_indicators,
            "inspected_length": len(combined_payload)
        }
