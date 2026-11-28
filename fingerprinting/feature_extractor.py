"""
ZeroAttack / SENTRIQ 2.0 – Behavioral Feature Extractor
Extracts privacy-conscious, non-secret behavioral features from HTTP requests
and detection engine results.

Strict Privacy Guarantee:
- Never collects passwords, Authorization headers, Cookies, session tokens, or personal secrets.
- Excludes IP address from the fingerprint feature vector.
"""

import re
import math
import hashlib
from typing import Dict, Any, List, Optional
from collections import Counter
from urllib.parse import urlparse


# Headers that are strictly forbidden from feature extraction to protect user privacy
SENSITIVE_HEADER_BLACKLIST = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-csrf-token",
    "x-xsrf-token",
    "x-auth-token",
    "session",
    "x-session-id",
    "password",
    "secret",
}

# Standard URL categorization rules
ENDPOINT_CATEGORIES = [
    (r"^/api/auth|^/auth|^/login|^/token|^/session", "AUTHENTICATION"),
    (r"^/api/users|^/users|^/admin|^/account", "USER_MANAGEMENT"),
    (r"^/api/events|^/events", "EVENTS_API"),
    (r"^/api/ips|^/ips", "IP_MANAGEMENT"),
    (r"^/api/rules|^/rules", "RULES_API"),
    (r"^/api/dashboard|^/api/monitor", "TELEMETRY_MONITOR"),
    (r"^/api/|^/api-security", "GENERIC_API"),
    (r"^/search|^/query|^/lookup|^/find", "SEARCH_QUERY"),
    (r"^/comment|^/feedback|^/submit|^/post", "USER_SUBMISSION"),
    (r"^/static/|^/assets/|^/favicon\.ico", "STATIC_ASSET"),
    (r"^/$|^/health|^/security-test", "ROOT_OR_TEST"),
]


class SafeRequestFeatures:
    """Encapsulates safe, non-sensitive behavioral characteristics."""

    def __init__(
        self,
        method: str,
        endpoint_category: str,
        normalized_path: str,
        path_depth: int,
        param_keys_pattern: str,
        header_names_ordered: List[str],
        header_order_hash: str,
        user_agent_category: str,
        user_agent_entropy: float,
        payload_syntax_mask: str,
        payload_token_shape: str,
        payload_entropy: float,
        payload_length_bracket: str,
        mutation_characteristics: List[str],
        frequency: int,
        timing_delta: float,
        detection_category: str,
        detection_severity: str,
        detection_indicators: List[str],
        tls_fingerprint: Optional[str] = None,
        source_ip: str = "",
    ):
        self.method = method.upper()
        self.endpoint_category = endpoint_category
        self.normalized_path = normalized_path
        self.path_depth = path_depth
        self.param_keys_pattern = param_keys_pattern
        self.header_names_ordered = header_names_ordered
        self.header_order_hash = header_order_hash
        self.user_agent_category = user_agent_category
        self.user_agent_entropy = user_agent_entropy
        self.payload_syntax_mask = payload_syntax_mask
        self.payload_token_shape = payload_token_shape
        self.payload_entropy = payload_entropy
        self.payload_length_bracket = payload_length_bracket
        self.mutation_characteristics = mutation_characteristics
        self.frequency = frequency
        self.timing_delta = timing_delta
        self.detection_category = detection_category
        self.detection_severity = detection_severity
        self.detection_indicators = detection_indicators
        self.tls_fingerprint = tls_fingerprint
        # Source IP is stored as context/association only, NOT included in fingerprint features
        self.source_ip = source_ip

    def to_dict(self) -> Dict[str, Any]:
        return {
            "method": self.method,
            "endpoint_category": self.endpoint_category,
            "normalized_path": self.normalized_path,
            "path_depth": self.path_depth,
            "param_keys_pattern": self.param_keys_pattern,
            "header_names_ordered": self.header_names_ordered,
            "header_order_hash": self.header_order_hash,
            "user_agent_category": self.user_agent_category,
            "user_agent_entropy": round(self.user_agent_entropy, 3),
            "payload_syntax_mask": self.payload_syntax_mask,
            "payload_token_shape": self.payload_token_shape,
            "payload_entropy": round(self.payload_entropy, 3),
            "payload_length_bracket": self.payload_length_bracket,
            "mutation_characteristics": self.mutation_characteristics,
            "frequency": self.frequency,
            "timing_delta": round(self.timing_delta, 3),
            "detection_category": self.detection_category,
            "detection_severity": self.detection_severity,
            "detection_indicators": self.detection_indicators,
            "tls_fingerprint": self.tls_fingerprint,
        }


class BehavioralFeatureExtractor:
    """Extracts privacy-safe behavioral signals from raw request context."""

    def __init__(self):
        pass

    @staticmethod
    def calculate_entropy(text: str) -> float:
        """Calculates Shannon entropy in bits per character."""
        if not text:
            return 0.0
        counts = Counter(text)
        length = len(text)
        return -sum((c / length) * math.log2(c / length) for c in counts.values())

    @staticmethod
    def categorize_endpoint(path: str) -> str:
        """Normalizes path and identifies high-level endpoint functional category."""
        clean_path = (path or "/").split("?")[0].strip()
        for regex, cat in ENDPOINT_CATEGORIES:
            if re.search(regex, clean_path, re.IGNORECASE):
                return cat
        return "GENERAL_ROUTE"

    @staticmethod
    def normalize_path(path: str) -> str:
        """Strips numerical IDs and uuid tokens from path for structural comparison."""
        clean_path = (path or "/").split("?")[0].strip()
        # Replace UUIDs
        clean_path = re.sub(
            r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
            "{uuid}",
            clean_path
        )
        # Replace numeric IDs
        clean_path = re.sub(r"/\d+(?=/|$)", "/{id}", clean_path)
        return clean_path.lower()

    @staticmethod
    def extract_header_characteristics(headers: Any) -> tuple:
        """
        Extracts ordered list of header names and deterministic hash.
        Strips all header values to protect privacy and confidential tokens.
        """
        if not headers:
            return [], "no_headers"

        header_names: List[str] = []
        if isinstance(headers, dict):
            for k in headers.keys():
                name_clean = str(k).strip()
                if name_clean.lower() not in SENSITIVE_HEADER_BLACKLIST:
                    header_names.append(name_clean.lower())
        elif isinstance(headers, list):
            for item in headers:
                if isinstance(item, (list, tuple)) and len(item) >= 1:
                    name_clean = str(item[0]).strip()
                    if name_clean.lower() not in SENSITIVE_HEADER_BLACKLIST:
                        header_names.append(name_clean.lower())

        order_str = ",".join(header_names)
        order_hash = hashlib.sha256(order_str.encode("utf-8")).hexdigest()[:12] if header_names else "no_headers"
        return header_names, order_hash

    @staticmethod
    def categorize_user_agent(user_agent: str) -> str:
        """
        Classifies User-Agent into engine/client behavioral families.
        Does NOT rely solely on raw string to prevent spoofing bypasses.
        """
        if not user_agent or len(user_agent.strip()) < 4:
            return "EMPTY_OR_ABSENT"

        ua_lower = user_agent.lower()
        if "sqlmap" in ua_lower or "nikto" in ua_lower or "nuclei" in ua_lower or "nmap" in ua_lower:
            return "KNOWN_SECURITY_SCANNER"
        if "python-requests" in ua_lower or "aiohttp" in ua_lower or "httpx" in ua_lower:
            return "PYTHON_HTTP_CLIENT"
        if "curl/" in ua_lower or "wget/" in ua_lower:
            return "CLI_UTILITY"
        if "postmanruntime" in ua_lower or "insomnia" in ua_lower:
            return "API_CLIENT_TOOL"
        if "headless" in ua_lower or "selenium" in ua_lower or "puppeteer" in ua_lower:
            return "AUTOMATED_HEADLESS_BROWSER"
        if "chrome" in ua_lower and "safari" in ua_lower and "edg" not in ua_lower:
            return "CHROMIUM_BROWSER"
        if "firefox" in ua_lower:
            return "GECKO_FIREFOX"
        if "safari" in ua_lower and "chrome" not in ua_lower:
            return "WEBKIT_SAFARI"
        if "edg" in ua_lower:
            return "EDGE_BROWSER"
        return "CUSTOM_OR_UNKNOWN_CLIENT"

    @staticmethod
    def extract_payload_syntax(payload: str) -> tuple:
        """
        Extracts punctuation/symbol syntax mask, abstract token shape, length bracket,
        and mutation characteristics without storing sensitive cleartext values.
        """
        if not payload:
            return "EMPTY_PAYLOAD", "NONE", 0.0, "LENGTH_0", []

        length = len(payload)
        if length < 16:
            bracket = "TINY_1_15"
        elif length < 64:
            bracket = "SHORT_16_63"
        elif length < 256:
            bracket = "MEDIUM_64_255"
        elif length < 1024:
            bracket = "LARGE_256_1023"
        else:
            bracket = "BULK_1024_PLUS"

        entropy = BehavioralFeatureExtractor.calculate_entropy(payload)

        # 1. Punctuation syntax mask (distills the structural punctuation symbols used)
        syntax_chars = [c for c in payload if c in "'\"<>()[]{};:,=/*\\-+%^&|!~`#"]
        syntax_mask = "".join(syntax_chars[:64])
        if not syntax_mask:
            syntax_mask = "ALPHANUMERIC_ONLY"

        # 2. Abstract token pattern
        tokens = []
        sql_keywords = re.findall(r"\b(union|select|insert|update|delete|drop|where|or|and|from|order\s+by|group\s+by|exec|declare)\b", payload, re.IGNORECASE)
        if sql_keywords:
            tokens.append(f"SQL:[{','.join(k.upper() for k in sql_keywords[:4])}]")

        xss_tokens = re.findall(r"(<script|alert\(|onerror=|onload=|javascript:|document\.cookie|<img|<svg)", payload, re.IGNORECASE)
        if xss_tokens:
            tokens.append(f"XSS:[{','.join(x.lower() for x in xss_tokens[:3])}]")

        traversal_tokens = re.findall(r"(\.\./|\.\.\\|/etc/passwd|windows/system32|win\.ini)", payload, re.IGNORECASE)
        if traversal_tokens:
            tokens.append("TRAVERSAL:[DIR_PROBE]")

        token_shape = "+".join(tokens) if tokens else "GENERIC_STRUCTURE"

        # 3. Detect attack payload mutations and obfuscation tactics
        mutations = []
        if re.search(r"/\*.*?\*/", payload):
            mutations.append("SQL_COMMENT_INTERLEAVING")
        if re.search(r"%25[0-9a-fA-F]{2}", payload):
            mutations.append("DOUBLE_URL_ENCODING")
        if re.search(r"\\u00[0-9a-fA-F]{2}|&#x[0-9a-fA-F]{2};", payload):
            mutations.append("HEX_UNICODE_OBFUSCATION")
        if re.search(r"\b[a-zA-Z]{4,}\b", payload):
            # Check for mixed case tampering (e.g., uNiOn sElEcT)
            words = re.findall(r"\b[a-zA-Z]{4,}\b", payload)
            has_mixed = any(w != w.lower() and w != w.upper() and not w.istitle() for w in words[:5])
            if has_mixed:
                mutations.append("MIXED_CASE_TAMPERING")
        if "--" in payload or "#" in payload:
            mutations.append("COMMENT_TERMINATION")
        if re.search(r"(?:1=1|'1'='1'|2>1|true=true)", payload, re.IGNORECASE):
            mutations.append("TAUTOLOGY_EXPLOITATION")

        return syntax_mask, token_shape, entropy, bracket, mutations

    def extract(
        self,
        request_context: Dict[str, Any],
        detection_result: Optional[Dict[str, Any]] = None,
        timing_delta: float = 0.0,
    ) -> SafeRequestFeatures:
        """
        Produces a normalized SafeRequestFeatures container.
        Strictly sanitizes inputs and omits any sensitive parameters or secrets.
        """
        detection_result = detection_result or {}

        # 1. Basic path & endpoint
        url = request_context.get("url") or "/"
        method = (request_context.get("method") or "GET").upper()
        parsed = urlparse(url)
        path = parsed.path or "/"

        endpoint_category = self.categorize_endpoint(path)
        normalized_path = self.normalize_path(path)
        path_depth = len([segment for segment in path.split("/") if segment])

        # 2. Parameter names pattern (extract parameter keys ONLY, NEVER values)
        params_str = request_context.get("parameters") or ""
        param_keys = []
        if params_str:
            for part in str(params_str).split("&"):
                if "=" in part:
                    k = part.split("=")[0].strip()
                    if k.lower() not in SENSITIVE_HEADER_BLACKLIST:
                        param_keys.append(k.lower())
        param_keys_pattern = ",".join(sorted(param_keys[:8])) if param_keys else "NO_PARAMS"

        # 3. Header sequence
        headers = request_context.get("headers") or {}
        header_names_ordered, header_order_hash = self.extract_header_characteristics(headers)

        # 4. User Agent
        ua = request_context.get("user_agent") or ""
        ua_category = self.categorize_user_agent(ua)
        ua_entropy = self.calculate_entropy(ua)

        # 5. Payload syntax
        # Check query string and request body
        body = request_context.get("body") or ""
        combined_payload = f"{params_str} {body}".strip()
        syntax_mask, token_shape, p_entropy, bracket, mutations = self.extract_payload_syntax(combined_payload)

        # 6. Detection semantics
        det_category = detection_result.get("attack_type") or "Normal Request"
        det_severity = detection_result.get("severity") or "LOW"
        matched_inds = detection_result.get("matched_indicators") or []
        ind_labels = [str(i.get("label", "")) for i in matched_inds if isinstance(i, dict)]

        # 7. TLS Fingerprint if forwarded by reverse proxy (e.g. Envoy/Cloudflare/Nginx)
        tls_fp = None
        if isinstance(headers, dict):
            for k, v in headers.items():
                if k.lower() in ("x-tls-fingerprint", "x-ja3-fingerprint", "x-ja4-fingerprint"):
                    tls_fp = str(v)[:64].strip()
                    break

        frequency = int(request_context.get("frequency") or 1)
        source_ip = str(request_context.get("source_ip") or "")

        return SafeRequestFeatures(
            method=method,
            endpoint_category=endpoint_category,
            normalized_path=normalized_path,
            path_depth=path_depth,
            param_keys_pattern=param_keys_pattern,
            header_names_ordered=header_names_ordered,
            header_order_hash=header_order_hash,
            user_agent_category=ua_category,
            user_agent_entropy=ua_entropy,
            payload_syntax_mask=syntax_mask,
            payload_token_shape=token_shape,
            payload_entropy=p_entropy,
            payload_length_bracket=bracket,
            mutation_characteristics=mutations,
            frequency=frequency,
            timing_delta=timing_delta,
            detection_category=det_category,
            detection_severity=det_severity,
            detection_indicators=ind_labels,
            tls_fingerprint=tls_fp,
            source_ip=source_ip,
        )
