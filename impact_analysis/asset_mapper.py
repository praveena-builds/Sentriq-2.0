"""
SENTRIQ 2.0 – Impact Analysis: Asset Mapper
Maps application endpoint patterns to known assets and their relationships.

DESIGN PRINCIPLES:
- Only assets explicitly registered here are ever referenced.
- Dependencies are only the relationships that are architecturally known.
- Unknown endpoints return AssetInfo with name="Unknown Asset" and criticality=0.
- This module NEVER fabricates or assumes unknown dependencies.
"""

import re
from dataclasses import dataclass, field
from typing import List, Optional


# ===========================================================================
# DATA STRUCTURES
# ===========================================================================

@dataclass
class AssetInfo:
    """Represents a known application asset."""
    name: str
    asset_type: str          # "Service" | "Database" | "Component" | "Frontend"
    criticality: int         # 4=CRITICAL, 3=HIGH, 2=MEDIUM, 1=LOW, 0=UNKNOWN
    criticality_label: str   # Human-readable label
    description: str
    dependencies: List[str] = field(default_factory=list)  # Names of directly connected assets

    @property
    def is_known(self) -> bool:
        return self.criticality > 0


UNKNOWN_ASSET = AssetInfo(
    name="Unknown Asset",
    asset_type="Unknown",
    criticality=0,
    criticality_label="UNKNOWN",
    description="Endpoint does not match any registered application asset.",
    dependencies=[]
)


# ===========================================================================
# ASSET MAPPER
# ===========================================================================

class AssetMapper:
    """
    Maps HTTP endpoint URLs to known SENTRIQ 2.0 application assets
    and their registered dependencies.

    Only explicitly registered assets and dependency edges are used.
    No asset relationships are assumed or fabricated.
    """

    # -----------------------------------------------------------------------
    # KNOWN ASSET REGISTRY
    # Each entry: (regex_pattern, AssetInfo)
    # Patterns are matched in order; first match wins.
    # -----------------------------------------------------------------------
    _ASSET_REGISTRY = [
        # Authentication endpoints — CRITICAL
        (
            re.compile(r"^/api/auth(/|$)", re.IGNORECASE),
            AssetInfo(
                name="Authentication Service",
                asset_type="Service",
                criticality=4,
                criticality_label="CRITICAL",
                description="Handles user login, logout, registration, session management, and JWT issuance.",
                dependencies=["User Management", "Event Storage"]
            )
        ),

        # User management — CRITICAL
        (
            re.compile(r"^/api/users(/|$)", re.IGNORECASE),
            AssetInfo(
                name="User Management",
                asset_type="Service",
                criticality=4,
                criticality_label="CRITICAL",
                description="Manages user accounts, roles, and RBAC configurations.",
                dependencies=["Event Storage"]
            )
        ),

        # Event storage and inspection — HIGH
        (
            re.compile(r"^/api/events(/|$)", re.IGNORECASE),
            AssetInfo(
                name="Event Storage",
                asset_type="Service",
                criticality=3,
                criticality_label="HIGH",
                description="Stores and retrieves security events, detection results, and forensic data.",
                dependencies=[]
            )
        ),

        # Detection rules — HIGH
        (
            re.compile(r"^/api/rules(/|$)", re.IGNORECASE),
            AssetInfo(
                name="Detection Rule Engine",
                asset_type="Service",
                criticality=3,
                criticality_label="HIGH",
                description="Manages regex and heuristic detection rules used by the WAF/IPS.",
                dependencies=["Event Storage", "IP Management"]
            )
        ),

        # Attacker intelligence and fingerprinting — HIGH
        (
            re.compile(r"^/api/intelligence(/|$)", re.IGNORECASE),
            AssetInfo(
                name="Fingerprint Intelligence",
                asset_type="Service",
                criticality=3,
                criticality_label="HIGH",
                description="Maintains behavioral fingerprint clusters and cross-IP correlation data.",
                dependencies=["Event Storage"]
            )
        ),

        # XAI endpoint — HIGH
        (
            re.compile(r"^/api/xai(/|$)", re.IGNORECASE),
            AssetInfo(
                name="Explainable AI Engine",
                asset_type="Service",
                criticality=3,
                criticality_label="HIGH",
                description="Provides SHAP-style feature attributions and narrative explanations for ML decisions.",
                dependencies=["Event Storage"]
            )
        ),

        # Forensics — HIGH
        (
            re.compile(r"^/api/forensics(/|$)", re.IGNORECASE),
            AssetInfo(
                name="Forensic Integrity Chain",
                asset_type="Service",
                criticality=3,
                criticality_label="HIGH",
                description="SHA-256 tamper-evident hash chain for forensic evidence integrity.",
                dependencies=["Event Storage"]
            )
        ),

        # Adaptive response — HIGH
        (
            re.compile(r"^/api/response(/|$)", re.IGNORECASE),
            AssetInfo(
                name="Adaptive Response Engine",
                asset_type="Service",
                criticality=3,
                criticality_label="HIGH",
                description="Graduated 4-tier threat response engine for automated and manual mitigations.",
                dependencies=["IP Management", "Event Storage"]
            )
        ),

        # ML drift detection — HIGH
        (
            re.compile(r"^/api/drift(/|$)", re.IGNORECASE),
            AssetInfo(
                name="ML Drift Monitor",
                asset_type="Service",
                criticality=3,
                criticality_label="HIGH",
                description="Monitors Isolation Forest model for population stability and covariate shift.",
                dependencies=["Event Storage"]
            )
        ),

        # ML rule distillation — HIGH
        (
            re.compile(r"^/api/distillation(/|$)", re.IGNORECASE),
            AssetInfo(
                name="ML-to-Rule Distillation Engine",
                asset_type="Service",
                criticality=3,
                criticality_label="HIGH",
                description="Surrogate decision tree that distills Isolation Forest patterns into human-readable rules.",
                dependencies=["Detection Rule Engine", "Event Storage"]
            )
        ),

        # Attack graph — HIGH
        (
            re.compile(r"^/api/graph(/|$)", re.IGNORECASE),
            AssetInfo(
                name="Attack Relationship Graph",
                asset_type="Service",
                criticality=3,
                criticality_label="HIGH",
                description="Multi-entity topology graph relating IPs, endpoints, and attack types.",
                dependencies=["Event Storage"]
            )
        ),

        # Evaluation lab — MEDIUM
        (
            re.compile(r"^/api/evaluation(/|$)", re.IGNORECASE),
            AssetInfo(
                name="Security Evaluation Lab",
                asset_type="Service",
                criticality=2,
                criticality_label="MEDIUM",
                description="Automated benchmark testing environment for detection engine performance.",
                dependencies=["Event Storage", "Detection Rule Engine"]
            )
        ),

        # IP management — MEDIUM
        (
            re.compile(r"^/api/ips(/|$)", re.IGNORECASE),
            AssetInfo(
                name="IP Management",
                asset_type="Service",
                criticality=2,
                criticality_label="MEDIUM",
                description="Controls IP quarantine list, block/unblock operations.",
                dependencies=[]
            )
        ),

        # API security monitoring — MEDIUM
        (
            re.compile(r"^/api/api-security(/|$)", re.IGNORECASE),
            AssetInfo(
                name="API Security Monitor",
                asset_type="Service",
                criticality=2,
                criticality_label="MEDIUM",
                description="Monitors RESTful API endpoints for token misuse, injection, and anomalous patterns.",
                dependencies=["Event Storage"]
            )
        ),

        # Behavioral baseline — MEDIUM
        (
            re.compile(r"^/api/behavioral(/|$)", re.IGNORECASE),
            AssetInfo(
                name="Behavioural Baseline Learner",
                asset_type="Service",
                criticality=2,
                criticality_label="MEDIUM",
                description="Diurnal traffic baseline model that detects velocity and entropy deviations.",
                dependencies=["Event Storage"]
            )
        ),

        # Dashboard metrics — LOW
        (
            re.compile(r"^/api/dashboard(/|$)", re.IGNORECASE),
            AssetInfo(
                name="Dashboard Metrics Aggregator",
                asset_type="Component",
                criticality=1,
                criticality_label="LOW",
                description="Aggregates and serves dashboard statistics and chart datasets.",
                dependencies=[]
            )
        ),

        # Web frontend pages — MEDIUM
        (
            re.compile(r"^(/|/login|/register|/monitor|/events|/ips|/rules|/users"
                       r"|/reports|/audit|/intelligence|/settings)(/|$)", re.IGNORECASE),
            AssetInfo(
                name="Web Frontend",
                asset_type="Frontend",
                criticality=2,
                criticality_label="MEDIUM",
                description="React/Vite dashboard frontend served by Flask template renderer.",
                dependencies=[]
            )
        ),

        # Security test endpoint — MEDIUM
        (
            re.compile(r"^/security-test(/|$)", re.IGNORECASE),
            AssetInfo(
                name="Security Test Endpoint",
                asset_type="Component",
                criticality=2,
                criticality_label="MEDIUM",
                description="Authorized security testing endpoint used for WAF/IPS validation.",
                dependencies=[]
            )
        ),
    ]

    def map_endpoint(self, url: str) -> AssetInfo:
        """
        Maps a request URL to a known application asset.

        Returns UNKNOWN_ASSET if the endpoint does not match any
        registered asset. Never fabricates an asset.

        Args:
            url: The request URL/path string.

        Returns:
            AssetInfo for the matched asset, or UNKNOWN_ASSET.
        """
        if not url:
            return UNKNOWN_ASSET

        # Normalize: strip query string for matching
        path = url.split("?")[0].rstrip("/") or "/"

        for pattern, asset_info in self._ASSET_REGISTRY:
            if pattern.match(path):
                # Return a copy so caller cannot mutate the registry
                return AssetInfo(
                    name=asset_info.name,
                    asset_type=asset_info.asset_type,
                    criticality=asset_info.criticality,
                    criticality_label=asset_info.criticality_label,
                    description=asset_info.description,
                    dependencies=list(asset_info.dependencies)
                )

        return UNKNOWN_ASSET

    def get_asset_by_name(self, name: str) -> Optional[AssetInfo]:
        """
        Retrieves a registered asset by its exact name.

        Args:
            name: The exact asset name string.

        Returns:
            AssetInfo if found, None otherwise.
        """
        for _, asset_info in self._ASSET_REGISTRY:
            if asset_info.name == name:
                return AssetInfo(
                    name=asset_info.name,
                    asset_type=asset_info.asset_type,
                    criticality=asset_info.criticality,
                    criticality_label=asset_info.criticality_label,
                    description=asset_info.description,
                    dependencies=list(asset_info.dependencies)
                )
        return None

    def get_all_known_asset_names(self) -> List[str]:
        """Returns the names of all registered assets."""
        return [info.name for _, info in self._ASSET_REGISTRY]


# Module-level singleton
asset_mapper = AssetMapper()
