"""
SENTRIQ 2.0 – Impact Analysis: Blast Radius Tracer
Traces known asset dependencies to estimate the potential scope of an attack.

DESIGN PRINCIPLES:
- Only traverses explicitly registered dependency edges in AssetMapper.
- Never fabricates or infers undocumented connections.
- If dependency information is unavailable, clearly reports it as such.
- Propagation is limited to first-degree dependencies only to avoid speculation.
- Impact level on dependencies is always POTENTIAL (never CONFIRMED from tracing alone).
- The blast radius result describes POSSIBLE scope, not confirmed damage.
"""

from dataclasses import dataclass, field
from typing import List, Optional

from impact_analysis.asset_mapper import AssetMapper, AssetInfo, asset_mapper, UNKNOWN_ASSET
from impact_analysis.impact_analyzer import (
    ImpactFinding,
    CLASSIFICATION_CONFIRMED,
    CLASSIFICATION_POTENTIAL,
    CLASSIFICATION_UNKNOWN
)


# ===========================================================================
# CONSTANTS
# ===========================================================================

SCOPE_LOCAL    = "LOCAL"     # Only origin asset potentially affected
SCOPE_MODERATE = "MODERATE"  # 1–2 known connected assets
SCOPE_WIDE     = "WIDE"      # 3+ known connected assets
SCOPE_UNKNOWN  = "UNKNOWN"   # No dependency information available


# ===========================================================================
# DATA STRUCTURES
# ===========================================================================

@dataclass
class AffectedNode:
    """Represents an asset node in the blast radius graph."""
    asset_name: str
    asset_type: str
    criticality: str             # CRITICAL / HIGH / MEDIUM / LOW / UNKNOWN
    criticality_score: int       # 4 / 3 / 2 / 1 / 0
    impact_level: str            # CONFIRMED IMPACT / POTENTIAL IMPACT / UNKNOWN IMPACT
    relationship: str            # e.g. "Direct dependency of Authentication Service"
    reasoning: str               # Why this asset is in the blast radius


@dataclass
class DependencyEdge:
    """An edge in the blast radius dependency graph."""
    from_asset: str
    to_asset: str
    relationship_label: str


@dataclass
class BlastRadiusResult:
    """
    The complete blast radius analysis for a security event.

    When is_dependency_information_available is False, the
    affected_components list will be empty and scope will be UNKNOWN.
    This is not an error — it means insufficient asset mapping data exists
    to trace the blast radius for this endpoint.
    """
    event_id: int
    origin_asset: str
    origin_impact_level: str
    affected_components: List[AffectedNode] = field(default_factory=list)
    dependency_path: List[DependencyEdge] = field(default_factory=list)
    scope: str = SCOPE_UNKNOWN
    is_dependency_information_available: bool = False
    total_potentially_affected: int = 0
    message: str = ""
    visualization_nodes: List[dict] = field(default_factory=list)
    visualization_edges: List[dict] = field(default_factory=list)


# ===========================================================================
# BLAST RADIUS TRACER
# ===========================================================================

class BlastRadiusTracer:
    """
    Traces the potential blast radius of an attack using registered
    asset dependency information only.

    Traversal rules:
    1. CONFIRMED impact origin → dependencies get POTENTIAL impact
    2. POTENTIAL impact origin → dependencies get POTENTIAL impact (first-degree only)
    3. UNKNOWN impact origin → no traversal (nothing to trace)
    4. Only first-degree dependencies are traced (no recursive speculation)
    5. Missing dependency map → blast_radius_available = False
    """

    def __init__(self, mapper: AssetMapper = None):
        self._mapper = mapper or asset_mapper

    def trace(
        self,
        impact_finding: ImpactFinding,
        origin_asset_info: Optional[AssetInfo] = None
    ) -> BlastRadiusResult:
        """
        Computes the blast radius for a confirmed or potential impact finding.

        Args:
            impact_finding: The ImpactFinding from ImpactAnalyzer.
            origin_asset_info: Optional pre-fetched AssetInfo for the origin asset.

        Returns:
            BlastRadiusResult with all known affected nodes and dependency edges.
        """
        event_id = impact_finding.event_id
        classification = impact_finding.impact_classification

        # Fetch origin asset info if not provided
        if origin_asset_info is None:
            origin_asset_info = self._mapper.get_asset_by_name(impact_finding.affected_asset)

        # Cannot trace blast radius for UNKNOWN impact or UNKNOWN assets
        if (
            classification == CLASSIFICATION_UNKNOWN
            or impact_finding.affected_asset == UNKNOWN_ASSET.name
            or origin_asset_info is None
        ):
            return BlastRadiusResult(
                event_id=event_id,
                origin_asset=impact_finding.affected_asset,
                origin_impact_level=classification,
                affected_components=[],
                dependency_path=[],
                scope=SCOPE_UNKNOWN,
                is_dependency_information_available=False,
                total_potentially_affected=0,
                message="Insufficient Asset Dependency Information: "
                        "The targeted asset is unknown or unregistered. "
                        "Register this endpoint in the AssetMapper to enable "
                        "blast radius analysis.",
                visualization_nodes=self._build_attacker_node(impact_finding),
                visualization_edges=[]
            )

        # Check if origin asset has any registered dependencies
        deps = origin_asset_info.dependencies
        if not deps:
            # Known asset but no registered dependencies
            nodes = self._build_visualization_nodes(
                impact_finding, origin_asset_info, []
            )
            edges = self._build_visualization_edges(
                impact_finding.affected_asset, []
            )
            return BlastRadiusResult(
                event_id=event_id,
                origin_asset=origin_asset_info.name,
                origin_impact_level=classification,
                affected_components=[],
                dependency_path=[],
                scope=SCOPE_LOCAL,
                is_dependency_information_available=True,
                total_potentially_affected=1,
                message=(
                    f"'{origin_asset_info.name}' has no registered downstream dependencies. "
                    f"Blast radius is LOCAL — only the directly targeted asset is potentially affected."
                ),
                visualization_nodes=nodes,
                visualization_edges=edges
            )

        # Trace first-degree dependencies
        affected_components = []
        dependency_path = []

        for dep_name in deps:
            dep_asset = self._mapper.get_asset_by_name(dep_name)
            if dep_asset is None:
                continue  # Skip unregistered dependencies

            reason = (
                f"'{dep_asset.name}' is a registered direct dependency of "
                f"'{origin_asset_info.name}'. If the origin asset is affected, "
                f"connected services may also experience consequences. "
                f"This is POTENTIAL impact — no direct evidence of compromise."
            )

            affected_components.append(AffectedNode(
                asset_name=dep_asset.name,
                asset_type=dep_asset.asset_type,
                criticality=dep_asset.criticality_label,
                criticality_score=dep_asset.criticality,
                impact_level=CLASSIFICATION_POTENTIAL,
                relationship=f"Direct dependency of {origin_asset_info.name}",
                reasoning=reason
            ))

            dependency_path.append(DependencyEdge(
                from_asset=origin_asset_info.name,
                to_asset=dep_asset.name,
                relationship_label="depends_on"
            ))

        # Determine scope
        dep_count = len(affected_components)
        if dep_count == 0:
            scope = SCOPE_LOCAL
        elif dep_count <= 2:
            scope = SCOPE_MODERATE
        else:
            scope = SCOPE_WIDE

        total = 1 + dep_count  # origin + affected deps

        # Build message
        if dep_count > 0:
            dep_names = ", ".join(c.asset_name for c in affected_components)
            msg = (
                f"Blast radius is {scope}: '{origin_asset_info.name}' has "
                f"{dep_count} registered dependent asset(s): {dep_names}. "
                f"These are potentially (not confirmed) affected based on "
                f"architecture dependency relationships only."
            )
        else:
            msg = (
                f"Blast radius is {scope}: No reachable registered dependencies found "
                f"from '{origin_asset_info.name}'."
            )

        # Build visualization data
        viz_nodes = self._build_visualization_nodes(
            impact_finding, origin_asset_info, affected_components
        )
        viz_edges = self._build_visualization_edges(
            origin_asset_info.name, affected_components
        )

        return BlastRadiusResult(
            event_id=event_id,
            origin_asset=origin_asset_info.name,
            origin_impact_level=classification,
            affected_components=affected_components,
            dependency_path=dependency_path,
            scope=scope,
            is_dependency_information_available=True,
            total_potentially_affected=total,
            message=msg,
            visualization_nodes=viz_nodes,
            visualization_edges=viz_edges
        )

    # -----------------------------------------------------------------------
    # VISUALIZATION HELPERS
    # -----------------------------------------------------------------------

    def _build_attacker_node(self, finding: ImpactFinding) -> List[dict]:
        """Builds the attacker and endpoint nodes for display."""
        return [
            {
                "id": "attacker",
                "label": f"Attacker ({finding.source_ip})",
                "node_type": "ATTACKER",
                "impact_level": CLASSIFICATION_CONFIRMED,
                "color": "#ef4444"
            },
            {
                "id": "endpoint",
                "label": finding.target_endpoint,
                "node_type": "ENDPOINT",
                "impact_level": finding.impact_classification,
                "color": self._impact_color(finding.impact_classification)
            }
        ]

    def _build_visualization_nodes(
        self,
        finding: ImpactFinding,
        origin: AssetInfo,
        affected: List[AffectedNode]
    ) -> List[dict]:
        """Builds the full node list for the blast radius visualization."""
        nodes = [
            {
                "id": "attacker",
                "label": f"Attacker\n{finding.source_ip}",
                "node_type": "ATTACKER",
                "impact_level": "SOURCE",
                "criticality": "N/A",
                "color": "#6b7280"
            },
            {
                "id": "endpoint",
                "label": f"Target Endpoint\n{finding.target_endpoint[:40]}",
                "node_type": "ENDPOINT",
                "impact_level": finding.impact_classification,
                "criticality": "N/A",
                "color": "#f97316"
            },
            {
                "id": f"asset_{origin.name}",
                "label": f"{origin.name}\n({origin.criticality_label})",
                "node_type": "ASSET",
                "impact_level": finding.impact_classification,
                "criticality": origin.criticality_label,
                "color": self._impact_color(finding.impact_classification)
            }
        ]
        for node in affected:
            nodes.append({
                "id": f"asset_{node.asset_name}",
                "label": f"{node.asset_name}\n({node.criticality})",
                "node_type": "DEPENDENCY",
                "impact_level": node.impact_level,
                "criticality": node.criticality,
                "color": self._impact_color(node.impact_level)
            })
        return nodes

    def _build_visualization_edges(
        self,
        origin_name: str,
        affected: List[AffectedNode]
    ) -> List[dict]:
        """Builds the edge list for the blast radius visualization."""
        edges = [
            {"from": "attacker",  "to": "endpoint",            "label": "targets"},
            {"from": "endpoint",  "to": f"asset_{origin_name}", "label": "reaches"}
        ]
        for node in affected:
            edges.append({
                "from": f"asset_{origin_name}",
                "to": f"asset_{node.asset_name}",
                "label": "depends_on"
            })
        return edges

    @staticmethod
    def _impact_color(classification: str) -> str:
        """Returns a hex color for a given impact classification."""
        return {
            CLASSIFICATION_CONFIRMED: "#ef4444",   # Red
            CLASSIFICATION_POTENTIAL: "#f59e0b",   # Amber
            CLASSIFICATION_UNKNOWN:   "#6b7280",   # Gray
        }.get(classification, "#6b7280")


# Module-level singleton
blast_radius_tracer = BlastRadiusTracer()
