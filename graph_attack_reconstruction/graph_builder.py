"""
SENTRIQ 2.0 – Heterogeneous Attack Graph Builder
Constructs directed multi-entity knowledge graphs connecting Security Events,
IP Addresses, Sessions, Endpoints, Attack Types, Application Resources, and Fingerprints.
Includes dual engine: NetworkX graph compatibility with robust native Python graph structures.
"""

from collections import defaultdict
from typing import Any, Dict, List, Optional, Set, Tuple

try:
    import networkx as nx
    NETWORKX_AVAILABLE = True
except ImportError:
    NETWORKX_AVAILABLE = False
    nx = None

from .event_normalizer import NormalizedSecurityEvent
from .models import (
    AttackStage,
    GraphEdge,
    GraphNode,
    NodeType,
    RelationshipType,
    StageClassification,
)
from .relationship_analyzer import RelationshipAnalyzer


class AttackGraphBuilder:
    """
    Constructs multi-entity directed security graphs with traceable evidence.
    Supports NetworkX export while operating self-contained without dependencies.
    """

    # Asset mapping for application resources
    RESOURCE_MAP = {
        "/api/auth": ("Auth Gateway", "AUTHENTICATION_SERVICE"),
        "/login": ("User Identity Store", "CREDENTIAL_DATABASE"),
        "/api/users": ("User Accounts Database", "SQL_DATABASE"),
        "/api/admin": ("Administrative Control Panel", "PRIVILEGED_SERVICE"),
        "/download": ("File Storage System", "LOCAL_FILESYSTEM"),
        "/api/events": ("Security Telemetry Log", "SIEM_EVENT_STORE"),
        "/api/ips": ("Network Firewall Controller", "NETWORK_PERIMETER"),
        "/api/rules": ("WAF Policy Engine", "RULE_REGISTRY"),
    }

    def __init__(self, relationship_analyzer: Optional[RelationshipAnalyzer] = None):
        self.relationship_analyzer = relationship_analyzer or RelationshipAnalyzer()

    def build_graph(
        self,
        events: List[NormalizedSecurityEvent],
        include_structural_entities: bool = True,
        min_edge_confidence: float = 0.35,
    ) -> Dict[str, Any]:
        """
        Builds the complete heterogeneous attack graph from normalized security events.
        Emits nodes, edges, summary statistics, and optionally a NetworkX graph instance.
        """
        nodes_dict: Dict[str, GraphNode] = {}
        edges: List[GraphEdge] = []
        edge_keys_seen: Set[Tuple[str, str, str]] = set()

        # Step 1: Add Security Event Nodes
        for ev in events:
            ev_node_id = f"ev_{ev.event_id}"
            nodes_dict[ev_node_id] = GraphNode(
                id=ev_node_id,
                label=f"Event #{ev.event_id} ({ev.attack_type})",
                node_type=NodeType.SECURITY_EVENT,
                stage=ev.stage,
                classification=ev.classification,
                risk_score=ev.risk_score,
                severity=ev.severity,
                timestamp=ev.timestamp_str,
                event_id=ev.event_id,
                properties={
                    "source_ip": ev.source_ip,
                    "url": ev.url,
                    "endpoint": ev.normalized_endpoint,
                    "method": ev.method,
                    "action_taken": ev.action_taken,
                    "detection_reason": ev.detection_reason,
                    "fingerprint_id": ev.fingerprint_id,
                    "session_id": ev.session_id,
                },
            )

        # Step 2: Add Inter-Event Relationships (Event -> Event)
        sorted_events = sorted(events, key=lambda e: (e.timestamp_epoch, e.event_id))
        for i in range(len(sorted_events)):
            for j in range(i + 1, min(i + 8, len(sorted_events))):
                if sorted_events[i].event_id == sorted_events[j].event_id:
                    continue
                pair_edges = self.relationship_analyzer.analyze_pair(
                    sorted_events[i], sorted_events[j]
                )
                for edge in pair_edges:
                    if edge.source == edge.target:
                        continue
                    if edge.confidence_score >= min_edge_confidence:
                        key = (edge.source, edge.target, edge.relationship_type.value)
                        if key not in edge_keys_seen:
                            edge_keys_seen.add(key)
                            edges.append(edge)

        # Step 3: Add Structural Entity Nodes & Links (if enabled)
        if include_structural_entities:
            self._add_structural_nodes_and_links(
                events=sorted_events,
                nodes_dict=nodes_dict,
                edges=edges,
                edge_keys_seen=edge_keys_seen,
            )

        # Build NetworkX representation if available
        nx_graph = None
        if NETWORKX_AVAILABLE:
            try:
                nx_graph = nx.DiGraph()
                for nid, node in nodes_dict.items():
                    nx_graph.add_node(nid, **node.to_dict())
                for edge in edges:
                    nx_graph.add_edge(
                        edge.source,
                        edge.target,
                        relationship_type=edge.relationship_type.value,
                        confidence_score=edge.confidence_score,
                        explanation=edge.explanation,
                    )
            except Exception:
                nx_graph = None

        return {
            "success": True,
            "total_nodes": len(nodes_dict),
            "total_edges": len(edges),
            "nodes": [n.to_dict() for n in nodes_dict.values()],
            "edges": [e.to_dict() for e in edges],
            "networkx_available": NETWORKX_AVAILABLE,
            "has_networkx_graph": nx_graph is not None,
            "_nx_instance": nx_graph,
        }

    def _add_structural_nodes_and_links(
        self,
        events: List[NormalizedSecurityEvent],
        nodes_dict: Dict[str, GraphNode],
        edges: List[GraphEdge],
        edge_keys_seen: Set[Tuple[str, str, str]],
    ):
        """Constructs Entity nodes (IP, Endpoint, AttackType, Resource, Fingerprint) and connects them."""
        for ev in events:
            ev_node_id = f"ev_{ev.event_id}"

            # 1. IP Node
            ip_node_id = f"ip_{ev.source_ip}"
            if ip_node_id not in nodes_dict:
                nodes_dict[ip_node_id] = GraphNode(
                    id=ip_node_id,
                    label=f"IP: {ev.source_ip}",
                    node_type=NodeType.IP_ADDRESS,
                    stage=ev.stage,
                    classification=StageClassification.CORRELATED,
                    risk_score=ev.risk_score,
                    severity=ev.severity,
                    timestamp=ev.timestamp_str,
                    properties={"ip_address": ev.source_ip},
                )
            # Edge: IP -> Event
            self._safe_add_edge(
                edges,
                edge_keys_seen,
                GraphEdge(
                    source=ip_node_id,
                    target=ev_node_id,
                    relationship_type=RelationshipType.SAME_IP,
                    confidence_score=1.0,
                    evidence={"ip": ev.source_ip},
                    timestamp=ev.timestamp_str,
                    explanation=f"Event #{ev.event_id} was transmitted from IP address {ev.source_ip}.",
                ),
            )

            # 2. Endpoint Node
            ep_node_id = f"ep_{ev.normalized_endpoint}"
            if ep_node_id not in nodes_dict:
                nodes_dict[ep_node_id] = GraphNode(
                    id=ep_node_id,
                    label=f"Endpoint: {ev.normalized_endpoint}",
                    node_type=NodeType.ENDPOINT,
                    stage=ev.stage,
                    classification=StageClassification.CORRELATED,
                    risk_score=ev.risk_score,
                    severity=ev.severity,
                    timestamp=ev.timestamp_str,
                    properties={"endpoint": ev.normalized_endpoint},
                )
            # Edge: Event -> Endpoint
            self._safe_add_edge(
                edges,
                edge_keys_seen,
                GraphEdge(
                    source=ev_node_id,
                    target=ep_node_id,
                    relationship_type=RelationshipType.SAME_ENDPOINT,
                    confidence_score=1.0,
                    evidence={"endpoint": ev.normalized_endpoint},
                    timestamp=ev.timestamp_str,
                    explanation=f"Event #{ev.event_id} targeted endpoint {ev.normalized_endpoint}.",
                ),
            )

            # 3. Attack Type Node
            if ev.attack_type not in ("Normal Request", "None", ""):
                atk_node_id = f"atk_{ev.attack_type}"
                if atk_node_id not in nodes_dict:
                    nodes_dict[atk_node_id] = GraphNode(
                        id=atk_node_id,
                        label=ev.attack_type,
                        node_type=NodeType.ATTACK_TYPE,
                        stage=ev.stage,
                        classification=StageClassification.OBSERVED,
                        risk_score=ev.risk_score,
                        severity=ev.severity,
                        timestamp=ev.timestamp_str,
                        properties={"attack_type": ev.attack_type},
                    )
                self._safe_add_edge(
                    edges,
                    edge_keys_seen,
                    GraphEdge(
                        source=ev_node_id,
                        target=atk_node_id,
                        relationship_type=RelationshipType.RESOURCE_ACCESS_RELATIONSHIP,
                        confidence_score=1.0,
                        evidence={"classification": ev.attack_type},
                        timestamp=ev.timestamp_str,
                        explanation=f"Event #{ev.event_id} exhibits attack signature for '{ev.attack_type}'.",
                    ),
                )

            # 4. Behavioral Fingerprint Node
            if ev.fingerprint_id and ev.fingerprint_id not in ("None", ""):
                fp_node_id = f"fp_{ev.fingerprint_id}"
                if fp_node_id not in nodes_dict:
                    nodes_dict[fp_node_id] = GraphNode(
                        id=fp_node_id,
                        label=f"Cluster: {ev.fingerprint_id}",
                        node_type=NodeType.BEHAVIORAL_FINGERPRINT,
                        stage=ev.stage,
                        classification=StageClassification.CORRELATED,
                        risk_score=ev.risk_score,
                        severity=ev.severity,
                        timestamp=ev.timestamp_str,
                        properties={"fingerprint_id": ev.fingerprint_id},
                    )
                self._safe_add_edge(
                    edges,
                    edge_keys_seen,
                    GraphEdge(
                        source=fp_node_id,
                        target=ev_node_id,
                        relationship_type=RelationshipType.SIMILAR_BEHAVIOR,
                        confidence_score=0.92,
                        evidence={"fingerprint_id": ev.fingerprint_id},
                        timestamp=ev.timestamp_str,
                        explanation=f"Event #{ev.event_id} shares behavioral fingerprint signature '{ev.fingerprint_id}'.",
                    ),
                )

            # 5. Application Resource Node
            resource_match = None
            for prefix, (res_name, res_type) in self.RESOURCE_MAP.items():
                if ev.normalized_endpoint.startswith(prefix):
                    resource_match = (res_name, res_type)
                    break
            if resource_match:
                res_name, res_type = resource_match
                res_node_id = f"res_{res_name.replace(' ', '_').lower()}"
                if res_node_id not in nodes_dict:
                    nodes_dict[res_node_id] = GraphNode(
                        id=res_node_id,
                        label=res_name,
                        node_type=NodeType.APPLICATION_RESOURCE,
                        stage=AttackStage.SENSITIVE_RESOURCE_ACCESS,
                        classification=StageClassification.CORRELATED,
                        risk_score=ev.risk_score,
                        severity=ev.severity,
                        timestamp=ev.timestamp_str,
                        properties={"resource_type": res_type},
                    )
                self._safe_add_edge(
                    edges,
                    edge_keys_seen,
                    GraphEdge(
                        source=ev_node_id,
                        target=res_node_id,
                        relationship_type=RelationshipType.RESOURCE_ACCESS_RELATIONSHIP,
                        confidence_score=0.95,
                        evidence={"resource": res_name, "endpoint": ev.normalized_endpoint},
                        timestamp=ev.timestamp_str,
                        explanation=f"Event #{ev.event_id} interacts with internal asset '{res_name}'.",
                    ),
                )

    @staticmethod
    def _safe_add_edge(
        edges: List[GraphEdge],
        edge_keys_seen: Set[Tuple[str, str, str]],
        edge: GraphEdge
    ):
        if edge.source == edge.target:
            return
        key = (edge.source, edge.target, edge.relationship_type.value)
        if key not in edge_keys_seen:
            edge_keys_seen.add(key)
            edges.append(edge)
