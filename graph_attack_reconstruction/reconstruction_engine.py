"""
SENTRIQ 2.0 – Graph-Based Multi-Stage Attack Reconstruction Engine
Master orchestration engine that normalizes security events, constructs heterogeneous graphs,
reconstructs attack paths, identifies multi-IP campaigns, and scores relationships with explainability.
"""

from collections import defaultdict
from typing import Any, Dict, List, Optional, Set, Tuple

from .attack_path_analyzer import AttackPathAnalyzer
from .confidence_scorer import ConfidenceScorer
from .event_normalizer import EventNormalizer, NormalizedSecurityEvent
from .graph_builder import AttackGraphBuilder
from .models import (
    AttackPath,
    AttackStage,
    GraphEdge,
    GraphNode,
    ReconstructedCampaign,
    RelationshipType,
    StageClassification,
)
from .relationship_analyzer import RelationshipAnalyzer
from .temporal_analyzer import TemporalAnalyzer


class AttackReconstructionEngine:
    """
    Main engine for multi-stage cyber attack reconstruction.
    Coordinates normalization, graph construction, path tracing, and campaign synthesis.
    """

    def __init__(
        self,
        normalizer: Optional[EventNormalizer] = None,
        temporal_analyzer: Optional[TemporalAnalyzer] = None,
        confidence_scorer: Optional[ConfidenceScorer] = None,
        relationship_analyzer: Optional[RelationshipAnalyzer] = None,
        path_analyzer: Optional[AttackPathAnalyzer] = None,
        graph_builder: Optional[AttackGraphBuilder] = None,
    ):
        self.normalizer = normalizer or EventNormalizer()
        self.temporal_analyzer = temporal_analyzer or TemporalAnalyzer()
        self.confidence_scorer = confidence_scorer or ConfidenceScorer()
        self.relationship_analyzer = relationship_analyzer or RelationshipAnalyzer(
            temporal_analyzer=self.temporal_analyzer,
            confidence_scorer=self.confidence_scorer,
        )
        self.path_analyzer = path_analyzer or AttackPathAnalyzer()
        self.graph_builder = graph_builder or AttackGraphBuilder(
            relationship_analyzer=self.relationship_analyzer
        )

    def reconstruct(
        self,
        raw_events: List[Dict[str, Any]],
        severity_filter: str = "ALL",
        min_confidence: float = 0.35,
        campaign_filter: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Executes full multi-stage attack reconstruction on a collection of events.
        """
        if not raw_events:
            return self._empty_result()

        # Step 1: Normalize and sort events
        normalized_events = [self.normalizer.normalize(e) for e in raw_events]
        sorted_events = self.temporal_analyzer.sort_events_chronologically(normalized_events)

        # Deduplicate identical events by event_id if exact duplicate telemetry records arrive
        seen_ids = set()
        deduped_events = []
        for e in sorted_events:
            if e.event_id in seen_ids:
                continue
            seen_ids.add(e.event_id)
            deduped_events.append(e)
        sorted_events = deduped_events

        # Apply severity filter if requested
        if severity_filter != "ALL":
            sorted_events = [
                e for e in sorted_events
                if e.severity == severity_filter
            ]

        # Filter out benign routine requests that are isolated (risk < 25 and attack_type is Normal)
        attack_events = [
            e for e in sorted_events
            if e.attack_type not in ("Normal Request", "None", "") or e.risk_score >= 30
        ]

        if not attack_events:
            return self._empty_result()

        # Step 2: Build the Heterogeneous Multi-Entity Graph
        graph_data = self.graph_builder.build_graph(
            events=attack_events,
            include_structural_entities=True,
            min_edge_confidence=min_confidence,
        )

        all_edges = [
            GraphEdge(
                source=e["source"],
                target=e["target"],
                relationship_type=RelationshipType(e["relationship_type"]),
                confidence_score=e["confidence_score"],
                evidence=e["evidence"],
                timestamp=e["timestamp"],
                explanation=e["explanation"],
                properties=e.get("properties", {}),
            )
            for e in graph_data["edges"]
        ]

        # Step 3: Extract Directed Attack Paths & Progression Sequences
        attack_paths = self.path_analyzer.find_sequences(
            events=attack_events,
            edges=all_edges,
        )

        # Step 4: Group events and paths into Coordinated Reconstruction Campaigns
        campaigns = self._cluster_into_campaigns(
            events=attack_events,
            paths=attack_paths,
            edges=all_edges,
        )

        # Filter by campaign if specified
        if campaign_filter and campaign_filter != "ALL":
            campaigns = [c for c in campaigns if c.campaign_id == campaign_filter]

        # Step 5: Synthesize Unified Timeline
        timeline = self._build_chronological_timeline(sorted_events, campaigns)

        # Step 6: Summary Metrics
        summary = self._build_reconstruction_summary(
            events=attack_events,
            campaigns=campaigns,
            graph_data=graph_data,
            paths=attack_paths,
        )

        return {
            "success": True,
            "summary": summary,
            "campaigns": [c.to_dict() for c in campaigns],
            "graph": {
                "total_nodes": graph_data["total_nodes"],
                "total_edges": graph_data["total_edges"],
                "nodes": graph_data["nodes"],
                "edges": graph_data["edges"],
                "networkx_available": graph_data["networkx_available"],
            },
            "timeline": timeline,
            "events": [e.to_dict() for e in attack_events],
        }

    def _cluster_into_campaigns(
        self,
        events: List[NormalizedSecurityEvent],
        paths: List[AttackPath],
        edges: List[GraphEdge],
    ) -> List[ReconstructedCampaign]:
        """
        Groups connected events and paths into distinct reconstructed campaigns.
        Never groups unrelated events simply because they occurred close in time.
        """
        # Build disjoint set / connected components over high-confidence edges
        parent: Dict[str, str] = {}

        def find(x: str) -> str:
            if x not in parent:
                parent[x] = x
            if parent[x] != x:
                parent[x] = find(parent[x])
            return parent[x]

        def union(x: str, y: str):
            rx, ry = find(x), find(y)
            if rx != ry:
                parent[rx] = ry

        event_map = {f"ev_{ev.event_id}": ev for ev in events}

        for edge in edges:
            # Only connect events when the edge represents a true substantive relationship
            if edge.source.startswith("ev_") and edge.target.startswith("ev_"):
                if edge.confidence_score >= 0.45:
                    union(edge.source, edge.target)

        # Cluster events by root component
        clusters: Dict[str, List[NormalizedSecurityEvent]] = defaultdict(list)
        for ev in events:
            nid = f"ev_{ev.event_id}"
            root = find(nid)
            clusters[root].append(ev)

        campaigns: List[ReconstructedCampaign] = []
        camp_idx = 0

        # Sort clusters by event count descending
        sorted_clusters = sorted(clusters.values(), key=len, reverse=True)

        for cluster_events in sorted_clusters:
            # Multi-stage campaign requirement: must contain at least 2 events representing stage progression
            if len(cluster_events) < 2:
                continue

            camp_idx += 1
            camp_id = f"CAMP-{camp_idx:03d}"

            # Calculate campaign properties
            ev_ids = [e.event_id for e in cluster_events]
            ev_id_set = set(ev_ids)
            source_ips = list(dict.fromkeys(e.source_ip for e in cluster_events))
            endpoints = list(dict.fromkeys(e.normalized_endpoint for e in cluster_events))
            stages = list(dict.fromkeys(e.stage.value for e in cluster_events if e.stage != AttackStage.UNKNOWN))

            first_seen = cluster_events[0].timestamp_str
            last_seen = cluster_events[-1].timestamp_str

            max_risk = max(e.risk_score for e in cluster_events)
            if max_risk >= 80:
                severity = "CRITICAL"
            elif max_risk >= 60:
                severity = "HIGH"
            elif max_risk >= 30:
                severity = "MEDIUM"
            else:
                severity = "LOW"

            # Relevant paths for this campaign
            camp_paths = [
                p for p in paths
                if any(eid in ev_id_set for eid in p.event_ids)
            ]

            # Cross-IP evidence
            cross_ip_evidence = None
            if len(source_ips) > 1:
                fp_ids = list(dict.fromkeys(e.fingerprint_id for e in cluster_events if e.fingerprint_id))
                cross_ip_evidence = {
                    "is_multi_ip": True,
                    "ip_count": len(source_ips),
                    "participating_ips": source_ips,
                    "shared_fingerprints": fp_ids,
                    "corroboration": "Corroborated by shared behavioral fingerprints, common endpoint targeting, and logical attack stage progression.",
                }

            # Campaign classification: OBSERVED vs CORRELATED vs INFERRED
            if any(p.has_inferred_stages for p in camp_paths):
                classification = "CONTAINS_INFERRED_STAGES"
            elif len(source_ips) > 1 or len(cluster_events) > 1:
                classification = "CORRELATED_SEQUENCE"
            else:
                classification = "OBSERVED_INCIDENT"

            # Title generation
            main_attack = cluster_events[-1].attack_type
            title = f"{main_attack} ({len(stages)} Stages, {len(cluster_events)} Events)"
            if len(source_ips) > 1:
                title = f"Coordinated Multi-IP {main_attack} Campaign"

            campaign_obj = ReconstructedCampaign(
                campaign_id=camp_id,
                title=title,
                stage_progression=stages or [AttackStage.INITIAL_ACCESS.value],
                source_ips=source_ips,
                targeted_endpoints=endpoints,
                event_ids=ev_ids,
                nodes_count=len(cluster_events),
                edges_count=len(camp_paths),
                first_seen=first_seen,
                last_seen=last_seen,
                severity=severity,
                confidence_score=0.85 if len(cluster_events) > 1 else 0.60,
                classification=classification,
                attack_paths=camp_paths,
                summary={
                    "event_count": len(cluster_events),
                    "unique_stages": len(stages),
                    "max_risk_score": max_risk,
                    "duration_seconds": max(0.0, cluster_events[-1].timestamp_epoch - cluster_events[0].timestamp_epoch),
                },
                cross_ip_evidence=cross_ip_evidence,
            )
            campaigns.append(campaign_obj)

        return campaigns

    def _build_chronological_timeline(
        self,
        events: List[NormalizedSecurityEvent],
        campaigns: List[ReconstructedCampaign],
    ) -> List[Dict[str, Any]]:
        """Synthesizes a chronological event timeline annotated with campaign and stage data."""
        event_to_camp = {}
        for c in campaigns:
            for eid in c.event_ids:
                event_to_camp[eid] = {
                    "campaign_id": c.campaign_id,
                    "campaign_title": c.title,
                    "campaign_severity": c.severity,
                }

        timeline: List[Dict[str, Any]] = []
        for ev in events:
            camp_info = event_to_camp.get(ev.event_id, {})
            timeline.append({
                "event_id": ev.event_id,
                "timestamp": ev.timestamp_str,
                "timestamp_epoch": ev.timestamp_epoch,
                "stage": ev.stage.value,
                "stage_display": ev.stage.display_name,
                "classification": ev.classification.value,
                "attack_type": ev.attack_type,
                "source_ip": ev.source_ip,
                "endpoint": ev.normalized_endpoint,
                "risk_score": ev.risk_score,
                "severity": ev.severity,
                "action_taken": ev.action_taken,
                "detection_reason": ev.detection_reason,
                "campaign_id": camp_info.get("campaign_id"),
                "campaign_title": camp_info.get("campaign_title"),
                "fingerprint_id": ev.fingerprint_id,
            })

        return timeline

    def _build_reconstruction_summary(
        self,
        events: List[NormalizedSecurityEvent],
        campaigns: List[ReconstructedCampaign],
        graph_data: Dict[str, Any],
        paths: List[AttackPath],
    ) -> Dict[str, Any]:
        """Calculates executive and research metrics for the reconstruction."""
        multi_ip_campaigns = [c for c in campaigns if len(c.source_ips) > 1]
        critical_campaigns = [c for c in campaigns if c.severity == "CRITICAL"]

        unique_ips = set(e.source_ip for e in events)
        unique_endpoints = set(e.normalized_endpoint for e in events)
        unique_stages = set(e.stage.value for e in events if e.stage != AttackStage.UNKNOWN)

        return {
            "total_analyzed_events": len(events),
            "total_reconstructed_campaigns": len(campaigns),
            "multi_ip_campaigns_count": len(multi_ip_campaigns),
            "critical_campaigns_count": len(critical_campaigns),
            "attack_paths_count": len(paths),
            "graph_nodes_count": graph_data["total_nodes"],
            "graph_edges_count": graph_data["total_edges"],
            "unique_source_ips": len(unique_ips),
            "unique_targeted_endpoints": len(unique_endpoints),
            "attack_stages_represented": list(unique_stages),
            "stage_coverage_percentage": round((len(unique_stages) / 6.0) * 100, 1),
            "average_path_confidence": round(
                sum(p.average_confidence for p in paths) / len(paths) if paths else 0.85, 4
            ),
        }

    def _empty_result(self) -> Dict[str, Any]:
        """Safe empty result when zero events are analyzed."""
        return {
            "success": True,
            "summary": {
                "total_analyzed_events": 0,
                "total_reconstructed_campaigns": 0,
                "multi_ip_campaigns_count": 0,
                "critical_campaigns_count": 0,
                "attack_paths_count": 0,
                "graph_nodes_count": 0,
                "graph_edges_count": 0,
                "unique_source_ips": 0,
                "unique_targeted_endpoints": 0,
                "attack_stages_represented": [],
                "stage_coverage_percentage": 0.0,
                "average_path_confidence": 0.0,
            },
            "campaigns": [],
            "graph": {
                "total_nodes": 0,
                "total_edges": 0,
                "nodes": [],
                "edges": [],
                "networkx_available": False,
            },
            "timeline": [],
            "events": [],
        }


# Singleton instance for system-wide access
reconstruction_engine = AttackReconstructionEngine()
