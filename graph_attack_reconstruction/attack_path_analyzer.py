"""
SENTRIQ 2.0 – Multi-Stage Attack Path Analyzer
Reconstructs attack sequences across analytical stages, detects missing intermediate
stages, and strictly distinguishes observed, correlated, and inferred stages.
"""

from collections import defaultdict
from typing import Any, Dict, List, Optional, Set, Tuple

from .event_normalizer import NormalizedSecurityEvent
from .models import (
    AttackPath,
    AttackStage,
    GraphEdge,
    GraphNode,
    NodeType,
    RelationshipType,
    StageClassification,
)


class AttackPathAnalyzer:
    """
    Extracts directed attack paths and reconstructs multi-stage sequences.
    Strictly preserves analytical uncertainty: inferred stages are never marked as confirmed.
    """

    EXPECTED_STAGE_SEQUENCE = [
        AttackStage.INITIAL_ACCESS,
        AttackStage.RECONNAISSANCE,
        AttackStage.AUTHENTICATION_ABUSE,
        AttackStage.PRIVILEGE_ESCALATION,
        AttackStage.SENSITIVE_RESOURCE_ACCESS,
        AttackStage.DATA_EXFILTRATION,
    ]

    def __init__(self, min_path_confidence: float = 0.40):
        self.min_path_confidence = min_path_confidence

    def find_sequences(
        self,
        events: List[NormalizedSecurityEvent],
        edges: List[GraphEdge]
    ) -> List[AttackPath]:
        """
        Traces directed paths through events using PROGRESSION and TEMPORAL edges.
        Detects gaps where intermediate stages were skipped or undetected.
        """
        if not events:
            return []

        # Build adjacency mapping for progression / sequential edges
        event_map = {f"ev_{ev.event_id}": ev for ev in events}
        forward_adj: Dict[str, List[Tuple[str, float]]] = defaultdict(list)
        in_degrees: Dict[str, int] = defaultdict(int)

        progression_edges = [
            e for e in edges
            if e.relationship_type in (
                RelationshipType.POSSIBLE_ATTACK_PROGRESSION,
                RelationshipType.SIMILAR_BEHAVIOR
            )
            and e.confidence_score >= self.min_path_confidence
        ]

        # If progression edges are sparse, include highest confidence direct sequence links
        if not progression_edges:
            progression_edges = [
                e for e in edges
                if e.relationship_type in (RelationshipType.SAME_IP, RelationshipType.SAME_SESSION)
                and e.confidence_score >= self.min_path_confidence
            ]

        for edge in progression_edges:
            forward_adj[edge.source].append((edge.target, edge.confidence_score))
            in_degrees[edge.target] += 1
            if edge.source not in in_degrees:
                in_degrees[edge.source] = 0

        # Identify path origins (nodes with in_degree == 0 among involved nodes)
        all_involved = set(forward_adj.keys()) | set(in_degrees.keys())
        origins = [node_id for node_id in all_involved if in_degrees[node_id] == 0]
        if not origins and all_involved:
            # If graph has cycles or mutual edges, pick the earliest chronological event
            sorted_nodes = sorted(
                list(all_involved),
                key=lambda nid: event_map[nid].timestamp_epoch if nid in event_map else 0
            )
            origins = sorted_nodes[:3]

        paths: List[List[Tuple[str, float]]] = []
        max_paths_limit = 50

        def dfs(current: str, current_path: List[Tuple[str, float]], visited: Set[str]):
            if len(paths) >= max_paths_limit:
                return
            if len(current_path) >= 15:
                paths.append(list(current_path))
                return

            neighbors = [n for n in forward_adj.get(current, []) if n[0] not in visited]
            if not neighbors:
                if len(current_path) >= 2:
                    paths.append(list(current_path))
                return

            # Explore highest-confidence neighbors first, limiting branch factor
            neighbors.sort(key=lambda x: x[1], reverse=True)
            for neighbor, conf in neighbors[:3]:
                if len(paths) >= max_paths_limit:
                    break
                visited.add(neighbor)
                current_path.append((neighbor, conf))
                dfs(neighbor, current_path, visited)
                current_path.pop()
                visited.remove(neighbor)

        for origin in origins:
            if len(paths) >= max_paths_limit:
                break
            dfs(origin, [(origin, 1.0)], {origin})

        # Convert raw node paths into structured AttackPath models
        attack_paths: List[AttackPath] = []
        path_counter = 0

        # Sort paths by length descending and deduplicate subsets
        paths.sort(key=len, reverse=True)
        seen_event_sets = []

        for p in paths:
            node_ids = [item[0] for item in p]
            path_events = [event_map[nid] for nid in node_ids if nid in event_map]
            if len(path_events) < 2:
                continue

            event_id_set = set(ev.event_id for ev in path_events)
            # Avoid emitting identical or strictly subsumed paths
            if any(event_id_set.issubset(existing) for existing in seen_event_sets):
                continue
            seen_event_sets.append(event_id_set)

            path_counter += 1
            path_obj = self._build_attack_path(f"PATH-{path_counter:03d}", path_events, p)
            attack_paths.append(path_obj)

        return attack_paths

    def _build_attack_path(
        self,
        path_id: str,
        path_events: List[NormalizedSecurityEvent],
        node_conf_pairs: List[Tuple[str, float]]
    ) -> AttackPath:
        """Constructs an AttackPath object and analyzes stage gaps."""
        node_ids = [item[0] for item in node_conf_pairs]
        event_ids = [ev.event_id for ev in path_events]
        stages = [ev.stage.value for ev in path_events]
        involved_ips = list(dict.fromkeys(ev.source_ip for ev in path_events))
        is_multi_ip = len(involved_ips) > 1

        start_time = path_events[0].timestamp_str
        end_time = path_events[-1].timestamp_str
        duration = max(0.0, path_events[-1].timestamp_epoch - path_events[0].timestamp_epoch)

        conf_scores = [item[1] for item in node_conf_pairs if item[1] < 1.0]
        avg_conf = sum(conf_scores) / len(conf_scores) if conf_scores else 0.85
        max_risk = max(ev.risk_score for ev in path_events)

        # Check for gap / missing stages
        gap_stages = self.detect_stage_gaps(path_events)
        has_inferred = len(gap_stages) > 0

        explanation_parts = [
            f"Multi-stage path with {len(path_events)} events across {len(set(stages))} unique stages."
        ]
        if is_multi_ip:
            explanation_parts.append(
                f"Spans {len(involved_ips)} distinct IPs ({', '.join(involved_ips)}) correlated by behavioral fingerprinting."
            )
        if gap_stages:
            explanation_parts.append(
                f"Identified {len(gap_stages)} analytically inferred stage gaps ({', '.join(g.display_name for g in gap_stages)}) "
                "which were not directly observed in telemetry."
            )

        return AttackPath(
            path_id=path_id,
            node_ids=node_ids,
            event_ids=event_ids,
            stages=stages,
            start_time=start_time,
            end_time=end_time,
            duration_seconds=round(duration, 2),
            average_confidence=round(avg_conf, 4),
            max_risk_score=max_risk,
            has_inferred_stages=has_inferred,
            is_multi_ip=is_multi_ip,
            involved_ips=involved_ips,
            explanation=" ".join(explanation_parts),
        )

    def detect_stage_gaps(
        self, path_events: List[NormalizedSecurityEvent]
    ) -> List[AttackStage]:
        """
        Identifies stages that logically exist between observed stages but were not observed.
        For example: Initial Access -> Sensitive Resource Access implies inferred Privilege Escalation.
        """
        observed_stages = [ev.stage for ev in path_events if ev.stage != AttackStage.UNKNOWN]
        if len(observed_stages) < 2:
            return []

        observed_indices = sorted(list(set(s.order_index for s in observed_stages if s.order_index < 99)))
        if len(observed_indices) < 2:
            return []

        min_idx = observed_indices[0]
        max_idx = observed_indices[-1]

        missing_stages: List[AttackStage] = []
        for stage in self.EXPECTED_STAGE_SEQUENCE:
            idx = stage.order_index
            if min_idx < idx < max_idx and idx not in observed_indices:
                missing_stages.append(stage)

        return missing_stages
