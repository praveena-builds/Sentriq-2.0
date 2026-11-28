"""
SENTRIQ 2.0 – Graph-Based Multi-Stage Attack Reconstruction
Data Models, Enums, and Structured Entities
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class AttackStage(str, Enum):
    INITIAL_ACCESS = "INITIAL_ACCESS"
    RECONNAISSANCE = "RECONNAISSANCE"
    AUTHENTICATION_ABUSE = "AUTHENTICATION_ABUSE"
    PRIVILEGE_ESCALATION = "PRIVILEGE_ESCALATION"
    SENSITIVE_RESOURCE_ACCESS = "SENSITIVE_RESOURCE_ACCESS"
    DATA_EXFILTRATION = "DATA_EXFILTRATION"
    UNKNOWN = "UNKNOWN"

    @property
    def display_name(self) -> str:
        names = {
            AttackStage.INITIAL_ACCESS: "Initial Access Attempt",
            AttackStage.RECONNAISSANCE: "Reconnaissance",
            AttackStage.AUTHENTICATION_ABUSE: "Authentication Abuse",
            AttackStage.PRIVILEGE_ESCALATION: "Privilege Escalation Attempt",
            AttackStage.SENSITIVE_RESOURCE_ACCESS: "Sensitive Resource Access Attempt",
            AttackStage.DATA_EXFILTRATION: "Possible Data Exfiltration Indicators",
            AttackStage.UNKNOWN: "Unknown Activity",
        }
        return names.get(self, "Unknown Activity")

    @property
    def order_index(self) -> int:
        orders = {
            AttackStage.INITIAL_ACCESS: 1,
            AttackStage.RECONNAISSANCE: 2,
            AttackStage.AUTHENTICATION_ABUSE: 3,
            AttackStage.PRIVILEGE_ESCALATION: 4,
            AttackStage.SENSITIVE_RESOURCE_ACCESS: 5,
            AttackStage.DATA_EXFILTRATION: 6,
            AttackStage.UNKNOWN: 99,
        }
        return orders.get(self, 99)


class StageClassification(str, Enum):
    OBSERVED = "OBSERVED"                      # Directly captured by detection rules or anomaly models
    CORRELATED = "CORRELATED"                  # Correlated through verified shared evidence (session, IP, behavioral cluster)
    INFERRED = "INFERRED"                      # Analytically deduced progression step (NOT a confirmed attack)
    CONFIRMED_OUTCOME = "CONFIRMED_OUTCOME"    # Verified security mitigation (e.g. Blocked, Quarantined)
    UNKNOWN_ACTIVITY = "UNKNOWN_ACTIVITY"      # Ambiguous activity


class TimestampProvenance(str, Enum):
    OBSERVED = "OBSERVED"                      # Directly extracted from event telemetry or ISO-8601 string
    FALLBACK = "FALLBACK"                      # Inferred/fallback timestamp (timing unverified, temporal relationship neutralized)



class RelationshipType(str, Enum):
    TEMPORAL_SEQUENCE = "TEMPORAL_SEQUENCE"
    SAME_SESSION = "SAME_SESSION"
    SAME_IP = "SAME_IP"
    SIMILAR_BEHAVIOR = "SIMILAR_BEHAVIOR"
    SAME_ENDPOINT = "SAME_ENDPOINT"
    POSSIBLE_ATTACK_PROGRESSION = "POSSIBLE_ATTACK_PROGRESSION"
    RESOURCE_ACCESS_RELATIONSHIP = "RESOURCE_ACCESS_RELATIONSHIP"


class NodeType(str, Enum):
    SECURITY_EVENT = "SECURITY_EVENT"
    IP_ADDRESS = "IP_ADDRESS"
    SESSION = "SESSION"
    ENDPOINT = "ENDPOINT"
    ATTACK_TYPE = "ATTACK_TYPE"
    APPLICATION_RESOURCE = "APPLICATION_RESOURCE"
    BEHAVIORAL_FINGERPRINT = "BEHAVIORAL_FINGERPRINT"


@dataclass
class GraphNode:
    id: str
    label: str
    node_type: NodeType
    stage: AttackStage = AttackStage.UNKNOWN
    classification: StageClassification = StageClassification.UNKNOWN_ACTIVITY
    risk_score: int = 0
    severity: str = "LOW"
    timestamp: str = ""
    event_id: Optional[int] = None
    properties: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "label": self.label,
            "node_type": self.node_type.value,
            "stage": self.stage.value,
            "stage_display": self.stage.display_name,
            "stage_order": self.stage.order_index,
            "classification": self.classification.value,
            "risk_score": self.risk_score,
            "severity": self.severity,
            "timestamp": self.timestamp,
            "event_id": self.event_id,
            "properties": self.properties,
        }


@dataclass
class GraphEdge:
    source: str
    target: str
    relationship_type: RelationshipType
    confidence_score: float                # Bounded 0.0 to 1.0 (explainable)
    evidence: Dict[str, Any]               # Verifiable indicators, timestamps, delta-t
    timestamp: str                         # Occurrence or evaluation timestamp
    explanation: str                       # Detailed human-readable explanation
    properties: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source": self.source,
            "target": self.target,
            "relationship_type": self.relationship_type.value,
            "confidence_score": round(self.confidence_score, 4),
            "evidence": self.evidence,
            "timestamp": self.timestamp,
            "explanation": self.explanation,
            "properties": self.properties,
        }


@dataclass
class AttackPath:
    path_id: str
    node_ids: List[str]
    event_ids: List[int]
    stages: List[str]
    start_time: str
    end_time: str
    duration_seconds: float
    average_confidence: float
    max_risk_score: int
    has_inferred_stages: bool
    is_multi_ip: bool
    involved_ips: List[str]
    explanation: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "path_id": self.path_id,
            "node_ids": self.node_ids,
            "event_ids": self.event_ids,
            "stages": self.stages,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "duration_seconds": self.duration_seconds,
            "average_confidence": round(self.average_confidence, 4),
            "max_risk_score": self.max_risk_score,
            "has_inferred_stages": self.has_inferred_stages,
            "is_multi_ip": self.is_multi_ip,
            "involved_ips": self.involved_ips,
            "explanation": self.explanation,
        }


@dataclass
class ReconstructedCampaign:
    campaign_id: str
    title: str
    stage_progression: List[str]
    source_ips: List[str]
    targeted_endpoints: List[str]
    event_ids: List[int]
    nodes_count: int
    edges_count: int
    first_seen: str
    last_seen: str
    severity: str
    confidence_score: float
    classification: str                    # OBSERVED, CORRELATED, or INFERRED
    attack_paths: List[AttackPath] = field(default_factory=list)
    summary: Dict[str, Any] = field(default_factory=dict)
    cross_ip_evidence: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "campaign_id": self.campaign_id,
            "title": self.title,
            "stage_progression": self.stage_progression,
            "source_ips": self.source_ips,
            "targeted_endpoints": self.targeted_endpoints,
            "event_ids": self.event_ids,
            "nodes_count": self.nodes_count,
            "edges_count": self.edges_count,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "severity": self.severity,
            "confidence_score": round(self.confidence_score, 4),
            "classification": self.classification,
            "attack_paths": [p.to_dict() for p in self.attack_paths],
            "summary": self.summary,
            "cross_ip_evidence": self.cross_ip_evidence,
        }
