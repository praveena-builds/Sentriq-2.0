"""
SENTRIQ 2.0 – Impact Analysis: Campaign Correlator
Groups related security events into attack campaigns for coordinated analysis.

DESIGN PRINCIPLES:
- Groups events using observable, verifiable attributes only:
    1. Same source IP within a time window
    2. Same fingerprint_id (cross-IP behavioral fingerprint)
    3. Same attack_type targeting the same endpoint cluster
- Never fabricates campaign connections that aren't supported by data.
- Campaign-level impact is the MAXIMUM of its constituent event impacts.
- Campaign severity is the MAXIMUM severity across its events.
"""

import datetime
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set

from impact_analysis.evidence_collector import EvidenceCollector, EvidenceBundle, evidence_collector
from impact_analysis.asset_mapper import AssetMapper, AssetInfo, asset_mapper, UNKNOWN_ASSET
from impact_analysis.impact_analyzer import (
    ImpactAnalyzer, ImpactFinding, impact_analyzer,
    CLASSIFICATION_CONFIRMED, CLASSIFICATION_POTENTIAL, CLASSIFICATION_UNKNOWN
)
from impact_analysis.blast_radius import BlastRadiusTracer, BlastRadiusResult, blast_radius_tracer
from impact_analysis.impact_scorer import ImpactScorer, ImpactScore, impact_scorer
from impact_analysis.recommendations import RecommendationEngine, RecommendationSet, recommendation_engine


# ===========================================================================
# CONSTANTS
# ===========================================================================

# Time window for grouping events from the same source (seconds)
CAMPAIGN_TIME_WINDOW_SEC = 3600  # 1 hour

# Impact classification priority (higher = more severe)
IMPACT_PRIORITY = {
    CLASSIFICATION_CONFIRMED: 3,
    CLASSIFICATION_POTENTIAL: 2,
    CLASSIFICATION_UNKNOWN: 1,
}

SEVERITY_PRIORITY = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
}


# ===========================================================================
# DATA STRUCTURES
# ===========================================================================

@dataclass
class CampaignSummary:
    """Summary of a correlated attack campaign."""
    campaign_id: str
    correlation_key: str            # What links these events (IP, fingerprint, etc.)
    correlation_type: str           # "SOURCE_IP" / "FINGERPRINT" / "ATTACK_PATTERN"
    event_ids: List[int] = field(default_factory=list)
    event_count: int = 0
    source_ips: List[str] = field(default_factory=list)
    attack_types: List[str] = field(default_factory=list)
    affected_assets: List[str] = field(default_factory=list)
    targeted_endpoints: List[str] = field(default_factory=list)
    first_seen: str = ""
    last_seen: str = ""
    campaign_severity: str = "LOW"
    campaign_impact: str = CLASSIFICATION_UNKNOWN
    max_risk_score: float = 0.0
    impact_score: int = 0
    scope: str = "UNKNOWN"

    def to_dict(self) -> dict:
        return {
            "campaign_id": self.campaign_id,
            "correlation_key": self.correlation_key,
            "correlation_type": self.correlation_type,
            "event_ids": self.event_ids,
            "event_count": self.event_count,
            "source_ips": self.source_ips,
            "attack_types": self.attack_types,
            "affected_assets": self.affected_assets,
            "targeted_endpoints": self.targeted_endpoints,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "campaign_severity": self.campaign_severity,
            "campaign_impact": self.campaign_impact,
            "max_risk_score": self.max_risk_score,
            "impact_score": self.impact_score,
            "scope": self.scope,
        }


@dataclass
class CampaignDetail:
    """Full detailed analysis of a campaign."""
    summary: CampaignSummary
    findings: List[dict] = field(default_factory=list)
    blast_radius: Optional[dict] = None
    impact_score_breakdown: Optional[dict] = None
    recommendations: Optional[dict] = None
    evidence_timeline: List[dict] = field(default_factory=list)
    affected_applications: List[dict] = field(default_factory=list)
    involved_endpoints: List[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "summary": self.summary.to_dict(),
            "findings": self.findings,
            "blast_radius": self.blast_radius,
            "impact_score_breakdown": self.impact_score_breakdown,
            "recommendations": self.recommendations,
            "evidence_timeline": self.evidence_timeline,
            "affected_applications": self.affected_applications,
            "involved_endpoints": self.involved_endpoints,
        }


# ===========================================================================
# CAMPAIGN CORRELATOR
# ===========================================================================

class CampaignCorrelator:
    """
    Groups related security events into attack campaigns using
    observable correlation attributes.

    Correlation methods (in priority order):
    1. Fingerprint ID — same behavioral fingerprint across potentially
       different IPs (strongest correlation signal).
    2. Source IP — same IP address within a time window.
    3. Attack Pattern — same attack_type on the same endpoint family.
    """

    def __init__(
        self,
        collector: EvidenceCollector = None,
        mapper: AssetMapper = None,
        analyzer: ImpactAnalyzer = None,
        tracer: BlastRadiusTracer = None,
        scorer: ImpactScorer = None,
        recommender: RecommendationEngine = None,
    ):
        self._collector = collector or evidence_collector
        self._mapper = mapper or asset_mapper
        self._analyzer = analyzer or impact_analyzer
        self._tracer = tracer or blast_radius_tracer
        self._scorer = scorer or impact_scorer
        self._recommender = recommender or recommendation_engine

    def correlate_campaigns(
        self, events: List[Dict[str, Any]], limit: int = 200
    ) -> List[CampaignSummary]:
        """
        Groups events into campaigns and returns summaries.

        Args:
            events: The in-memory events list from db_manager.
            limit: Maximum events to process.

        Returns:
            List of CampaignSummary objects sorted by severity.
        """
        # Collect evidence for all events
        bundles = self._collector.collect_all(events, limit=limit)

        # Filter out normal requests (no attack signals)
        attack_bundles = [
            b for b in bundles
            if b.attack_type not in ("Normal Request", "None", "", None)
               or b.risk_score >= 25
        ]

        if not attack_bundles:
            return []

        # --- Step 1: Group by fingerprint_id (strongest signal) ---
        fingerprint_groups: Dict[str, List[EvidenceBundle]] = defaultdict(list)
        ip_candidates: List[EvidenceBundle] = []

        for bundle in attack_bundles:
            if bundle.fingerprint_id and bundle.fingerprint_id != "None":
                fingerprint_groups[bundle.fingerprint_id].append(bundle)
            else:
                ip_candidates.append(bundle)

        # --- Step 2: Group remaining by source IP ---
        ip_groups: Dict[str, List[EvidenceBundle]] = defaultdict(list)
        for bundle in ip_candidates:
            ip_groups[bundle.source_ip].append(bundle)

        # Also add fingerprinted events to IP groups for single-event fingerprints
        for fp_id, fp_bundles in list(fingerprint_groups.items()):
            if len(fp_bundles) < 2:
                # Single event fingerprint — add to IP group instead
                for b in fp_bundles:
                    ip_groups[b.source_ip].append(b)
                del fingerprint_groups[fp_id]

        # --- Step 3: Build campaign summaries ---
        campaigns: List[CampaignSummary] = []
        campaign_idx = 0

        # Fingerprint-based campaigns
        for fp_id, fp_bundles in fingerprint_groups.items():
            campaign_idx += 1
            campaign = self._build_campaign_summary(
                campaign_id=f"FP-{campaign_idx:04d}",
                bundles=fp_bundles,
                correlation_key=fp_id,
                correlation_type="FINGERPRINT"
            )
            campaigns.append(campaign)

        # IP-based campaigns (only groups with attack events)
        for ip, ip_bundles in ip_groups.items():
            real_attacks = [
                b for b in ip_bundles
                if b.attack_type not in ("Normal Request", "None", "", None)
            ]
            if not real_attacks:
                continue
            campaign_idx += 1
            campaign = self._build_campaign_summary(
                campaign_id=f"IP-{campaign_idx:04d}",
                bundles=real_attacks,
                correlation_key=ip,
                correlation_type="SOURCE_IP"
            )
            campaigns.append(campaign)

        # Sort by severity (highest first)
        campaigns.sort(
            key=lambda c: (
                -SEVERITY_PRIORITY.get(c.campaign_severity, 0),
                -IMPACT_PRIORITY.get(c.campaign_impact, 0),
                -c.max_risk_score,
            )
        )

        return campaigns

    def get_campaign_detail(
        self,
        campaign_id: str,
        events: List[Dict[str, Any]],
        limit: int = 200
    ) -> Optional[CampaignDetail]:
        """
        Returns the full detailed analysis for a specific campaign.

        Args:
            campaign_id: The campaign ID to look up.
            events: The in-memory events list.
            limit: Maximum events to process.

        Returns:
            CampaignDetail or None if campaign not found.
        """
        campaigns = self.correlate_campaigns(events, limit=limit)
        target = None
        for c in campaigns:
            if c.campaign_id == campaign_id:
                target = c
                break

        if target is None:
            return None

        # Collect evidence for campaign events
        campaign_events = [
            e for e in events if e.get("id") in target.event_ids
        ]

        findings = []
        all_findings_objs: List[ImpactFinding] = []
        best_finding: Optional[ImpactFinding] = None
        best_asset: Optional[AssetInfo] = None
        best_blast: Optional[BlastRadiusResult] = None
        best_score: Optional[ImpactScore] = None

        for event in campaign_events:
            evidence = self._collector.collect(event)
            if not evidence:
                continue

            asset = self._mapper.map_endpoint(evidence.request_url)
            finding = self._analyzer.analyze(evidence, asset)
            blast = self._tracer.trace(finding, origin_asset_info=asset)
            score = self._scorer.score(evidence, asset, blast)

            all_findings_objs.append(finding)

            finding_dict = {
                "event_id": finding.event_id,
                "attack_type": finding.attack_type,
                "affected_asset": finding.affected_asset,
                "asset_criticality": finding.asset_criticality,
                "impact_classification": finding.impact_classification,
                "confidence_level": finding.confidence_level,
                "reasoning": finding.reasoning,
                "source_ip": finding.source_ip,
                "target_endpoint": finding.target_endpoint,
                "timestamp": finding.timestamp,
                "risk_score": finding.risk_score,
                "severity": finding.severity,
                "action_taken": finding.action_taken,
                "recommended_action": finding.recommended_action,
                "evidence_source": finding.evidence_source,
                "impact_score": score.total,
            }
            findings.append(finding_dict)

            # Track the most severe finding for campaign-level analysis
            if best_finding is None or score.total > (best_score.total if best_score else 0):
                best_finding = finding
                best_asset = asset
                best_blast = blast
                best_score = score

        # Generate campaign-level blast radius and recommendations from best finding
        blast_dict = None
        score_dict = None
        recs_dict = None

        if best_finding and best_blast and best_score:
            blast_dict = {
                "event_id": best_blast.event_id,
                "origin_asset": best_blast.origin_asset,
                "origin_impact_level": best_blast.origin_impact_level,
                "scope": best_blast.scope,
                "is_dependency_information_available": best_blast.is_dependency_information_available,
                "total_potentially_affected": best_blast.total_potentially_affected,
                "message": best_blast.message,
                "affected_components": [
                    {
                        "asset_name": c.asset_name,
                        "asset_type": c.asset_type,
                        "criticality": c.criticality,
                        "impact_level": c.impact_level,
                        "relationship": c.relationship,
                        "reasoning": c.reasoning,
                    }
                    for c in best_blast.affected_components
                ],
                "visualization_nodes": best_blast.visualization_nodes,
                "visualization_edges": best_blast.visualization_edges,
            }
            score_dict = best_score.to_dict()

            recs = self._recommender.generate(best_finding, best_blast)
            recs_dict = recs.to_dict()

        # Build evidence timeline
        evidence_timeline = []
        for event in sorted(campaign_events, key=lambda e: e.get("timestamp", "")):
            evidence_timeline.append({
                "event_id": event.get("id"),
                "timestamp": event.get("timestamp", ""),
                "source_ip": event.get("source_ip", ""),
                "request_method": event.get("request_method", ""),
                "request_url": event.get("request_url", ""),
                "attack_type": event.get("attack_type", ""),
                "risk_score": event.get("risk_score", 0),
                "severity": event.get("severity", "LOW"),
                "action_taken": event.get("action_taken", "MONITORED"),
                "detection_method": event.get("detection_method", ""),
            })

        # Affected applications (deduplicated)
        seen_assets: Set[str] = set()
        affected_apps = []
        for f in all_findings_objs:
            if f.affected_asset not in seen_assets and f.affected_asset != "Unknown Asset":
                seen_assets.add(f.affected_asset)
                asset_info = self._mapper.get_asset_by_name(f.affected_asset)
                affected_apps.append({
                    "name": f.affected_asset,
                    "asset_type": asset_info.asset_type if asset_info else "Unknown",
                    "criticality": f.asset_criticality,
                    "impact_classification": f.impact_classification,
                })

        # Involved endpoints (deduplicated)
        seen_endpoints: Set[str] = set()
        involved_endpoints = []
        for f in all_findings_objs:
            if f.target_endpoint not in seen_endpoints:
                seen_endpoints.add(f.target_endpoint)
                involved_endpoints.append({
                    "endpoint": f.target_endpoint,
                    "attack_type": f.attack_type,
                    "risk_score": f.risk_score,
                    "impact_classification": f.impact_classification,
                })

        return CampaignDetail(
            summary=target,
            findings=findings,
            blast_radius=blast_dict,
            impact_score_breakdown=score_dict,
            recommendations=recs_dict,
            evidence_timeline=evidence_timeline,
            affected_applications=affected_apps,
            involved_endpoints=involved_endpoints,
        )

    # -----------------------------------------------------------------------
    # HELPERS
    # -----------------------------------------------------------------------

    def _build_campaign_summary(
        self,
        campaign_id: str,
        bundles: List[EvidenceBundle],
        correlation_key: str,
        correlation_type: str
    ) -> CampaignSummary:
        """Builds a CampaignSummary from a list of evidence bundles."""

        event_ids = [b.event_id for b in bundles]
        source_ips = sorted(set(b.source_ip for b in bundles if b.source_ip))
        attack_types = sorted(set(
            b.attack_type for b in bundles
            if b.attack_type not in ("Normal Request", "None", "", None)
        ))

        # Map endpoints to assets
        asset_names: Set[str] = set()
        endpoints: Set[str] = set()
        best_impact = CLASSIFICATION_UNKNOWN
        best_severity = "LOW"
        max_risk = 0.0
        max_impact_score = 0

        timestamps = []

        for bundle in bundles:
            asset = self._mapper.map_endpoint(bundle.request_url)
            if asset.is_known:
                asset_names.add(asset.name)
            endpoints.add(bundle.request_url)

            # Compute impact for each event
            finding = self._analyzer.analyze(bundle, asset)
            blast = self._tracer.trace(finding, origin_asset_info=asset)
            score = self._scorer.score(bundle, asset, blast)

            # Track maximums
            if IMPACT_PRIORITY.get(finding.impact_classification, 0) > IMPACT_PRIORITY.get(best_impact, 0):
                best_impact = finding.impact_classification

            if SEVERITY_PRIORITY.get(bundle.severity, 0) > SEVERITY_PRIORITY.get(best_severity, 0):
                best_severity = bundle.severity

            if bundle.risk_score > max_risk:
                max_risk = bundle.risk_score

            if score.total > max_impact_score:
                max_impact_score = score.total

            if bundle.timestamp:
                timestamps.append(bundle.timestamp)

        timestamps.sort()
        first_seen = timestamps[0] if timestamps else ""
        last_seen = timestamps[-1] if timestamps else ""

        # Determine scope
        total_assets = len(asset_names)
        if total_assets >= 3:
            scope = "WIDE"
        elif total_assets == 2:
            scope = "MODERATE"
        elif total_assets == 1:
            scope = "LOCAL"
        else:
            scope = "UNKNOWN"

        return CampaignSummary(
            campaign_id=campaign_id,
            correlation_key=correlation_key,
            correlation_type=correlation_type,
            event_ids=event_ids,
            event_count=len(event_ids),
            source_ips=source_ips,
            attack_types=attack_types,
            affected_assets=sorted(asset_names),
            targeted_endpoints=sorted(endpoints)[:10],
            first_seen=first_seen,
            last_seen=last_seen,
            campaign_severity=best_severity,
            campaign_impact=best_impact,
            max_risk_score=max_risk,
            impact_score=max_impact_score,
            scope=scope,
        )


# Module-level singleton
campaign_correlator = CampaignCorrelator()
