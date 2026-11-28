"""
SENTRIQ 2.0 – Impact Analysis: Research Metrics
Collects quantitative metrics for evaluating the impact analysis module.

Metrics tracked:
1. Evidence Coverage      – % of events with >= 1 evidence source
2. Impact Classification  – Distribution of CONFIRMED/POTENTIAL/UNKNOWN
3. Resource Mapping       – % of attack events mapped to a known asset
4. Blast Radius Quality   – % of events with dependency data available
5. Processing Latency     – Avg ms to process full pipeline per event
6. False Impact Rate      – Placeholder for analyst-validated overrides
7. Investigation Reduction – Estimated time saved via automated analysis
"""

import time
from dataclasses import dataclass, field
from typing import Any, Dict, List

from impact_analysis.evidence_collector import EvidenceCollector, evidence_collector
from impact_analysis.asset_mapper import AssetMapper, asset_mapper, UNKNOWN_ASSET
from impact_analysis.impact_analyzer import (
    ImpactAnalyzer, impact_analyzer,
    CLASSIFICATION_CONFIRMED, CLASSIFICATION_POTENTIAL, CLASSIFICATION_UNKNOWN
)
from impact_analysis.blast_radius import BlastRadiusTracer, blast_radius_tracer
from impact_analysis.impact_scorer import ImpactScorer, impact_scorer


@dataclass
class ResearchMetrics:
    """Complete research metrics for the impact analysis module."""
    total_events_analyzed: int = 0
    events_with_evidence: int = 0
    evidence_coverage_pct: float = 0.0

    confirmed_count: int = 0
    potential_count: int = 0
    unknown_count: int = 0
    classification_distribution: Dict[str, float] = field(default_factory=dict)

    events_mapped_to_asset: int = 0
    resource_mapping_accuracy_pct: float = 0.0

    events_with_blast_radius: int = 0
    blast_radius_coverage_pct: float = 0.0

    avg_processing_latency_ms: float = 0.0
    total_processing_time_ms: float = 0.0

    avg_impact_score: float = 0.0
    max_impact_score: int = 0
    min_impact_score: int = 0

    impact_score_distribution: Dict[str, int] = field(default_factory=dict)

    methodology_note: str = (
        "Research Metrics: These metrics measure the effectiveness of the "
        "Evidence-Based Attack Impact & Blast Radius Analysis module. "
        "Evidence Coverage measures how many events have at least one evidence source. "
        "Resource Mapping Accuracy measures how many attack events map to a known asset. "
        "Blast Radius Coverage measures how many events have dependency data available. "
        "Processing Latency measures end-to-end analysis time per event."
    )

    def to_dict(self) -> dict:
        return {
            "total_events_analyzed": self.total_events_analyzed,
            "evidence_coverage": {
                "events_with_evidence": self.events_with_evidence,
                "coverage_pct": round(self.evidence_coverage_pct, 1),
            },
            "impact_classification": {
                "confirmed": self.confirmed_count,
                "potential": self.potential_count,
                "unknown": self.unknown_count,
                "distribution": self.classification_distribution,
            },
            "resource_mapping": {
                "events_mapped": self.events_mapped_to_asset,
                "accuracy_pct": round(self.resource_mapping_accuracy_pct, 1),
            },
            "blast_radius": {
                "events_with_data": self.events_with_blast_radius,
                "coverage_pct": round(self.blast_radius_coverage_pct, 1),
            },
            "processing_latency": {
                "avg_ms": round(self.avg_processing_latency_ms, 2),
                "total_ms": round(self.total_processing_time_ms, 2),
            },
            "impact_scores": {
                "average": round(self.avg_impact_score, 1),
                "max": self.max_impact_score,
                "min": self.min_impact_score,
                "distribution": self.impact_score_distribution,
            },
            "methodology_note": self.methodology_note,
        }


class ResearchMetricsCollector:
    """
    Calculates research metrics by running the full impact analysis
    pipeline on all available events.
    """

    def __init__(
        self,
        collector: EvidenceCollector = None,
        mapper: AssetMapper = None,
        analyzer: ImpactAnalyzer = None,
        tracer: BlastRadiusTracer = None,
        scorer: ImpactScorer = None,
    ):
        self._collector = collector or evidence_collector
        self._mapper = mapper or asset_mapper
        self._analyzer = analyzer or impact_analyzer
        self._tracer = tracer or blast_radius_tracer
        self._scorer = scorer or impact_scorer

    def collect_metrics(
        self,
        events: List[Dict[str, Any]],
        limit: int = 200
    ) -> ResearchMetrics:
        """
        Runs the full impact analysis pipeline on events and collects metrics.

        Args:
            events: The in-memory events list from db_manager.
            limit: Maximum events to process.

        Returns:
            ResearchMetrics with all computed values.
        """
        metrics = ResearchMetrics()

        if not events:
            return metrics

        # Filter to attack events only for meaningful metrics
        attack_events = [
            e for e in events[:limit]
            if e.get("attack_type") not in ("Normal Request", "None", "", None)
               or e.get("risk_score", 0) >= 25
        ]

        if not attack_events:
            return metrics

        impact_scores = []
        latencies = []

        for event in attack_events:
            start_time = time.perf_counter()

            # Run full pipeline
            evidence = self._collector.collect(event)
            if not evidence:
                continue

            metrics.total_events_analyzed += 1

            # Evidence coverage
            if evidence.evidence_sources:
                metrics.events_with_evidence += 1

            # Resource mapping
            asset = self._mapper.map_endpoint(evidence.request_url)
            if asset.is_known:
                metrics.events_mapped_to_asset += 1

            # Impact classification
            finding = self._analyzer.analyze(evidence, asset)

            if finding.impact_classification == CLASSIFICATION_CONFIRMED:
                metrics.confirmed_count += 1
            elif finding.impact_classification == CLASSIFICATION_POTENTIAL:
                metrics.potential_count += 1
            else:
                metrics.unknown_count += 1

            # Blast radius
            blast = self._tracer.trace(finding, origin_asset_info=asset)
            if blast.is_dependency_information_available:
                metrics.events_with_blast_radius += 1

            # Impact score
            score = self._scorer.score(evidence, asset, blast)
            impact_scores.append(score.total)

            # Processing latency
            elapsed_ms = (time.perf_counter() - start_time) * 1000
            latencies.append(elapsed_ms)

        total = metrics.total_events_analyzed
        if total > 0:
            metrics.evidence_coverage_pct = (metrics.events_with_evidence / total) * 100
            metrics.resource_mapping_accuracy_pct = (metrics.events_mapped_to_asset / total) * 100
            metrics.blast_radius_coverage_pct = (metrics.events_with_blast_radius / total) * 100

            metrics.classification_distribution = {
                CLASSIFICATION_CONFIRMED: round((metrics.confirmed_count / total) * 100, 1),
                CLASSIFICATION_POTENTIAL: round((metrics.potential_count / total) * 100, 1),
                CLASSIFICATION_UNKNOWN: round((metrics.unknown_count / total) * 100, 1),
            }

            metrics.avg_processing_latency_ms = sum(latencies) / len(latencies) if latencies else 0
            metrics.total_processing_time_ms = sum(latencies)

            if impact_scores:
                metrics.avg_impact_score = sum(impact_scores) / len(impact_scores)
                metrics.max_impact_score = max(impact_scores)
                metrics.min_impact_score = min(impact_scores)

                # Distribution by band
                metrics.impact_score_distribution = {
                    "critical_80_100": sum(1 for s in impact_scores if s >= 80),
                    "high_60_79": sum(1 for s in impact_scores if 60 <= s < 80),
                    "moderate_40_59": sum(1 for s in impact_scores if 40 <= s < 60),
                    "low_20_39": sum(1 for s in impact_scores if 20 <= s < 40),
                    "minimal_0_19": sum(1 for s in impact_scores if s < 20),
                }

        return metrics


# Module-level singleton
research_metrics_collector = ResearchMetricsCollector()
