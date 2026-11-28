"""
SENTRIQ 2.0 – Evidence-Based Attack Impact & Blast Radius Analysis
Package init.

This package provides an independent, evidence-based impact assessment
module that operates on existing security event data without modifying
any existing SENTRIQ 2.0 components.

Modules:
    asset_mapper        – Known endpoint → asset registry and dependency map
    evidence_collector  – Read-only evidence extraction from stored events
    impact_analyzer     – CONFIRMED / POTENTIAL / UNKNOWN impact classification
    blast_radius        – Asset dependency traversal and scope estimation
    impact_scorer       – Explainable 0–100 impact score calculation
    recommendations     – Advisory evidence-based mitigation recommendations
"""
