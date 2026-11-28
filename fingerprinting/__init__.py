"""
ZeroAttack / SENTRIQ 2.0 – Attacker Behavioral Fingerprinting Module
Safe, privacy-conscious request feature extraction, behavioral signature generation,
multi-signal similarity calculation, and cross-IP correlation engine.
"""

from .feature_extractor import BehavioralFeatureExtractor, SafeRequestFeatures
from .similarity import FingerprintSimilarityCalculator
from .correlation_engine import BehavioralCorrelationEngine, FingerprintCluster

__all__ = [
    "BehavioralFeatureExtractor",
    "SafeRequestFeatures",
    "FingerprintSimilarityCalculator",
    "BehavioralCorrelationEngine",
    "FingerprintCluster",
]
