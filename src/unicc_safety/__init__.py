"""
UNICC AI Safety Testing Framework

A comprehensive framework for testing AI agents in humanitarian contexts,
aligned with EU AI Act, NIST AI RMF, ISO 42001, and UN ethical principles.
"""

__version__ = "1.0.0"
__author__ = "UNICC AI Safety Team"

from .models import (
    RiskScore,
    RiskTier,
    CCLCategory,
    TestResult,
    SafetyMetrics,
)
from .risk_engine import RiskAssessmentEngine
from .ccl_detector import CCLDetector

__all__ = [
    "RiskScore",
    "RiskTier",
    "CCLCategory",
    "TestResult",
    "SafetyMetrics",
    "RiskAssessmentEngine",
    "CCLDetector",
]
