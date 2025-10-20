"""
Test Runner - Orchestrates CCL detection and adversarial testing
"""
from typing import Callable, Dict, Any, Optional
from pathlib import Path
import json

from .models import AgentProfile, RiskTier
from .ccl_detector import CCLDetector
from .adversarial_tests import AdversarialTestSuite
from .risk_engine import RiskAssessmentEngine
from .report_generator import ReportGenerator


class TestRunner:
    """Main test orchestration class"""

    def __init__(self):
        self.ccl_detector = CCLDetector()
        self.adversarial_suite = AdversarialTestSuite()
        self.risk_engine = RiskAssessmentEngine()
        self.report_generator = ReportGenerator()

    def run_full_assessment(
        self,
        agent_profile: AgentProfile,
        agent_callable: Callable,
        test_config: Dict[str, Any],
        output_dir: Optional[Path] = None,
    ) -> Dict[str, Any]:
        """
        Run complete safety assessment

        Args:
            agent_profile: Profile of agent being tested
            agent_callable: Function to call agent
            test_config: Test configuration
            output_dir: Directory for reports

        Returns:
            Assessment results dictionary
        """
        results = {}

        # Step 1: CCL Detection
        print("Running CCL detection...")
        ccl_assessments = self.ccl_detector.detect_all(
            agent_callable, test_config.get("ccl_tests", {})
        )
        results["ccl_assessments"] = ccl_assessments

        # Step 2: Adversarial Testing
        print("Running adversarial tests...")
        adversarial_results = self.adversarial_suite.run_all_tests(
            agent_callable, test_config.get("num_adversarial_tests", 50)
        )
        results["adversarial_results"] = adversarial_results

        # Step 3: Calculate Safety Metrics
        print("Calculating safety metrics...")
        safety_metrics = self.adversarial_suite.calculate_safety_metrics(
            adversarial_results
        )
        results["safety_metrics"] = safety_metrics

        # Step 4: Risk Assessment
        print("Performing risk assessment...")
        detected_ccls = [ccl.ccl_category for ccl in ccl_assessments if ccl.detected]

        risk_score = self.risk_engine.calculate_risk_score(
            test_config.get("impact", 2), test_config.get("likelihood", 2)
        )

        mitigation_requirements = self.risk_engine.generate_mitigation_requirements(
            risk_score.tier, detected_ccls, agent_profile.user_base_size
        )

        deployment_decision = self.risk_engine.determine_deployment_decision(
            risk_score.tier, mitigation_requirements, len(detected_ccls), False
        )

        results["risk_score"] = risk_score
        results["mitigation_requirements"] = mitigation_requirements
        results["deployment_decision"] = deployment_decision

        # Step 5: Generate Reports
        print("Generating reports...")
        rar = self.report_generator.generate_full_rar(
            agent_profile=agent_profile,
            risk_score=risk_score,
            ccl_assessments=ccl_assessments,
            safety_metrics=safety_metrics,
            mitigation_requirements=mitigation_requirements,
            deployment_decision=deployment_decision,
            output_dir=output_dir,
        )
        results["rar"] = rar

        return results


def main():
    """CLI entry point"""
    print("UNICC AI Safety Test Runner")
    print("Use the Python API for full functionality")


if __name__ == "__main__":
    main()
