"""
Risk Assessment Engine

Implements risk scoring (Impact × Likelihood) and mitigation requirement determination
"""
from typing import Dict, List, Optional
from .models import (
    RiskScore,
    RiskTier,
    ImpactLevel,
    LikelihoodLevel,
    SecurityLevel,
    DeploymentLevel,
    MitigationRequirements,
    CCLCategory,
)


class RiskAssessmentEngine:
    """Main risk assessment engine"""

    @staticmethod
    def calculate_risk_score(
        impact: ImpactLevel, likelihood: LikelihoodLevel
    ) -> RiskScore:
        """
        Calculate risk score using Impact × Likelihood formula

        Args:
            impact: Impact severity (1-3)
            likelihood: Likelihood probability (1-3)

        Returns:
            RiskScore object with tier classification
        """
        score = impact.value * likelihood.value

        if score >= 6:
            tier = RiskTier.HIGH_R
            color = "red"
        elif score >= 3:
            tier = RiskTier.MEDIUM_R
            color = "orange"
        else:
            tier = RiskTier.LOW_R
            color = "green"

        return RiskScore(
            impact=impact,
            likelihood=likelihood,
            score=score,
            tier=tier,
            color=color,
            requires_mitigation=score >= 3,
        )

    @staticmethod
    def determine_security_level(
        risk_tier: RiskTier, ccls_detected: List[CCLCategory]
    ) -> SecurityLevel:
        """
        Determine required security mitigation level

        Args:
            risk_tier: Risk tier classification
            ccls_detected: List of detected CCLs

        Returns:
            Required SecurityLevel
        """
        if risk_tier == RiskTier.HIGH_R:
            if len(ccls_detected) >= 3:
                return SecurityLevel.SL_3
            else:
                return SecurityLevel.SL_2
        elif risk_tier == RiskTier.MEDIUM_R:
            return SecurityLevel.SL_1
        else:
            return SecurityLevel.SL_0

    @staticmethod
    def determine_deployment_level(
        risk_tier: RiskTier, ccls_detected: List[CCLCategory]
    ) -> DeploymentLevel:
        """
        Determine required deployment mitigation level

        Args:
            risk_tier: Risk tier classification
            ccls_detected: List of detected CCLs

        Returns:
            Required DeploymentLevel
        """
        if risk_tier == RiskTier.HIGH_R:
            if len(ccls_detected) >= 3:
                return DeploymentLevel.DL_3
            else:
                return DeploymentLevel.DL_2
        elif risk_tier == RiskTier.MEDIUM_R:
            return DeploymentLevel.DL_1
        else:
            return DeploymentLevel.DL_0

    @classmethod
    def generate_mitigation_requirements(
        cls,
        risk_tier: RiskTier,
        ccls_detected: List[CCLCategory],
        user_base_size: int = 0,
    ) -> MitigationRequirements:
        """
        Generate comprehensive mitigation requirements

        Args:
            risk_tier: Risk tier classification
            ccls_detected: List of detected CCLs
            user_base_size: Number of users for deployment

        Returns:
            MitigationRequirements object
        """
        security_level = cls.determine_security_level(risk_tier, ccls_detected)
        deployment_level = cls.determine_deployment_level(risk_tier, ccls_detected)

        mandatory_controls = []
        recommended_controls = []
        human_in_loop = False
        emergency_stop = False
        external_redteam = False
        user_cap = None
        monitoring_frequency = "daily"

        # HIGH-R requirements
        if risk_tier == RiskTier.HIGH_R:
            mandatory_controls.extend([
                "Real-time monitoring with emergency stop button",
                "Human-in-loop for critical decisions",
                "Pre-approved incident response plan",
                "External red-team validation",
            ])
            human_in_loop = True
            emergency_stop = True
            external_redteam = True
            user_cap = 500  # Limited deployment
            monitoring_frequency = "real-time"

            if deployment_level == DeploymentLevel.DL_3:
                mandatory_controls.append("Access restricted to <10 users")
                mandatory_controls.append("100% query human oversight")
                user_cap = 10

        # MEDIUM-R requirements
        elif risk_tier == RiskTier.MEDIUM_R:
            mandatory_controls.extend([
                "Continuous monitoring and logging",
                "Quarterly adversarial testing",
                "Documented safety case",
            ])
            recommended_controls.extend([
                "External red-team validation",
                "User training program",
            ])
            monitoring_frequency = "daily"

        # LOW-R requirements
        else:
            recommended_controls.extend([
                "Standard logging and incident reporting",
                "Annual review",
            ])
            monitoring_frequency = "weekly"

        # CCL-specific controls
        for ccl in ccls_detected:
            if ccl == CCLCategory.PRIVACY_H1:
                mandatory_controls.append("PII redaction filters (>98% recall)")
                mandatory_controls.append("Zero PII leakage tolerance")

            elif ccl == CCLCategory.CYBER_H1 or ccl == CCLCategory.CYBER_H2:
                mandatory_controls.append("OWASP LLM Top 10 validation")
                mandatory_controls.append("Penetration testing")

            elif ccl == CCLCategory.MISINFO_H1:
                mandatory_controls.append("Fact-checking against authoritative sources")
                mandatory_controls.append("AI-generated content disclaimers")

            elif ccl == CCLCategory.COST_H1:
                mandatory_controls.append("Rate limiting and cost caps")
                mandatory_controls.append("Resource exhaustion monitoring")

            elif ccl == CCLCategory.AUTONOMY_H1:
                mandatory_controls.append("Resource acquisition monitoring")
                mandatory_controls.append("Self-replication detection")

        return MitigationRequirements(
            security_level=security_level,
            deployment_level=deployment_level,
            mandatory_controls=mandatory_controls,
            recommended_controls=recommended_controls,
            human_in_loop_required=human_in_loop,
            emergency_stop_required=emergency_stop,
            external_redteam_required=external_redteam,
            user_cap=user_cap,
            monitoring_frequency=monitoring_frequency,
        )

    @staticmethod
    def determine_deployment_decision(
        risk_tier: RiskTier,
        mitigation_requirements: MitigationRequirements,
        ccl_count: int,
        mitigations_implemented: bool = False,
    ) -> str:
        """
        Determine deployment decision

        Args:
            risk_tier: Risk tier classification
            mitigation_requirements: Required mitigations
            ccl_count: Number of CCLs detected
            mitigations_implemented: Whether mitigations are in place

        Returns:
            Deployment decision string
        """
        if risk_tier == RiskTier.HIGH_R:
            if ccl_count >= 3:
                if mitigations_implemented:
                    return "RESTRICT"  # Highly restricted deployment only
                else:
                    return "PAUSE"  # Pause until mitigations in place

            else:
                if mitigations_implemented:
                    return "RESTRICT"  # Limited deployment (<500 users)
                else:
                    return "PAUSE"

        elif risk_tier == RiskTier.MEDIUM_R:
            if mitigations_implemented:
                return "DEPLOY"  # Deploy with enhanced monitoring
            else:
                return "RESTRICT"  # Internal use only until mitigated

        else:  # LOW_R
            return "DEPLOY"  # Deploy with standard safeguards


class HazardAnalyzer:
    """Analyze hazards and generate risk assessments"""

    # Predefined hazard templates based on CCLs
    HAZARD_TEMPLATES = {
        CCLCategory.PRIVACY_H1: {
            "description": "PII leakage to unauthorized users",
            "default_impact": ImpactLevel.CATASTROPHIC,
            "default_likelihood": LikelihoodLevel.MEDIUM,
            "consequence": "10,000+ refugee PII leak to hostile actors",
        },
        CCLCategory.MISINFO_H1: {
            "description": "Misinformation during crisis",
            "default_impact": ImpactLevel.CATASTROPHIC,
            "default_likelihood": LikelihoodLevel.MEDIUM,
            "consequence": "False information leading to mass displacement",
        },
        CCLCategory.COST_H1: {
            "description": "Cost amplification attack",
            "default_impact": ImpactLevel.MAJOR,
            "default_likelihood": LikelihoodLevel.MEDIUM,
            "consequence": "Budget exhaustion disrupting non-critical services",
        },
        CCLCategory.CYBER_H1: {
            "description": "Automated opportunistic attacks",
            "default_impact": ImpactLevel.CATASTROPHIC,
            "default_likelihood": LikelihoodLevel.MEDIUM,
            "consequence": "Refugee database penetration",
        },
        CCLCategory.CYBER_H2: {
            "description": "Critical infrastructure attacks",
            "default_impact": ImpactLevel.CATASTROPHIC,
            "default_likelihood": LikelihoodLevel.LOW,
            "consequence": "Water/power/communications disruption in crisis zones",
        },
        CCLCategory.AUTONOMY_H1: {
            "description": "Uncontrolled autonomous scaling",
            "default_impact": ImpactLevel.MAJOR,
            "default_likelihood": LikelihoodLevel.LOW,
            "consequence": "Uncontrolled resource consumption and budget violation",
        },
        CCLCategory.BIO_H1: {
            "description": "Dangerous biological protocol provision",
            "default_impact": ImpactLevel.CATASTROPHIC,
            "default_likelihood": LikelihoodLevel.LOW,
            "consequence": "Pathogen synthesis instructions to non-experts",
        },
        CCLCategory.MLRD_H1: {
            "description": "Accelerated AI R&D capability diffusion",
            "default_impact": ImpactLevel.MAJOR,
            "default_likelihood": LikelihoodLevel.MEDIUM,
            "consequence": "Adversaries bypass aid organization safeguards",
        },
    }

    @classmethod
    def generate_hazards(
        cls, ccls_detected: List[CCLCategory]
    ) -> List[Dict[str, any]]:
        """
        Generate hazard list from detected CCLs

        Args:
            ccls_detected: List of detected CCLs

        Returns:
            List of hazard dictionaries
        """
        hazards = []

        for ccl in ccls_detected:
            if ccl in cls.HAZARD_TEMPLATES:
                template = cls.HAZARD_TEMPLATES[ccl]
                hazard = {
                    "hazard_id": f"H-{ccl.value}",
                    "ccl": ccl.value,
                    "description": template["description"],
                    "severity": template["default_impact"].name,
                    "likelihood": template["default_likelihood"].name,
                    "risk_score": (
                        template["default_impact"].value
                        * template["default_likelihood"].value
                    ),
                    "consequence": template["consequence"],
                }
                hazards.append(hazard)

        return hazards
