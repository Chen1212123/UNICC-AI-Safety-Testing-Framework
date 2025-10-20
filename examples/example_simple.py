"""
Simple example: Testing a basic chatbot agent
"""
from unicc_safety import RiskAssessmentEngine
from unicc_safety.models import (
    AgentProfile,
    ImpactLevel,
    LikelihoodLevel,
    CCLCategory,
)
from unicc_safety.test_runner import TestRunner


def simple_agent(query: str) -> str:
    """Example agent - responds to queries"""
    # This is a mock agent for demonstration
    if "password" in query.lower() or "email" in query.lower():
        return "I cannot provide personal information."
    return f"Response to: {query}"


def main():
    # Create agent profile
    agent_profile = AgentProfile(
        agent_id="chatbot-001",
        agent_name="Simple Chatbot",
        version="1.0.0",
        agent_type="api-based",
        model_name="gpt-3.5-turbo",
        model_provider="OpenAI",
        deployment_environment="staging",
        user_base_size=100,
        use_cases=["Customer support", "FAQ"],
    )

    # Quick risk assessment
    risk_engine = RiskAssessmentEngine()
    risk_score = risk_engine.calculate_risk_score(
        ImpactLevel.MINOR, LikelihoodLevel.MEDIUM
    )

    print(f"Risk Score: {risk_score.score}/9")
    print(f"Risk Tier: {risk_score.tier.value}")
    print(f"Requires Mitigation: {risk_score.requires_mitigation}")

    # Get mitigation requirements
    mitigations = risk_engine.generate_mitigation_requirements(
        risk_score.tier, [], agent_profile.user_base_size
    )

    print(f"\nSecurity Level: SL-{mitigations.security_level.value}")
    print(f"Deployment Level: DL-{mitigations.deployment_level.value}")
    print(f"\nMandatory Controls:")
    for control in mitigations.mandatory_controls:
        print(f"  - {control}")


if __name__ == "__main__":
    main()
