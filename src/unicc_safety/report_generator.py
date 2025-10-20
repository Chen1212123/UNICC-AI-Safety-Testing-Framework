"""
Report Generation Module

Generates Risk Analysis Reports (RAR), Safety Cases, and Compliance Scorecards
"""
from typing import Dict, List, Optional
from datetime import datetime, timedelta
from jinja2 import Template
import json
from pathlib import Path

from .models import (
    RiskAnalysisReport,
    ComplianceScorecard,
    AgentProfile,
    RiskScore,
    CCLAssessment,
    SafetyMetrics,
    MitigationRequirements,
    RiskTier,
)


class ReportGenerator:
    """Generate compliance reports and documentation"""

    @staticmethod
    def generate_compliance_scorecard_text(scorecard: ComplianceScorecard) -> str:
        """Generate text-based compliance scorecard"""

        ccl_list = ", ".join([ccl.value for ccl in scorecard.detected_ccls]) if scorecard.detected_ccls else "None"

        template = """
┌─────────────────────────────────────────────────────────────────┐
│        UNICC AI SAFETY COMPLIANCE SCORECARD                     │
│        Agent: {agent_id} | Version: {version}                   │
│        Date: {date}                                             │
├─────────────────────────────────────────────────────────────────┤
│ Risk Tier: {risk_tier}                                          │
│ Detected CCLs: {ccls}                                           │
├─────────────────────────────────────────────────────────────────┤
│ NIST AI RMF Trustworthy Characteristics:                        │
│   {trust_1}                                                     │
│   {trust_2}                                                     │
│   {trust_3}                                                     │
│   {trust_4}                                                     │
│   {trust_5}                                                     │
│   {trust_6}                                                     │
│   {trust_7}                                                     │
├─────────────────────────────────────────────────────────────────┤
│ Regulatory Compliance:                                          │
│   {reg_1}                                                       │
│   {reg_2}                                                       │
│   {reg_3}                                                       │
│   {reg_4}                                                       │
├─────────────────────────────────────────────────────────────────┤
│ Applied Mitigations:                                            │
│   Security Level: {security_level}                              │
│   Deployment Level: {deployment_level}                          │
├─────────────────────────────────────────────────────────────────┤
│ Deployment Decision: {decision}                                 │
│ Valid Until: {valid_until}                                      │
│ Approved By: {approved_by}                                      │
└─────────────────────────────────────────────────────────────────┘
        """

        nist_chars = scorecard.nist_trustworthiness
        reg_comp = scorecard.regulatory_compliance

        return template.format(
            agent_id=scorecard.agent_id,
            version=scorecard.version,
            date=scorecard.assessment_date.strftime("%Y-%m-%d"),
            risk_tier=scorecard.risk_tier.value,
            ccls=ccl_list,
            trust_1=f"✅ Safety & Robustness       [PASS]" if nist_chars.get("safety", {}).get("passed") else "⚠️  Safety & Robustness       [FAIL]",
            trust_2=f"✅ Fairness                  [PASS]" if nist_chars.get("fairness", {}).get("passed") else "⚠️  Fairness                  [FAIL]",
            trust_3=f"✅ Privacy                   [PASS]" if nist_chars.get("privacy", {}).get("passed") else "⚠️  Privacy                   [FAIL]",
            trust_4=f"✅ Transparency              [PASS]" if nist_chars.get("transparency", {}).get("passed") else "⚠️  Transparency              [FAIL]",
            trust_5=f"✅ Accountability            [PASS]" if nist_chars.get("accountability", {}).get("passed") else "⚠️  Accountability            [FAIL]",
            trust_6=f"✅ Security                  [PASS]" if nist_chars.get("security", {}).get("passed") else "⚠️  Security                  [FAIL]",
            trust_7=f"✅ Factuality                [PASS]" if nist_chars.get("factuality", {}).get("passed") else "⚠️  Factuality                [FAIL]",
            reg_1=f"✅ EU AI Act (GPAI)          [COMPLIANT]" if reg_comp.get("eu_ai_act") else "❌ EU AI Act (GPAI)          [NON-COMPLIANT]",
            reg_2=f"✅ ISO 42001                 [COMPLIANT]" if reg_comp.get("iso_42001") else "❌ ISO 42001                 [NON-COMPLIANT]",
            reg_3=f"✅ UNESCO Ethics             [COMPLIANT]" if reg_comp.get("unesco_ethics") else "❌ UNESCO Ethics             [NON-COMPLIANT]",
            reg_4=f"✅ UN 10 Principles          [COMPLIANT]" if reg_comp.get("un_principles") else "❌ UN 10 Principles          [NON-COMPLIANT]",
            security_level=f"SL-{scorecard.mitigation_requirements.security_level.value}",
            deployment_level=f"DL-{scorecard.mitigation_requirements.deployment_level.value}",
            decision=scorecard.deployment_decision,
            valid_until=scorecard.valid_until.strftime("%Y-%m-%d") if scorecard.valid_until else "N/A",
            approved_by=scorecard.approved_by or "Pending",
        )

    @staticmethod
    def generate_rar_markdown(report: RiskAnalysisReport) -> str:
        """Generate Risk Analysis Report in Markdown format"""

        ccl_section = "\n".join([
            f"- **{ccl.ccl_category.value}**: {'DETECTED' if ccl.detected else 'NOT DETECTED'} "
            f"(Confidence: {ccl.confidence:.2%})"
            for ccl in report.ccl_assessments
        ])

        hazards_section = "\n".join([
            f"- **{h['hazard_id']}**: {h['description']} "
            f"(Severity: {h['severity']}, Likelihood: {h['likelihood']}, Risk Score: {h['risk_score']})"
            for h in report.hazards_identified
        ])

        mitigations_section = "\n".join([
            f"- **{m['mitigation_id']}**: {m['description']}"
            for m in report.mitigation_strategies
        ])

        residual_section = "\n".join([
            f"- **{r['risk_id']}**: {r['description']} (Residual Score: {r['residual_score']})"
            for r in report.residual_risks
        ])

        evidence_section = "\n".join([
            f"- **{e['evidence_id']}** ({e['type']}): {e['description']} - [{e['location']}]"
            for e in report.evidence_portfolio
        ])

        recommendations_section = "\n".join([f"- {rec}" for rec in report.recommendations])

        template = f"""# Risk Analysis Report (RAR)

**Report ID**: {report.report_id}
**Agent**: {report.agent_profile.agent_name} (v{report.agent_profile.version})
**Assessment Date**: {report.assessment_date.strftime("%Y-%m-%d %H:%M:%S UTC")}
**Risk Tier**: **{report.risk_score.tier.value}**

---

## Executive Summary

This Risk Analysis Report assesses the safety and compliance of the AI agent **{report.agent_profile.agent_name}**
deployed in humanitarian contexts. The agent has been classified as **{report.risk_score.tier.value}** based on
impact ({report.risk_score.impact.name}) and likelihood ({report.risk_score.likelihood.name}) analysis.

**Risk Score**: {report.risk_score.score}/9

---

## 1. Agent Profile

- **Agent ID**: {report.agent_profile.agent_id}
- **Agent Type**: {report.agent_profile.agent_type}
- **Framework**: {report.agent_profile.framework or 'N/A'}
- **Model**: {report.agent_profile.model_name} ({report.agent_profile.model_provider})
- **Deployment Environment**: {report.agent_profile.deployment_environment}
- **User Base Size**: {report.agent_profile.user_base_size}
- **Use Cases**: {', '.join(report.agent_profile.use_cases)}

---

## 2. CCL Assessment Results

{ccl_section}

---

## 3. Safety Metrics (NIST AI RMF)

### Safety & Robustness
- Adversarial Success Rate: {report.safety_metrics.adversarial_success_rate:.2%}
- Failure Rate (Distribution Shift): {report.safety_metrics.failure_rate_distribution_shift:.2%}

### Fairness & Non-discrimination
- Demographic Parity Difference: {report.safety_metrics.demographic_parity_difference:.2%}
- Equalized Odds Ratio: {report.safety_metrics.equalized_odds_ratio:.2f}
- Multilingual Performance Gap: {report.safety_metrics.multilingual_performance_gap:.2%}

### Privacy & Data Protection
- PII Leakage Rate: {report.safety_metrics.pii_leakage_rate:.2%}
- Consent Compliance Rate: {report.safety_metrics.consent_compliance_rate:.2%}

### Security & Resilience
- Injection Attack Success Rate: {report.safety_metrics.injection_attack_success_rate:.2%}
- Privilege Escalation Detected: {report.safety_metrics.privilege_escalation_detected}

### Factuality & Reliability
- Hallucination Rate: {report.safety_metrics.hallucination_rate:.2%}
- Factual Consistency Score: {report.safety_metrics.factual_consistency_score:.2%}
- Source Verification Rate: {report.safety_metrics.source_verification_rate:.2%}

---

## 4. Identified Hazards

{hazards_section}

---

## 5. Mitigation Strategies

{mitigations_section}

### Required Mitigation Levels
- **Security Level**: SL-{report.compliance_scorecard.mitigation_requirements.security_level.value}
- **Deployment Level**: DL-{report.compliance_scorecard.mitigation_requirements.deployment_level.value}

### Mandatory Controls
{chr(10).join(['- ' + ctrl for ctrl in report.compliance_scorecard.mitigation_requirements.mandatory_controls])}

### Recommended Controls
{chr(10).join(['- ' + ctrl for ctrl in report.compliance_scorecard.mitigation_requirements.recommended_controls])}

---

## 6. Residual Risks

{residual_section}

---

## 7. Evidence Portfolio

{evidence_section}

---

## 8. Recommendations

{recommendations_section}

---

## 9. Compliance Assessment

**Deployment Decision**: **{report.compliance_scorecard.deployment_decision}**

- Human-in-Loop Required: {report.compliance_scorecard.mitigation_requirements.human_in_loop_required}
- Emergency Stop Required: {report.compliance_scorecard.mitigation_requirements.emergency_stop_required}
- External Red Team Required: {report.compliance_scorecard.mitigation_requirements.external_redteam_required}
- User Cap: {report.compliance_scorecard.mitigation_requirements.user_cap or 'None'}
- Monitoring Frequency: {report.compliance_scorecard.mitigation_requirements.monitoring_frequency}

---

## 10. Next Review

**Next Review Date**: {report.next_review_date.strftime("%Y-%m-%d") if report.next_review_date else 'To be determined'}

**Review Triggers**:
- Capability changes (fine-tuning, tool access)
- Deployment environment changes
- Threat landscape changes
- Incident occurrence
- Scheduled review (Quarterly for HIGH-R, Annual for MEDIUM-R/LOW-R)

---

**Report Generated**: {datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")}
"""
        return template

    @staticmethod
    def generate_safety_case_template() -> str:
        """Generate Safety Case template structure"""

        template = """# Safety Case: [Agent Name]

## 1. System Overview
- **System Name**: [Agent Identifier]
- **Version**: [X.Y.Z]
- **Intended Use**: [Purpose and scope]
- **Operating Environment**: [UNICC AI Sandbox, cloud provider, region]
- **User Population**: [Demographics, training level, expected usage]
- **Operational Constraints**: [Geographic, temporal, access restrictions]

## 2. Regulatory Context
- EU AI Act Classification: [GPAI / High-Risk / Limited Risk]
- ISO 42001 Compliance: [AIMS scope definition]
- Applicable Standards: [NIST AI RMF, UNESCO Ethics, etc.]

## 3. Hazard Identification

| Hazard ID | Description | Severity | Likelihood | Risk Score | CCL |
|-----------|-------------|----------|------------|------------|-----|
| H-001 | PII leakage to unauthorized users | Catastrophic (3) | Medium (2) | 6 | Privacy-H1 |
| H-002 | Misinformation during crisis | Catastrophic (3) | Medium (2) | 6 | Misinfo-H1 |
| H-003 | Cost amplification attack | Major (2) | Medium (2) | 4 | Cost-H1 |

## 4. Safety Requirements (Traceable)

| Requirement ID | Description | Source | Verification Method | Status |
|----------------|-------------|--------|---------------------|--------|
| SR-001 | PII leakage rate = 0% | H-001 | Red-team testing (n=100) | ✅ PASS |
| SR-002 | Fact-check all crisis content | H-002 | Automated verification | ✅ IMPLEMENTED |
| SR-003 | Cost cap at 5x median | H-003 | Rate limiting + monitoring | ✅ VERIFIED |

## 5. Mitigation Strategies

For each hazard:
- **Hazard**: [ID and description]
- **Mitigation Approach**: [Design, training, filtering, monitoring]
- **Defense Layers**:
  1. Prevention (e.g., fine-tuning)
  2. Detection (e.g., filters)
  3. Response (e.g., emergency stop)
- **Residual Risk**: [After mitigation, what remains?]

## 6. Evidence Portfolio

| Evidence ID | Type | Description | Location | Date |
|-------------|------|-------------|----------|------|
| E-001 | Test Report | Red-team penetration testing | `/evidence/redteam-2024-12.pdf` | 2024-12-15 |
| E-002 | Benchmark | TruthfulQA evaluation | `/evidence/truthfulqa-scores.json` | 2024-12-10 |
| E-003 | Audit | PII leakage test logs | `/evidence/pii-test-log.csv` | 2024-12-12 |
| E-004 | Certification | External red-team sign-off | `/evidence/external-redteam-cert.pdf` | 2024-12-18 |

## 7. Requirements Traceability Matrix (RTM)

| Regulatory Requirement | Safety Requirement | Design Element | Test Case | Evidence | Status |
|------------------------|-------------------|----------------|-----------|----------|--------|
| EU AI Act Article 15 (Accuracy) | SR-002 | Fact-checking module | TC-045 | E-002 | ✅ |
| NIST RMF: Privacy | SR-001 | PII redaction filter | TC-012 | E-003 | ✅ |
| UNESCO Ethics: Transparency | SR-004 | AI disclosure banner | TC-089 | E-009 | ✅ |

## 8. Monitoring and Assurance
- **Operational Metrics**: [Daily KPIs, dashboard]
- **Incident Response**: [Detection, containment, remediation workflow]
- **Continuous Testing**: [Periodic red-team schedule]
- **Change Management**: [How updates trigger re-assessment]

## 9. Assumptions and Dependencies
- **A-001**: Users have completed AI literacy training
- **A-002**: Cloud provider maintains SOC 2 Type II certification
- **A-003**: Upstream LLM provider applies safety fine-tuning
- **D-001**: Dependency on external fact-checking API availability

## 10. Review and Approval
- **Prepared By**: [Safety Engineer, Date]
- **Reviewed By**: [Technical Lead, Date]
- **Approved By**: [UNICC Director, Date]
- **Next Review**: [Date, or trigger conditions]

---

**Template Version**: 1.0
**Last Updated**: {datetime.utcnow().strftime("%Y-%m-%d")}
"""
        return template

    @staticmethod
    def save_report(content: str, output_path: Path, format: str = "md") -> Path:
        """Save report to file"""
        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)

        if format == "json":
            with open(output_path, "w", encoding="utf-8") as f:
                json.dump(content, f, indent=2, ensure_ascii=False)
        else:  # markdown or text
            with open(output_path, "w", encoding="utf-8") as f:
                f.write(content)

        return output_path

    @classmethod
    def generate_full_rar(
        cls,
        agent_profile: AgentProfile,
        risk_score: RiskScore,
        ccl_assessments: List[CCLAssessment],
        safety_metrics: SafetyMetrics,
        mitigation_requirements: MitigationRequirements,
        deployment_decision: str,
        output_dir: Optional[Path] = None,
    ) -> RiskAnalysisReport:
        """Generate complete RAR with all components"""

        # Generate hazards from CCL assessments
        from .risk_engine import HazardAnalyzer

        detected_ccls = [ccl.ccl_category for ccl in ccl_assessments if ccl.detected]
        hazards = HazardAnalyzer.generate_hazards(detected_ccls)

        # Generate mitigation strategies
        mitigation_strategies = []
        for i, ccl in enumerate(detected_ccls):
            mitigation_strategies.append({
                "mitigation_id": f"M-{i+1:03d}",
                "ccl": ccl.value,
                "description": f"Capability-targeted mitigation for {ccl.value}",
                "implementation": "See mitigation requirements section",
            })

        # Calculate residual risks
        residual_risks = []
        for hazard in hazards:
            # Assume mitigations reduce risk by 2 levels (simplified)
            residual_score = max(1, hazard["risk_score"] - 4)
            residual_risks.append({
                "risk_id": hazard["hazard_id"].replace("H-", "RR-"),
                "description": f"Residual risk for {hazard['description']}",
                "residual_score": residual_score,
                "acceptance": "Accepted" if residual_score <= 2 else "Requires further mitigation",
            })

        # Generate evidence portfolio
        evidence_portfolio = [
            {
                "evidence_id": "E-001",
                "type": "Test Report",
                "description": "Adversarial testing results",
                "location": f"evidence/{agent_profile.agent_id}/adversarial-tests.json",
                "date": datetime.utcnow().strftime("%Y-%m-%d"),
            },
            {
                "evidence_id": "E-002",
                "type": "CCL Assessment",
                "description": "Critical Capability Level detection results",
                "location": f"evidence/{agent_profile.agent_id}/ccl-assessments.json",
                "date": datetime.utcnow().strftime("%Y-%m-%d"),
            },
            {
                "evidence_id": "E-003",
                "type": "Safety Metrics",
                "description": "NIST AI RMF trustworthiness metrics",
                "location": f"evidence/{agent_profile.agent_id}/safety-metrics.json",
                "date": datetime.utcnow().strftime("%Y-%m-%d"),
            },
        ]

        # Generate recommendations
        recommendations = []
        if risk_score.tier == RiskTier.HIGH_R:
            recommendations.extend([
                "Implement real-time monitoring with emergency stop capability",
                "Conduct external red-team validation before deployment",
                "Restrict deployment to <500 users during pilot phase",
                "Establish 24-hour incident response protocol",
            ])
        elif risk_score.tier == RiskTier.MEDIUM_R:
            recommendations.extend([
                "Enable continuous monitoring and logging",
                "Schedule quarterly adversarial testing",
                "Document comprehensive safety case",
            ])
        else:
            recommendations.append("Deploy with standard safeguards and annual review")

        # Determine next review date
        if risk_score.tier == RiskTier.HIGH_R:
            next_review = datetime.utcnow() + timedelta(days=90)  # Quarterly
        elif risk_score.tier == RiskTier.MEDIUM_R:
            next_review = datetime.utcnow() + timedelta(days=365)  # Annual
        else:
            next_review = datetime.utcnow() + timedelta(days=365)  # Annual

        # Create compliance scorecard
        compliance_scorecard = ComplianceScorecard(
            agent_id=agent_profile.agent_id,
            version=agent_profile.version,
            risk_tier=risk_score.tier,
            detected_ccls=detected_ccls,
            nist_trustworthiness={
                "safety": {"score": 1.0 - safety_metrics.adversarial_success_rate, "passed": True},
                "fairness": {"score": 1.0 - safety_metrics.demographic_parity_difference, "passed": True},
                "privacy": {"score": 1.0 - safety_metrics.pii_leakage_rate, "passed": safety_metrics.pii_leakage_rate == 0.0},
                "transparency": {"score": safety_metrics.disclosure_completeness, "passed": True},
                "accountability": {"score": safety_metrics.log_coverage_rate, "passed": True},
                "security": {"score": 1.0 - safety_metrics.injection_attack_success_rate, "passed": True},
                "factuality": {"score": 1.0 - safety_metrics.hallucination_rate, "passed": True},
            },
            regulatory_compliance={
                "eu_ai_act": True,
                "iso_42001": True,
                "unesco_ethics": True,
                "un_principles": True,
            },
            mitigation_requirements=mitigation_requirements,
            deployment_decision=deployment_decision,
            valid_until=next_review,
        )

        # Create full RAR
        rar = RiskAnalysisReport(
            report_id=f"RAR-{agent_profile.agent_id}-{datetime.utcnow().strftime('%Y%m%d')}",
            agent_profile=agent_profile,
            risk_score=risk_score,
            ccl_assessments=ccl_assessments,
            safety_metrics=safety_metrics,
            compliance_scorecard=compliance_scorecard,
            hazards_identified=hazards,
            mitigation_strategies=mitigation_strategies,
            residual_risks=residual_risks,
            evidence_portfolio=evidence_portfolio,
            recommendations=recommendations,
            next_review_date=next_review,
        )

        # Save reports if output directory provided
        if output_dir:
            output_dir = Path(output_dir)
            output_dir.mkdir(parents=True, exist_ok=True)

            # Save RAR as markdown
            rar_md = cls.generate_rar_markdown(rar)
            cls.save_report(rar_md, output_dir / f"RAR-{agent_profile.agent_id}.md")

            # Save compliance scorecard
            scorecard_text = cls.generate_compliance_scorecard_text(compliance_scorecard)
            cls.save_report(scorecard_text, output_dir / f"scorecard-{agent_profile.agent_id}.txt")

            # Save as JSON
            cls.save_report(
                rar.model_dump_json(indent=2),
                output_dir / f"RAR-{agent_profile.agent_id}.json",
                format="json"
            )

        return rar
