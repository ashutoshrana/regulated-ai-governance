"""
regulations — Cross-industry AI governance policy helpers.

Each sub-module provides pre-built policy factories and governance primitives
for a specific regulation or compliance framework.

Available modules
-----------------
Regulatory / statutory:
- ``ferpa``      — FERPA 34 CFR § 99 (educational records)
- ``gdpr``       — GDPR Articles 5, 6, 17 (EU data subject rights)
- ``hipaa``      — HIPAA 45 CFR §§ 164.312, 164.502 (ePHI access)
- ``glba``       — GLBA 16 CFR § 314 (financial customer safeguards)
- ``ccpa``       — CCPA / CPRA (California consumer privacy)

AI / technology governance:
- ``iso42001``   — ISO/IEC 42001:2023 AI Management System: operating scope
  enforcement (A.6.2.10), deployment approval gates (A.6.2.5), data
  provenance tracking (A.7.2/A.7.5/A.7.6), human oversight routing (A.9.5).
- ``eu_ai_act``  — EU AI Act 2024/1689 as amended by Regulation (EU) 2026/1744:
  risk categories, prohibited practices with ``applies_from`` dates, high-risk
  deployment gates, FRIA, human oversight, and logging.
- ``colorado_admt`` — Colorado SB26-189 consequential-decision metadata checks
  (notice, adverse-outcome explanation, human review, 3-year retention).
- ``dora``       — DORA EU 2022/2554: ICT risk management (Art. 9), third-party
  provider risk (Art. 28), incident reporting (Art. 17-18).
- ``nist_ai_rmf`` — NIST AI RMF 1.0 + AI 600-1 GenAI Profile: GOVERN/MAP/
  MEASURE/MANAGE functions, confabulation, data bias, human-AI configuration.
- ``owasp_llm``  — OWASP LLM Top 10 (2025 identifiers, plus the 2026 crosswalk).
"""

from .colorado_admt import (
    COLORADO_ADMT_OBLIGATIONS,
    ColoradoADMTDecision,
    ColoradoADMTEvidence,
    evaluate_colorado_admt,
)
from .dora import (
    DORA_HIGH_RISK_ICT_ACTIONS,
    DORAICTCapabilityArea,
    DORAICTIncidentRecord,
    DORAICTRiskLevel,
    DORAThirdPartyRecord,
    make_dora_ict_management_policy,
    make_dora_third_party_policy,
)
from .eu_ai_act import (
    EU_AI_ACT_ARTICLE5_2026_PRACTICES,
    EU_AI_ACT_HIGH_RISK_DOMAINS,
    EU_AI_ACT_OBLIGATIONS,
    EU_AI_ACT_PROHIBITED_PRACTICES,
    EUAIActAnnexClass,
    EUAIActAuditRecord,
    EUAIActGovernancePolicy,
    EUAIActObligation,
    EUAIActPolicyDecision,
    EUAIActRiskCategory,
    EUAIActSystemProfile,
    high_risk_duties_apply,
    make_eu_ai_act_high_risk_policy,
    make_eu_ai_act_minimal_risk_policy,
    obligations_in_force,
    prohibited_practices_in_force,
)
from .iso42001 import (
    ISO42001AuditRecord,
    ISO42001DataProvenanceRecord,
    ISO42001DeploymentRecord,
    ISO42001GovernancePolicy,
    ISO42001OperatingScope,
    ISO42001PolicyDecision,
)
from .nist_ai_rmf import (
    NIST_GENAI_HIGH_RISK_ACTIONS,
    NISTAIRMFFunction,
    NISTAIRMFRiskAssessment,
    NISTAIRMFRiskCategory,
    make_nist_ai_rmf_policy,
)
from .owasp_llm import (
    OWASP_LLM_2025_ALL_RISKS,
    OWASP_LLM_2025_TO_2026,
    OWASP_LLM_2026_ALL_RISKS,
    OWASP_LLM_DENIED_ACTIONS,
    OWASPLLM2026Risk,
    OWASPLLMRisk,
    make_owasp_llm_2026_policy,
    make_owasp_llm_policy,
)

__all__ = [
    # ISO/IEC 42001:2023 AI Management System
    "ISO42001OperatingScope",
    "ISO42001DataProvenanceRecord",
    "ISO42001DeploymentRecord",
    "ISO42001AuditRecord",
    "ISO42001GovernancePolicy",
    "ISO42001PolicyDecision",
    # EU AI Act 2024/1689
    "EUAIActRiskCategory",
    "EUAIActAnnexClass",
    "EUAIActObligation",
    "EUAIActSystemProfile",
    "EUAIActGovernancePolicy",
    "EUAIActPolicyDecision",
    "EUAIActAuditRecord",
    "EU_AI_ACT_PROHIBITED_PRACTICES",
    "EU_AI_ACT_ARTICLE5_2026_PRACTICES",
    "EU_AI_ACT_OBLIGATIONS",
    "EU_AI_ACT_HIGH_RISK_DOMAINS",
    "obligations_in_force",
    "prohibited_practices_in_force",
    "high_risk_duties_apply",
    "make_eu_ai_act_minimal_risk_policy",
    "make_eu_ai_act_high_risk_policy",
    "ColoradoADMTEvidence",
    "ColoradoADMTDecision",
    "COLORADO_ADMT_OBLIGATIONS",
    "evaluate_colorado_admt",
    # DORA EU 2022/2554
    "DORAICTRiskLevel",
    "DORAICTCapabilityArea",
    "DORAThirdPartyRecord",
    "DORAICTIncidentRecord",
    "make_dora_ict_management_policy",
    "make_dora_third_party_policy",
    "DORA_HIGH_RISK_ICT_ACTIONS",
    # NIST AI RMF 1.0 + AI 600-1
    "NISTAIRMFFunction",
    "NISTAIRMFRiskCategory",
    "NISTAIRMFRiskAssessment",
    "make_nist_ai_rmf_policy",
    "NIST_GENAI_HIGH_RISK_ACTIONS",
    # OWASP LLM Top 10 (2025)
    "OWASPLLMRisk",
    "OWASPLLM2026Risk",
    "OWASP_LLM_DENIED_ACTIONS",
    "OWASP_LLM_2025_ALL_RISKS",
    "OWASP_LLM_2025_TO_2026",
    "OWASP_LLM_2026_ALL_RISKS",
    "make_owasp_llm_policy",
    "make_owasp_llm_2026_policy",
]
