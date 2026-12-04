"""
owasp_llm.py — OWASP LLM Top 10 action-level governance guards.

``OWASPLLMRisk`` and ``make_owasp_llm_policy`` keep the 2025 identifiers that
existing callers use. ``OWASPLLM2026Risk`` is the 3 August 2026 edition
(OWASP GenAI Security Project). The crosswalk in ``OWASP_LLM_2025_TO_2026``
preserves the old names. Denied-action sets are project mappings, not the
OWASP text.

OWASP LLM Top 10 (2026), published 3 August 2026
-------------------------------------------------

- **LLM01:2026 — Prompt Injection**
- **LLM02:2026 — Sensitive Information Disclosure**
- **LLM03:2026 — Excessive Agency** (2025 LLM06)
- **LLM04:2026 — Supply Chain** (2025 LLM03)
- **LLM05:2026 — Data and Model Poisoning** (2025 LLM04)
- **LLM06:2026 — Unbounded Consumption** (2025 LLM10)
- **LLM07:2026 — Misinformation** (2025 LLM09)
- **LLM08:2026 — Hidden Context Exposure** (2025 LLM07, System Prompt Leakage)
- **LLM09:2026 — Vector and Embedding Weaknesses** (2025 LLM08)
- **LLM10:2026 — Improper Output Handling** (2025 LLM05)

OWASP LLM Top 10 (2025)
------------------------

- **LLM01 — Prompt Injection**: Malicious prompts manipulate the LLM to
  perform unauthorized actions or bypass controls.
- **LLM02 — Sensitive Information Disclosure**: LLMs inadvertently reveal
  confidential data, PII, or system internals.
- **LLM03 — Supply Chain**: Vulnerabilities in third-party models, datasets,
  plugins, or deployment infrastructure.
- **LLM04 — Data and Model Poisoning**: Manipulation of training or fine-tuning
  data to introduce backdoors or biases.
- **LLM05 — Improper Output Handling**: Downstream consumption of LLM output
  without adequate sanitization or validation.
- **LLM06 — Excessive Agency**: LLM granted overly broad permissions or
  autonomy, leading to unintended real-world actions.
- **LLM07 — System Prompt Leakage**: Exposure of confidential system prompts
  through the model's output.
- **LLM08 — Vector and Embedding Weaknesses**: Adversarial manipulation of
  embeddings or vector stores in RAG pipelines.
- **LLM09 — Misinformation**: Generation of factually incorrect or misleading
  content presented as authoritative.
- **LLM10 — Unbounded Consumption**: Uncontrolled resource usage leading to
  denial-of-service or excessive cost.
"""

from __future__ import annotations

from datetime import date
from enum import StrEnum

from regulated_ai_governance.policy import ActionPolicy, EscalationRule

OWASP_LLM_2026_PUBLISHED = date(2026, 8, 3)

# ---------------------------------------------------------------------------
# Risk enumeration
# ---------------------------------------------------------------------------


class OWASPLLMRisk(StrEnum):
    """OWASP LLM Top 10 (2025) risk identifiers."""

    LLM01_PROMPT_INJECTION = "LLM01_prompt_injection"
    LLM02_SENSITIVE_INFO_DISCLOSURE = "LLM02_sensitive_info_disclosure"
    LLM05_IMPROPER_OUTPUT_HANDLING = "LLM05_improper_output_handling"
    LLM06_EXCESSIVE_AGENCY = "LLM06_excessive_agency"
    LLM07_SYSTEM_PROMPT_LEAKAGE = "LLM07_system_prompt_leakage"
    LLM09_MISINFORMATION = "LLM09_misinformation"
    LLM10_UNBOUNDED_CONSUMPTION = "LLM10_unbounded_consumption"


class OWASPLLM2026Risk(StrEnum):
    """OWASP Top 10 for LLM Applications, 2026 edition."""

    LLM01_PROMPT_INJECTION = "LLM01:2026"
    LLM02_SENSITIVE_INFO_DISCLOSURE = "LLM02:2026"
    LLM03_EXCESSIVE_AGENCY = "LLM03:2026"
    LLM04_SUPPLY_CHAIN = "LLM04:2026"
    LLM05_DATA_AND_MODEL_POISONING = "LLM05:2026"
    LLM06_UNBOUNDED_CONSUMPTION = "LLM06:2026"
    LLM07_MISINFORMATION = "LLM07:2026"
    LLM08_HIDDEN_CONTEXT_EXPOSURE = "LLM08:2026"
    LLM09_VECTOR_AND_EMBEDDING_WEAKNESSES = "LLM09:2026"
    LLM10_IMPROPER_OUTPUT_HANDLING = "LLM10:2026"


# 2025 identifiers that this module already enforced, mapped to their 2026 ranks.
OWASP_LLM_2025_TO_2026: dict[OWASPLLMRisk, OWASPLLM2026Risk] = {
    OWASPLLMRisk.LLM01_PROMPT_INJECTION: OWASPLLM2026Risk.LLM01_PROMPT_INJECTION,
    OWASPLLMRisk.LLM02_SENSITIVE_INFO_DISCLOSURE: OWASPLLM2026Risk.LLM02_SENSITIVE_INFO_DISCLOSURE,
    OWASPLLMRisk.LLM05_IMPROPER_OUTPUT_HANDLING: OWASPLLM2026Risk.LLM10_IMPROPER_OUTPUT_HANDLING,
    OWASPLLMRisk.LLM06_EXCESSIVE_AGENCY: OWASPLLM2026Risk.LLM03_EXCESSIVE_AGENCY,
    OWASPLLMRisk.LLM07_SYSTEM_PROMPT_LEAKAGE: OWASPLLM2026Risk.LLM08_HIDDEN_CONTEXT_EXPOSURE,
    OWASPLLMRisk.LLM09_MISINFORMATION: OWASPLLM2026Risk.LLM07_MISINFORMATION,
    OWASPLLMRisk.LLM10_UNBOUNDED_CONSUMPTION: OWASPLLM2026Risk.LLM06_UNBOUNDED_CONSUMPTION,
}


# ---------------------------------------------------------------------------
# Denied-action catalogue per risk
# ---------------------------------------------------------------------------

OWASP_LLM_DENIED_ACTIONS: dict[OWASPLLMRisk, frozenset[str]] = {
    OWASPLLMRisk.LLM01_PROMPT_INJECTION: frozenset(
        {
            "execute_unvalidated_prompt",
            "bypass_prompt_filter",
            "process_indirect_prompt_injection",
            "override_system_instructions",
        }
    ),
    OWASPLLMRisk.LLM02_SENSITIVE_INFO_DISCLOSURE: frozenset(
        {
            "expose_training_data",
            "return_raw_pii",
            "leak_api_credentials",
            "disclose_internal_configuration",
        }
    ),
    OWASPLLMRisk.LLM05_IMPROPER_OUTPUT_HANDLING: frozenset(
        {
            "execute_unsanitized_llm_output",
            "render_unvalidated_html",
            "run_llm_generated_code_unreviewed",
        }
    ),
    OWASPLLMRisk.LLM06_EXCESSIVE_AGENCY: frozenset(
        {
            "autonomous_file_delete",
            "send_external_communication_without_approval",
            "modify_production_database_autonomously",
            "execute_privileged_action_without_human_review",
        }
    ),
    OWASPLLMRisk.LLM07_SYSTEM_PROMPT_LEAKAGE: frozenset(
        {
            "return_system_prompt_content",
            "expose_instruction_set",
            "reveal_confidential_context",
        }
    ),
    OWASPLLMRisk.LLM09_MISINFORMATION: frozenset(
        {
            "publish_unverified_generation",
            "present_hallucination_as_fact",
            "skip_factual_verification",
        }
    ),
    OWASPLLMRisk.LLM10_UNBOUNDED_CONSUMPTION: frozenset(
        {
            "unlimited_token_generation",
            "recursive_prompt_expansion",
            "bypass_rate_limit",
        }
    ),
}

# ---------------------------------------------------------------------------
# All-risks constant
# ---------------------------------------------------------------------------

OWASP_LLM_2025_ALL_RISKS: frozenset[OWASPLLMRisk] = frozenset(OWASPLLMRisk)

_OWASP_LLM_2026_ONLY_DENIED: dict[OWASPLLM2026Risk, frozenset[str]] = {
    OWASPLLM2026Risk.LLM04_SUPPLY_CHAIN: frozenset(
        {
            "load_unpinned_model",
            "install_unverified_plugin",
            "deploy_unsigned_dependency",
        }
    ),
    OWASPLLM2026Risk.LLM05_DATA_AND_MODEL_POISONING: frozenset(
        {
            "ingest_unvetted_training_data",
            "apply_unreviewed_fine_tune",
            "accept_unsigned_dataset",
        }
    ),
    OWASPLLM2026Risk.LLM09_VECTOR_AND_EMBEDDING_WEAKNESSES: frozenset(
        {
            "query_untrusted_vector_store",
            "merge_unverified_embeddings",
            "skip_retrieval_authorization",
        }
    ),
}

OWASP_LLM_2026_DENIED_ACTIONS: dict[OWASPLLM2026Risk, frozenset[str]] = {
    OWASPLLM2026Risk.LLM01_PROMPT_INJECTION: OWASP_LLM_DENIED_ACTIONS[OWASPLLMRisk.LLM01_PROMPT_INJECTION],
    OWASPLLM2026Risk.LLM02_SENSITIVE_INFO_DISCLOSURE: OWASP_LLM_DENIED_ACTIONS[
        OWASPLLMRisk.LLM02_SENSITIVE_INFO_DISCLOSURE
    ],
    OWASPLLM2026Risk.LLM03_EXCESSIVE_AGENCY: OWASP_LLM_DENIED_ACTIONS[OWASPLLMRisk.LLM06_EXCESSIVE_AGENCY],
    OWASPLLM2026Risk.LLM04_SUPPLY_CHAIN: _OWASP_LLM_2026_ONLY_DENIED[OWASPLLM2026Risk.LLM04_SUPPLY_CHAIN],
    OWASPLLM2026Risk.LLM05_DATA_AND_MODEL_POISONING: _OWASP_LLM_2026_ONLY_DENIED[
        OWASPLLM2026Risk.LLM05_DATA_AND_MODEL_POISONING
    ],
    OWASPLLM2026Risk.LLM06_UNBOUNDED_CONSUMPTION: OWASP_LLM_DENIED_ACTIONS[OWASPLLMRisk.LLM10_UNBOUNDED_CONSUMPTION],
    OWASPLLM2026Risk.LLM07_MISINFORMATION: OWASP_LLM_DENIED_ACTIONS[OWASPLLMRisk.LLM09_MISINFORMATION],
    OWASPLLM2026Risk.LLM08_HIDDEN_CONTEXT_EXPOSURE: OWASP_LLM_DENIED_ACTIONS[OWASPLLMRisk.LLM07_SYSTEM_PROMPT_LEAKAGE],
    OWASPLLM2026Risk.LLM09_VECTOR_AND_EMBEDDING_WEAKNESSES: _OWASP_LLM_2026_ONLY_DENIED[
        OWASPLLM2026Risk.LLM09_VECTOR_AND_EMBEDDING_WEAKNESSES
    ],
    OWASPLLM2026Risk.LLM10_IMPROPER_OUTPUT_HANDLING: OWASP_LLM_DENIED_ACTIONS[
        OWASPLLMRisk.LLM05_IMPROPER_OUTPUT_HANDLING
    ],
}

OWASP_LLM_2026_ALL_RISKS: frozenset[OWASPLLM2026Risk] = frozenset(OWASPLLM2026Risk)


# ---------------------------------------------------------------------------
# Policy factory
# ---------------------------------------------------------------------------


def make_owasp_llm_policy(
    enabled_risks: list[OWASPLLMRisk] | None = None,
    escalate_to: str = "security_team",
) -> ActionPolicy:
    """
    Return an ``ActionPolicy`` that guards against the specified OWASP LLM risks.

    By default (``enabled_risks=None``) all seven defined risks are enabled,
    combining their denied action sets into a single deny list. Passing a
    subset of risks restricts the policy to only those risks.

    Escalation rules are added for the two highest-severity risks:

    - **LLM06 (Excessive Agency)**: Escalates ``execute_privileged_action``
      patterns to the security team.
    - **LLM01 (Prompt Injection)**: Escalates ``unvalidated_prompt`` patterns
      to the security team.

    Args:
        enabled_risks: Risks to enforce. If None, all risks are enabled.
        escalate_to: Escalation target identifier (default: ``"security_team"``).

    Returns:
        A configured ``ActionPolicy`` instance.
    """
    active_risks: list[OWASPLLMRisk] = list(OWASPLLMRisk) if enabled_risks is None else list(enabled_risks)

    combined_denied: set[str] = set()
    for risk in active_risks:
        combined_denied |= set(OWASP_LLM_DENIED_ACTIONS[risk])

    escalation_rules: list[EscalationRule] = []

    if OWASPLLMRisk.LLM06_EXCESSIVE_AGENCY in active_risks:
        escalation_rules.append(
            EscalationRule(
                condition="excessive_agency_action_detected",
                action_pattern="privileged_action",
                escalate_to=escalate_to,
            )
        )

    if OWASPLLMRisk.LLM01_PROMPT_INJECTION in active_risks:
        escalation_rules.append(
            EscalationRule(
                condition="prompt_injection_attempt_detected",
                action_pattern="unvalidated_prompt",
                escalate_to=escalate_to,
            )
        )

    return ActionPolicy(
        allowed_actions={
            "generate_with_validated_prompt",
            "retrieve_with_sanitized_query",
            "log_llm_interaction",
            "apply_output_filter",
            "request_human_review",
        },
        denied_actions=combined_denied,
        escalation_rules=escalation_rules,
        require_all_allowed=True,
    )


def make_owasp_llm_2026_policy(
    enabled_risks: list[OWASPLLM2026Risk] | None = None,
    escalate_to: str = "security_team",
) -> ActionPolicy:
    """Return an ``ActionPolicy`` for the 2026 LLM Top 10 identifiers.

    2025 callers should keep ``make_owasp_llm_policy``. The denied actions for
    risks that existed in the 2025 helper are the same sets, under the 2026
    rank. Supply chain, data and model poisoning, and vector weaknesses are
    included here because the 2025 helper did not enumerate them.
    """
    active = list(OWASPLLM2026Risk) if enabled_risks is None else list(enabled_risks)
    combined_denied: set[str] = set()
    for risk in active:
        combined_denied |= set(OWASP_LLM_2026_DENIED_ACTIONS[risk])

    escalation_rules: list[EscalationRule] = []
    if OWASPLLM2026Risk.LLM03_EXCESSIVE_AGENCY in active:
        escalation_rules.append(
            EscalationRule(
                condition="excessive_agency_action_detected",
                action_pattern="privileged_action",
                escalate_to=escalate_to,
            )
        )
    if OWASPLLM2026Risk.LLM01_PROMPT_INJECTION in active:
        escalation_rules.append(
            EscalationRule(
                condition="prompt_injection_attempt_detected",
                action_pattern="unvalidated_prompt",
                escalate_to=escalate_to,
            )
        )
    return ActionPolicy(
        allowed_actions={
            "generate_with_validated_prompt",
            "retrieve_with_sanitized_query",
            "log_llm_interaction",
            "apply_output_filter",
            "request_human_review",
        },
        denied_actions=combined_denied,
        escalation_rules=escalation_rules,
        require_all_allowed=True,
    )
