"""
HIPAA (Health Insurance Portability and Accountability Act) policy helpers.

45 CFR Part 164 — Security and Privacy Rules.

The HIPAA Security Rule requires covered entities and business associates to
implement administrative, physical, and technical safeguards to protect
electronic protected health information (ePHI). For AI agent systems that
access ePHI, the minimum-necessary standard (45 CFR § 164.502(b)) is the
primary constraint: agents must access only the ePHI that is the minimum
necessary to accomplish the intended purpose.

Security Rule NPRM status, as of 3 December 2026: RIN 0945-AA22 (NPRM
published 6 January 2025, 90 FR 898) is a Long-Term Action on the HHS
regulatory agenda. Final action is projected for July 2027. That NPRM is
not encoded as a mandatory control.

Privacy Rule final rule of 19 November 2026 (document 2026-23429) is effective
on 19 January 2027, with a compliance date of 19 July 2027. On and after the
compliance date the individual access deadline in 45 CFR § 164.524(b)(2) is
15 calendar days (one 30-calendar-day extension remains available). The rule
also revises notice-of-privacy-practices content. ``access_deadline_days``
reports that timeline. The action policies below are unchanged: they do not
treat the pending Security Rule, or the Privacy Rule modifications before
their compliance date, as current mandatory gates.

This module provides pre-built ``ActionPolicy`` instances for the most
common HIPAA-regulated agent scenarios.
"""

from __future__ import annotations

from datetime import date

from regulated_ai_governance.policy import ActionPolicy, EscalationRule
from regulated_ai_governance.regulations.timeline import (
    HIPAA_ACCESS_DEADLINE_DAYS_AFTER_COMPLIANCE,
    HIPAA_ACCESS_DEADLINE_DAYS_BEFORE_COMPLIANCE,
    HIPAA_PRIVACY_RULE_2026_COMPLIANCE,
    HIPAA_PRIVACY_RULE_2026_EFFECTIVE,
    HIPAA_PRIVACY_RULE_2026_PUBLISHED,
    HIPAA_SECURITY_RULE_FINAL_ACTION_PROJECTED,
    HIPAA_SECURITY_RULE_NPRM_PUBLISHED,
)

# Actions that access ePHI — require minimum-necessary justification.
HIPAA_PHI_ACTIONS: frozenset[str] = frozenset(
    {
        "read_diagnosis",
        "read_treatment_notes",
        "read_prescription",
        "read_lab_results",
        "read_imaging_report",
        "read_mental_health_notes",
        "read_substance_use_records",
        "export_phi",
        "share_phi_externally",
    }
)


def make_hipaa_treating_provider_policy(
    escalate_external_share_to: str = "hipaa_privacy_officer",
) -> ActionPolicy:
    """
    Return an ``ActionPolicy`` for an AI agent assisting a treating provider.

    Treating providers have the broadest permitted access to ePHI under
    HIPAA's treatment operations exception (45 CFR § 164.506). This policy
    allows clinical record access but escalates any external disclosure attempt.

    :param escalate_external_share_to: Escalation target for external share actions.
    """
    return ActionPolicy(
        allowed_actions={
            "read_diagnosis",
            "read_treatment_notes",
            "read_prescription",
            "read_lab_results",
            "read_imaging_report",
            "read_medication_list",
            "create_clinical_note",
            "read_policy_document",
        },
        denied_actions={"export_phi", "share_phi_externally"},
        escalation_rules=[
            EscalationRule(
                condition="phi_external_disclosure",
                action_pattern="share",
                escalate_to=escalate_external_share_to,
            ),
        ],
    )


def make_hipaa_billing_staff_policy(
    escalate_clinical_access_to: str = "hipaa_privacy_officer",
) -> ActionPolicy:
    """
    Return an ``ActionPolicy`` for an AI agent assisting billing staff.

    Billing staff access is limited to the minimum ePHI necessary for payment
    operations under 45 CFR § 164.506(c). Clinical notes and mental health
    records are outside the scope of billing operations.

    :param escalate_clinical_access_to: Escalation target if the agent attempts
        to access clinical records outside the billing scope.
    """
    return ActionPolicy(
        allowed_actions={
            "read_diagnosis_codes",
            "read_procedure_codes",
            "read_insurance_information",
            "read_payment_record",
            "read_policy_document",
            "submit_claim",
        },
        denied_actions={
            "read_treatment_notes",
            "read_mental_health_notes",
            "read_substance_use_records",
            "read_imaging_report",
            "export_phi",
        },
        escalation_rules=[
            EscalationRule(
                condition="billing_clinical_access_attempt",
                action_pattern="read_diagnosis",
                escalate_to=escalate_clinical_access_to,
            ),
        ],
    )


def make_hipaa_researcher_policy(
    irb_approved_categories: set[str],
    escalate_to: str = "irb_compliance_officer",
) -> ActionPolicy:
    """
    Return an ``ActionPolicy`` for a research agent operating under an IRB protocol.

    Research access to ePHI is permitted under 45 CFR § 164.512(i) with an
    appropriate IRB authorization or waiver. This policy constrains the agent
    to only the ePHI categories covered by the IRB protocol.

    :param irb_approved_categories: Set of ePHI category action names approved
        under the IRB protocol (e.g. ``{"read_diagnosis_codes", "read_lab_results"}``).
    :param escalate_to: Escalation target for any access outside the approved set.
    """
    return ActionPolicy(
        allowed_actions=set(irb_approved_categories) | {"read_policy_document"},
        denied_actions={"export_phi", "share_phi_externally", "create_clinical_note"},
        escalation_rules=[
            EscalationRule(
                condition="research_scope_exceeded",
                action_pattern="",  # matches all — escalate anything outside allowed set
                escalate_to=escalate_to,
            ),
        ],
        require_all_allowed=True,
    )


def security_rule_nprm_is_mandatory() -> bool:
    """The January 2025 Security Rule NPRM is not a final rule.

    The Unified Agenda lists RIN 0945-AA22 as a Long-Term Action with final
    action projected for July 2027 (``HIPAA_SECURITY_RULE_FINAL_ACTION_PROJECTED``).
    """
    return False


def privacy_rule_2026_status(on: date) -> str:
    """Return ``published``, ``effective``, or ``compliance_due`` for *on*."""
    if on >= HIPAA_PRIVACY_RULE_2026_COMPLIANCE:
        return "compliance_due"
    if on >= HIPAA_PRIVACY_RULE_2026_EFFECTIVE:
        return "effective"
    if on >= HIPAA_PRIVACY_RULE_2026_PUBLISHED:
        return "published"
    return "not_yet_published"


def access_deadline_days(on: date) -> int:
    """Calendar days to act on an access request under the Privacy Rule timeline.

    Before the 19 July 2027 compliance date the longstanding 30-day deadline
    remains the encoded requirement. On and after that date the 19 November 2026
    final rule's 15-calendar-day deadline applies. This helper does not apply
    the separate 30-calendar-day extension.
    """
    if on >= HIPAA_PRIVACY_RULE_2026_COMPLIANCE:
        return HIPAA_ACCESS_DEADLINE_DAYS_AFTER_COMPLIANCE
    return HIPAA_ACCESS_DEADLINE_DAYS_BEFORE_COMPLIANCE


def security_rule_nprm_reference() -> str:
    """Citation for the non-final Security Rule proceeding."""
    return (
        f"RIN 0945-AA22 NPRM {HIPAA_SECURITY_RULE_NPRM_PUBLISHED.isoformat()} "
        f"(90 FR 898); final action projected {HIPAA_SECURITY_RULE_FINAL_ACTION_PROJECTED}; "
        "not mandatory"
    )
