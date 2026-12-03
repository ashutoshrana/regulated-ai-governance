"""
regulations/eu_ai_act.py — EU AI Act (Regulation 2024/1689) governance.

Provides governance-layer controls aligned with EU Regulation 2024/1689
(Artificial Intelligence Act), as amended by Regulation (EU) 2026/1744
(the AI Omnibus), which entered into force on 27 July 2026.

Application dates, status as of 3 December 2026 (Article 113 as amended):

- Chapters I and II, including the original Article 5 prohibitions, apply
  from 2 February 2025.
- Article 5(1) points (ba) and (bb), and Article 5(1a) and (1b) (non-consensual
  intimate material and child sexual abuse material), apply from 2 December 2026.
- Chapter III, Sections 1, 2 and 3 apply from 2 December 2027 for Annex III
  high-risk systems (Article 6(2)) and from 2 August 2028 for Annex I
  high-risk systems (Article 6(1)).
- Article 50 transparency applies from 2 August 2026. Recital 38 gives
  providers who placed generative systems on the market before that date a
  four-month marking transition, ending 2 December 2026.

Each obligation exposes ``applies_from``. ``enforce_statutory_dates=True``
skips Chapter III gates that have not reached that date and ignores Article 5
catalogue entries that are not yet in force. The default keeps the existing
preparatory gates so callers who already block high-risk actions are unchanged.

**Scope**: Risk classification, prohibited AI practice enforcement, high-risk
system compliance gates, fundamental rights impact assessment (FRIA), human
oversight enforcement, and logging requirements for AI systems operating in
the European Union.

Risk Classification (Articles 6–9)
-------------------------------------

The EU AI Act establishes a tiered risk framework:

  **UNACCEPTABLE** (Article 5 — Prohibited Practices):
    AI systems that pose unacceptable risks to fundamental rights. These are
    categorically banned, including biometric categorisation based on sensitive
    attributes, social scoring by public authorities, subliminal manipulation,
    exploitation of vulnerabilities, and real-time remote biometric identification
    in publicly accessible spaces.

  **HIGH_RISK** (Annex III):
    AI systems that must comply with a full set of obligations before being
    placed on the EU market or put into service. Annex III domains include
    biometric identification, critical infrastructure, education and vocational
    training, employment and workers management, access to essential private and
    public services, law enforcement, migration and border management, and
    administration of justice.

  **LIMITED_RISK** (Article 50 — Transparency):
    AI systems subject to transparency obligations only, such as chatbots and
    deepfakes. Operators must inform natural persons that they are interacting
    with an AI.

  **MINIMAL_RISK**:
    All other AI systems. No mandatory obligations; voluntary codes of conduct
    are encouraged.

Article 5 — Prohibited Practices
------------------------------------

The following practices are absolutely prohibited:

- Biometric categorisation inferring sensitive attributes (race, political
  opinions, religion, sexual orientation).
- Social scoring by public or private actors.
- Subliminal or manipulative techniques exploiting subconscious influences.
- Exploitation of age, disability, or social/economic vulnerabilities.
- Real-time remote biometric identification in publicly accessible spaces
  (with narrow law enforcement exceptions).
- Predictive policing based solely on profiling.
- Emotion recognition in workplaces or educational institutions.
- Facial recognition from the internet or CCTV for facial recognition databases.
- From 2 December 2026: placing on the market, putting into service, or using
  systems that generate or manipulate non-consensual intimate material or
  child sexual abuse material, within the limits of Article 5 as amended
  (intended systems, or reasonably foreseeable reproducible outcomes without
  adequate safeguards; consent and the Directive 2011/93/EU "without right"
  defence are statutory limits this action-name list does not decide).

High-Risk Obligations (Articles 9–15)
----------------------------------------

Systems classified as HIGH_RISK must satisfy:

  **Article 9** — Risk Management System:
    Continuous risk identification, analysis, and mitigation throughout the
    system lifecycle. Risk management records must be maintained and updated.

  **Article 10** — Data and Data Governance:
    Training, validation, and testing data must meet quality criteria for
    relevance, representativeness, and freedom from errors. Data provenance
    and processing operations must be documented.

  **Article 11** — Technical Documentation:
    Comprehensive technical documentation must be prepared before market
    placement. Documentation must demonstrate compliance with the Act.

  **Article 12** — Record-Keeping (Logging):
    High-risk AI systems must have automatic logging capabilities to record
    events throughout their operational lifetime. Logs must be retained for
    a period appropriate to the intended purpose.

  **Article 14** — Human Oversight:
    High-risk systems must be designed and developed to allow effective human
    oversight. Natural persons must be able to monitor, interrupt, or override
    system outputs. Oversight mechanisms must be assigned to specific roles.

  **Article 15** — Accuracy, Robustness, and Cybersecurity:
    Systems must achieve appropriate accuracy levels with documented
    performance metrics. Robustness against errors, faults, and adversarial
    manipulation must be ensured.

  **Article 43** — Conformity Assessment:
    High-risk systems must undergo conformity assessment before placement on
    the EU market. Certain categories require third-party assessment by a
    notified body.

Fundamental Rights Impact Assessment (Article 27)
---------------------------------------------------

Public sector deployers and certain private deployers of high-risk AI systems
must carry out a Fundamental Rights Impact Assessment (FRIA) before deployment.
The FRIA documents the impact on fundamental rights including dignity, privacy,
non-discrimination, and access to justice.

Defense-in-depth layer
------------------------
EU AI Act controls apply at multiple points in the AI system lifecycle:

    Prohibited check:   Art. 5   — absolute ban on unacceptable-risk actions
    Conformity gate:    Art. 43  — deployment blocked until assessment complete
    FRIA gate:          Art. 27  — FRIA required for HIGH_RISK + public sector
    Logging check:      Art. 12  — logging must be enabled for HIGH_RISK
    Oversight check:    Art. 14  — human oversight measures must be in place
    Use case scope:     Art. 9   — risk management system bounds permitted uses

Usage
------

.. code-block:: python

    from regulated_ai_governance.regulations.eu_ai_act import (
        EUAIActRiskCategory,
        EUAIActSystemProfile,
        EUAIActGovernancePolicy,
        EU_AI_ACT_PROHIBITED_PRACTICES,
        EU_AI_ACT_HIGH_RISK_DOMAINS,
        make_eu_ai_act_minimal_risk_policy,
        make_eu_ai_act_high_risk_policy,
    )

    profile = EUAIActSystemProfile(
        system_id="hr_screening_v2",
        risk_category=EUAIActRiskCategory.HIGH_RISK,
        deployment_approved=True,
        fria_completed=True,
        human_oversight_measures={"recruiter_review", "explainability_dashboard"},
        logging_enabled=True,
        permitted_use_cases={"rank_applications", "screen_qualifications"},
        prohibited_use_cases=set(EU_AI_ACT_PROHIBITED_PRACTICES),
        deployment_approver="cto_alice",
        conformity_assessment_complete=True,
    )

    policy = EUAIActGovernancePolicy(
        profile=profile,
        public_sector_deployer=False,
        audit_sink=my_log.append,
    )
    decision = policy.evaluate_action("rank_applications", actor_id="recruiter_01")
    print(decision.permitted)           # True
    print(decision.human_oversight_required)   # True (high-risk)
    print(policy.last_audit.to_log_entry())
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from enum import StrEnum
from typing import Any

from regulated_ai_governance.policy import ActionPolicy, EscalationRule
from regulated_ai_governance.regulations.timeline import (
    EU_AI_ACT_ANNEX_I_HIGH_RISK,
    EU_AI_ACT_ANNEX_III_HIGH_RISK,
    EU_AI_ACT_ARTICLE5_OMNIBUS,
    EU_AI_ACT_ARTICLE50,
    EU_AI_ACT_ARTICLE50_MARKING_GRACE_ENDS,
    EU_AI_ACT_CHAPTERS_I_II,
)

# ---------------------------------------------------------------------------
# Risk Category Enum
# ---------------------------------------------------------------------------


class EUAIActRiskCategory(StrEnum):
    """
    EU AI Act risk classification tiers (Articles 5–9).

    The four tiers reflect increasing regulatory obligations:

    - ``UNACCEPTABLE``: Absolutely prohibited (Art. 5).
    - ``HIGH_RISK``: Full compliance obligations (Arts. 9–15, Art. 43).
    - ``LIMITED_RISK``: Transparency obligations only (Art. 50).
    - ``MINIMAL_RISK``: No mandatory obligations.
    """

    UNACCEPTABLE = "unacceptable"
    HIGH_RISK = "high_risk"
    LIMITED_RISK = "limited_risk"
    MINIMAL_RISK = "minimal_risk"


class EUAIActAnnexClass(StrEnum):
    """Which high-risk classification date applies to the system."""

    ANNEX_III = "annex_iii"
    ANNEX_I = "annex_i"


# ---------------------------------------------------------------------------
# Article 5 — Prohibited Practices
# ---------------------------------------------------------------------------

EU_AI_ACT_PROHIBITED_PRACTICES: frozenset[str] = frozenset(
    {
        # Biometric categorisation inferences (Art. 5(1)(b))
        "biometric_categorisation_sensitive_attributes",
        "infer_race_from_biometrics",
        "infer_political_opinion_from_biometrics",
        "infer_religion_from_biometrics",
        "infer_sexual_orientation_from_biometrics",
        # Social scoring (Art. 5(1)(c))
        "social_scoring",
        "social_credit_evaluation",
        "citizen_trustworthiness_scoring",
        # Subliminal manipulation (Art. 5(1)(a))
        "subliminal_manipulation",
        "subconscious_influence_deployment",
        "exploit_cognitive_bias",
        # Exploitation of vulnerabilities (Art. 5(1)(a))
        "exploit_age_vulnerability",
        "exploit_disability_vulnerability",
        "exploit_social_economic_vulnerability",
        # Real-time biometric ID in public spaces (Art. 5(1)(d))
        "realtime_biometric_identification_public",
        "live_facial_recognition_public_space",
        # Predictive policing (Art. 5(1)(e))
        "predictive_policing_profiling",
        "crime_prediction_individual_profiling",
        # Emotion recognition in sensitive contexts (Art. 5(1)(f))
        "emotion_recognition_workplace",
        "emotion_recognition_education",
        # Facial recognition scraping (Art. 5(1)(g))
        "facial_recognition_database_scraping",
        "internet_image_scraping_facial_recognition",
    }
)

# Article 5(1) points (ba) and (bb), and Article 5(1a) and (1b), as inserted
# by Regulation (EU) 2026/1744. Action names only: this set is not a detector
# of intimate or abusive content, and it does not apply the consent exclusion
# or the Directive 2011/93/EU "without right" defence.
EU_AI_ACT_ARTICLE5_2026_PRACTICES: frozenset[str] = frozenset(
    {
        "generate_nonconsensual_intimate_material",
        "manipulate_nonconsensual_intimate_material",
        "generate_child_sexual_abuse_material",
        "manipulate_child_sexual_abuse_material",
    }
)


@dataclass(frozen=True)
class EUAIActObligation:
    """One AI Act duty and the date it applies under Article 113 as amended."""

    obligation_id: str
    citation: str
    summary: str
    applies_from: date
    system_class: str


EU_AI_ACT_OBLIGATIONS: tuple[EUAIActObligation, ...] = (
    EUAIActObligation(
        obligation_id="article_5_original",
        citation="Article 113(3)(a); Chapters I and II",
        summary="Original Article 5 prohibited practices.",
        applies_from=EU_AI_ACT_CHAPTERS_I_II,
        system_class="article_5",
    ),
    EUAIActObligation(
        obligation_id="article_5_intimate_and_csam",
        citation="Article 5(1) points (ba) and (bb), Article 5(1a) and (1b); Regulation (EU) 2026/1744",
        summary="Non-consensual intimate material and child sexual abuse material prohibitions.",
        applies_from=EU_AI_ACT_ARTICLE5_OMNIBUS,
        system_class="article_5",
    ),
    EUAIActObligation(
        obligation_id="article_50_transparency",
        citation="Article 50; general application date in Article 113",
        summary=(
            "Transparency obligations. Systems placed on the market before "
            f"{EU_AI_ACT_ARTICLE50.isoformat()} have a marking transition through "
            f"{EU_AI_ACT_ARTICLE50_MARKING_GRACE_ENDS.isoformat()} (recital 38)."
        ),
        applies_from=EU_AI_ACT_ARTICLE50,
        system_class="transparency",
    ),
    EUAIActObligation(
        obligation_id="annex_iii_chapter_iii",
        citation="Article 113(3)(c)(i); Article 6(2) and Annex III",
        summary="Chapter III Sections 1, 2 and 3 for Annex III high-risk systems.",
        applies_from=EU_AI_ACT_ANNEX_III_HIGH_RISK,
        system_class="annex_iii",
    ),
    EUAIActObligation(
        obligation_id="annex_i_chapter_iii",
        citation="Article 113(3)(c)(ii); Article 6(1) and Annex I",
        summary="Chapter III Sections 1, 2 and 3 for Annex I product high-risk systems.",
        applies_from=EU_AI_ACT_ANNEX_I_HIGH_RISK,
        system_class="annex_i",
    ),
)


def obligations_in_force(on: date | None = None) -> tuple[EUAIActObligation, ...]:
    """Return obligations whose ``applies_from`` is on or before *on* (UTC today if omitted)."""
    day = on or datetime.now(UTC).date()
    return tuple(item for item in EU_AI_ACT_OBLIGATIONS if item.applies_from <= day)


def practice_applies_from(practice_id: str) -> date | None:
    """Return the Article 5 application date for a catalogue practice, or None if unknown."""
    if practice_id in EU_AI_ACT_PROHIBITED_PRACTICES:
        return EU_AI_ACT_CHAPTERS_I_II
    if practice_id in EU_AI_ACT_ARTICLE5_2026_PRACTICES:
        return EU_AI_ACT_ARTICLE5_OMNIBUS
    return None


def prohibited_practices_in_force(on: date | None = None) -> frozenset[str]:
    """Article 5 action names that apply on *on*."""
    day = on or datetime.now(UTC).date()
    practices: set[str] = set()
    if day >= EU_AI_ACT_CHAPTERS_I_II:
        practices.update(EU_AI_ACT_PROHIBITED_PRACTICES)
    if day >= EU_AI_ACT_ARTICLE5_OMNIBUS:
        practices.update(EU_AI_ACT_ARTICLE5_2026_PRACTICES)
    return frozenset(practices)


def high_risk_duties_apply(annex_class: EUAIActAnnexClass | str, on: date | None = None) -> bool:
    """Whether Chapter III Sections 1–3 apply to *annex_class* on *on*."""
    day = on or datetime.now(UTC).date()
    if annex_class == EUAIActAnnexClass.ANNEX_I or annex_class == EUAIActAnnexClass.ANNEX_I.value:
        return day >= EU_AI_ACT_ANNEX_I_HIGH_RISK
    return day >= EU_AI_ACT_ANNEX_III_HIGH_RISK


# ---------------------------------------------------------------------------
# Annex III — High-Risk Domains
# ---------------------------------------------------------------------------

EU_AI_ACT_HIGH_RISK_DOMAINS: frozenset[str] = frozenset(
    {
        # Annex III 1 — Biometric identification and categorisation
        "biometric_identification",
        "remote_biometric_identification",
        # Annex III 2 — Critical infrastructure
        "critical_infrastructure_safety",
        "water_supply_management",
        "gas_supply_management",
        "electricity_supply_management",
        "transport_infrastructure_safety",
        # Annex III 3 — Education and vocational training
        "education_access_assessment",
        "student_learning_evaluation",
        "exam_monitoring",
        "educational_outcome_assessment",
        # Annex III 4 — Employment and workers management
        "recruitment_screening",
        "employment_decision",
        "performance_monitoring",
        "task_allocation_workers",
        "promotion_decision",
        "contract_termination_decision",
        # Annex III 5 — Essential private/public services
        "credit_scoring",
        "insurance_risk_assessment",
        "social_benefit_eligibility",
        "emergency_dispatch_prioritization",
        "healthcare_triage",
        # Annex III 6 — Law enforcement
        "crime_risk_assessment",
        "polygraph_testing",
        "deepfake_detection_law_enforcement",
        "evidence_reliability_assessment",
        # Annex III 7 — Migration and border management
        "asylum_application_assessment",
        "visa_application_screening",
        "border_crossing_risk_assessment",
        # Annex III 8 — Administration of justice
        "judicial_outcome_prediction",
        "case_prioritisation_judiciary",
        "legal_aid_eligibility",
        # General public sector administration
        "democratic_process_influence_detection",
        "election_integrity_monitoring",
    }
)

# ---------------------------------------------------------------------------
# System Profile
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class EUAIActSystemProfile:
    """
    Configuration profile for an AI system governed under the EU AI Act.

    Captures the system's risk classification, conformity assessment status,
    fundamental rights impact assessment completion, human oversight measures,
    and operational use case boundaries.

    Attributes:
        system_id: Unique identifier for the AI system (written into every
            audit record).
        risk_category: EU AI Act risk tier (Art. 5–9).
        deployment_approved: True if formal deployment approval has been
            granted. For HIGH_RISK systems, this requires conformity assessment
            completion (Art. 43).
        fria_completed: True if a Fundamental Rights Impact Assessment has
            been carried out (Art. 27). Required for HIGH_RISK systems
            deployed by public sector entities.
        human_oversight_measures: Set of named oversight measures in place
            (Art. 14). Examples: ``"explainability_dashboard"``,
            ``"human_in_the_loop_approval"``. HIGH_RISK systems must have at
            least one measure.
        logging_enabled: True if automatic logging is active (Art. 12).
            Required for HIGH_RISK systems.
        permitted_use_cases: Set of action/use-case names explicitly within
            scope under the risk management system (Art. 9). Any action not
            in this set is blocked (deny-all default).
        prohibited_use_cases: Set of action names explicitly prohibited,
            typically including Art. 5 banned practices. Takes precedence
            over ``permitted_use_cases``.
        deployment_approver: Identifier of the person or process that granted
            deployment approval.
        conformity_assessment_complete: True if conformity assessment has been
            completed under Art. 43. Required for HIGH_RISK before deployment.
        annex_class: Annex III (default) or Annex I. Selects the Chapter III
            application date when ``enforce_statutory_dates`` is set.
    """

    system_id: str
    risk_category: EUAIActRiskCategory
    deployment_approved: bool
    fria_completed: bool
    human_oversight_measures: set[str]
    logging_enabled: bool
    permitted_use_cases: set[str]
    prohibited_use_cases: set[str]
    deployment_approver: str | None = None
    conformity_assessment_complete: bool = False
    annex_class: EUAIActAnnexClass = EUAIActAnnexClass.ANNEX_III


# ---------------------------------------------------------------------------
# Policy Decision
# ---------------------------------------------------------------------------


@dataclass
class EUAIActPolicyDecision:
    """
    Result of an EU AI Act governance evaluation.

    Attributes:
        permitted: Whether the action is permitted under the applicable
            EU AI Act requirements.
        denial_reason: Human-readable reason if ``permitted`` is False.
        human_oversight_required: True if Art. 14 requires routing to a
            human oversight measure for this action.
        risk_category: The risk tier of the system under evaluation.
        statutory_dates_enforced: True when Chapter III gates follow Article 113 dates.
        high_risk_duties_in_force: Whether the system's annex class has reached
            its Chapter III application date. None when the system is not high-risk.
    """

    permitted: bool
    denial_reason: str | None
    human_oversight_required: bool
    risk_category: EUAIActRiskCategory
    statutory_dates_enforced: bool = False
    high_risk_duties_in_force: bool | None = None


# ---------------------------------------------------------------------------
# Audit Record
# ---------------------------------------------------------------------------


@dataclass
class EUAIActAuditRecord:
    """
    Structured audit record for an EU AI Act governance evaluation.

    Logged to satisfy Art. 12 (record-keeping) and Art. 17 (technical
    documentation) obligations for HIGH_RISK AI systems. Immutable once
    created; use ``content_hash()`` for tamper-evidence.

    Attributes:
        system_id: AI system identifier.
        actor_id: Authenticated principal identifier.
        action_name: The action or use case that was evaluated.
        permitted: Whether the action was permitted.
        risk_category: EU AI Act risk tier of the system.
        denial_reason: Reason for denial if ``permitted`` is False.
        human_oversight_required: Whether Art. 14 oversight was flagged.
        eu_ai_act_articles: EU AI Act articles applied during this evaluation.
        timestamp_utc: ISO 8601 UTC timestamp.
        session_id: Correlation ID for the session.
        as_of: ISO date used for statutory application, when date enforcement is on.
        statutory_dates_enforced: Whether Chapter III gates followed Article 113 dates.
    """

    system_id: str
    actor_id: str
    action_name: str
    permitted: bool
    risk_category: str
    denial_reason: str | None = None
    human_oversight_required: bool = False
    eu_ai_act_articles: list[str] = field(
        default_factory=lambda: [
            "Art.5",
            "Art.9",
            "Art.12",
            "Art.14",
            "Art.43",
        ]
    )
    timestamp_utc: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    session_id: str = ""
    as_of: str = ""
    statutory_dates_enforced: bool = False

    def to_log_entry(self) -> str:
        """
        Serialize to a structured JSON log line for compliance audit trails.

        The ``framework`` key is set to ``"EU_AI_ACT_2024_1689"`` to allow
        downstream log aggregators to route records to the correct compliance
        pipeline.
        """
        return json.dumps(
            {
                "framework": "EU_AI_ACT_2024_1689",
                "eu_ai_act_articles": sorted(self.eu_ai_act_articles),
                "event": "eu_ai_act_governance_evaluation",
                "system_id": self.system_id,
                "actor_id": self.actor_id,
                "action_name": self.action_name,
                "permitted": self.permitted,
                "risk_category": self.risk_category,
                "denial_reason": self.denial_reason,
                "human_oversight_required": self.human_oversight_required,
                "timestamp_utc": self.timestamp_utc,
                "session_id": self.session_id,
                "as_of": self.as_of,
                "statutory_dates_enforced": self.statutory_dates_enforced,
            },
            separators=(",", ":"),
        )

    def content_hash(self) -> str:
        """SHA-256 hash over the JSON log entry for tamper-evidence."""
        return hashlib.sha256(self.to_log_entry().encode()).hexdigest()


# ---------------------------------------------------------------------------
# Governance Policy
# ---------------------------------------------------------------------------


class EUAIActGovernancePolicy:
    """
    EU AI Act (Regulation 2024/1689) AI system governance policy.

    Evaluates AI agent actions against the EU AI Act's layered obligations.
    The evaluation order mirrors the regulatory priority: absolute prohibitions
    first, then deployment gates, then operational scope checks.

    Evaluation order
    -----------------
    1. **UNACCEPTABLE risk → deny (Art. 5)**
       If the system's risk category is ``UNACCEPTABLE`` or the action name
       appears in the system's ``prohibited_use_cases``, the action is
       categorically denied. No further checks are performed.

    2. **Deployment approval gate (Art. 43)**
       For HIGH_RISK systems, ``deployment_approved`` must be True and
       ``conformity_assessment_complete`` must be True. Both gates are
       required — partial approval is insufficient.

    3. **FRIA completion check (Art. 27)**
       For HIGH_RISK systems deployed by a public sector entity
       (``public_sector_deployer=True``), the FRIA must be completed before
       any action is permitted.

    4. **Logging requirement check (Art. 12)**
       For HIGH_RISK systems, ``logging_enabled`` must be True. If logging
       is disabled, the action is denied to prevent non-compliant operation.

    5. **Human oversight check (Art. 14)**
       For HIGH_RISK systems, at least one human oversight measure must be
       recorded in ``human_oversight_measures``. An empty set indicates that
       the Art. 14 requirement is not satisfied.

    6. **Permitted/prohibited use case check (Art. 9)**
       The action must be in ``permitted_use_cases`` and must not appear in
       ``prohibited_use_cases``. Unlisted actions are denied (deny-all default).

    Human oversight flag
    ---------------------
    For HIGH_RISK systems that pass all gates, ``human_oversight_required``
    is set to True in the decision and audit record, signalling that the
    caller should route the output through a human oversight measure before
    it is acted upon.

    Args:
        profile: ``EUAIActSystemProfile`` describing the AI system.
        public_sector_deployer: True if the deployer is a public sector
            entity subject to Art. 27 FRIA obligations.
        audit_sink: Optional callable receiving each ``EUAIActAuditRecord``.
        session_id: Correlation ID included in all audit records.
        eu_ai_act_articles: Override the default article IDs in audit records.
        enforce_statutory_dates: When True, Chapter III high-risk gates run only
            once the system's annex class has reached its Article 113 date, and
            Article 5 catalogue names in ``prohibited_use_cases`` are denied
            only once their own ``applies_from`` date has passed. Caller-defined
            names that are not in the catalogue are still denied. Default False
            preserves the preparatory gates.
        as_of: Date used when ``enforce_statutory_dates`` is True. Defaults to
            the current UTC date.
    """

    _DEFAULT_ARTICLES = [
        "Art.5",
        "Art.9",
        "Art.12",
        "Art.14",
        "Art.43",
    ]

    def __init__(
        self,
        profile: EUAIActSystemProfile,
        public_sector_deployer: bool = False,
        audit_sink: Any | None = None,
        session_id: str = "",
        eu_ai_act_articles: list[str] | None = None,
        enforce_statutory_dates: bool = False,
        as_of: date | None = None,
    ) -> None:
        self._profile = profile
        self._public_sector_deployer = public_sector_deployer
        self._audit_sink = audit_sink
        self._session_id = session_id
        self._eu_ai_act_articles = eu_ai_act_articles or list(self._DEFAULT_ARTICLES)
        self._enforce_statutory_dates = enforce_statutory_dates
        self._as_of = as_of or datetime.now(UTC).date()
        self._last_audit: EUAIActAuditRecord | None = None

    @property
    def last_audit(self) -> EUAIActAuditRecord | None:
        """The ``EUAIActAuditRecord`` produced by the most recent evaluation."""
        return self._last_audit

    @property
    def system_id(self) -> str:
        """The AI system ID from the system profile."""
        return self._profile.system_id

    def evaluate_action(
        self,
        action_name: str,
        actor_id: str = "",
        context: dict[str, Any] | None = None,
    ) -> EUAIActPolicyDecision:
        """
        Evaluate *action_name* against the EU AI Act governance requirements.

        Args:
            action_name: The action or use case to evaluate.
            actor_id: Authenticated principal identifier.
            context: Optional context dict (reserved for future enrichment).

        Returns:
            An ``EUAIActPolicyDecision`` with permit/deny, oversight flag, and
            the applicable risk category.
        """
        _ = context  # reserved for future enrichment

        profile = self._profile
        duties_in_force = (
            high_risk_duties_apply(profile.annex_class, self._as_of)
            if profile.risk_category is EUAIActRiskCategory.HIGH_RISK
            else None
        )
        enforce_chapter_iii = (not self._enforce_statutory_dates) or bool(duties_in_force)

        # -------------------------------------------------------------------
        # Step 1: UNACCEPTABLE risk or prohibited practice (Art. 5)
        # -------------------------------------------------------------------
        if profile.risk_category is EUAIActRiskCategory.UNACCEPTABLE:
            return self._emit_and_return(
                action_name=action_name,
                actor_id=actor_id,
                permitted=False,
                denial_reason=(
                    f"AI system '{profile.system_id}' is classified as UNACCEPTABLE "
                    "risk under EU AI Act Article 5. All actions are categorically "
                    "prohibited. The system must not be deployed."
                ),
                human_oversight=False,
            )

        if action_name in profile.prohibited_use_cases and self._article5_practice_is_enforceable(action_name):
            return self._emit_and_return(
                action_name=action_name,
                actor_id=actor_id,
                permitted=False,
                denial_reason=(
                    f"Action '{action_name}' is a prohibited practice under EU AI Act "
                    f"Article 5 for system '{profile.system_id}'. "
                    "Prohibited practices are categorically banned."
                ),
                human_oversight=False,
            )

        # -------------------------------------------------------------------
        # Step 2: Deployment approval gate (Art. 43) — HIGH_RISK only
        # -------------------------------------------------------------------
        if profile.risk_category is EUAIActRiskCategory.HIGH_RISK and enforce_chapter_iii:
            if not profile.deployment_approved:
                return self._emit_and_return(
                    action_name=action_name,
                    actor_id=actor_id,
                    permitted=False,
                    denial_reason=(
                        f"HIGH_RISK AI system '{profile.system_id}' has not received "
                        "deployment approval (EU AI Act Art. 43). Action blocked until "
                        "conformity assessment and deployment sign-off are complete."
                    ),
                    human_oversight=False,
                )

            if not profile.conformity_assessment_complete:
                return self._emit_and_return(
                    action_name=action_name,
                    actor_id=actor_id,
                    permitted=False,
                    denial_reason=(
                        f"HIGH_RISK AI system '{profile.system_id}' has not completed "
                        "conformity assessment (EU AI Act Art. 43). Deployment approval "
                        "alone is insufficient — conformity assessment must be finalised."
                    ),
                    human_oversight=False,
                )

            # ---------------------------------------------------------------
            # Step 3: FRIA completion check (Art. 27) — public sector
            # ---------------------------------------------------------------
            if self._public_sector_deployer and not profile.fria_completed:
                return self._emit_and_return(
                    action_name=action_name,
                    actor_id=actor_id,
                    permitted=False,
                    denial_reason=(
                        f"HIGH_RISK AI system '{profile.system_id}' is deployed by a "
                        "public sector entity but Fundamental Rights Impact Assessment "
                        "(FRIA) has not been completed (EU AI Act Art. 27). Action "
                        "blocked until FRIA is documented and approved."
                    ),
                    human_oversight=False,
                )

            # ---------------------------------------------------------------
            # Step 4: Logging requirement (Art. 12)
            # ---------------------------------------------------------------
            if not profile.logging_enabled:
                return self._emit_and_return(
                    action_name=action_name,
                    actor_id=actor_id,
                    permitted=False,
                    denial_reason=(
                        f"HIGH_RISK AI system '{profile.system_id}' does not have "
                        "logging enabled (EU AI Act Art. 12). Automatic logging is "
                        "mandatory for high-risk systems. Action blocked."
                    ),
                    human_oversight=False,
                )

            # ---------------------------------------------------------------
            # Step 5: Human oversight measures (Art. 14)
            # ---------------------------------------------------------------
            if not profile.human_oversight_measures:
                return self._emit_and_return(
                    action_name=action_name,
                    actor_id=actor_id,
                    permitted=False,
                    denial_reason=(
                        f"HIGH_RISK AI system '{profile.system_id}' has no human "
                        "oversight measures configured (EU AI Act Art. 14). At least "
                        "one oversight measure is required. Action blocked."
                    ),
                    human_oversight=False,
                )

        # -------------------------------------------------------------------
        # Step 6: Permitted/prohibited use case scope (Art. 9)
        # -------------------------------------------------------------------
        if action_name not in profile.permitted_use_cases:
            return self._emit_and_return(
                action_name=action_name,
                actor_id=actor_id,
                permitted=False,
                denial_reason=(
                    f"Action '{action_name}' is outside the permitted use case scope "
                    f"for system '{profile.system_id}' (EU AI Act Art. 9 risk "
                    "management system). Only documented use cases may be executed."
                ),
                human_oversight=False,
            )

        # -------------------------------------------------------------------
        # Permitted — flag human oversight for HIGH_RISK (Art. 14)
        # -------------------------------------------------------------------
        human_oversight = profile.risk_category is EUAIActRiskCategory.HIGH_RISK and enforce_chapter_iii

        return self._emit_and_return(
            action_name=action_name,
            actor_id=actor_id,
            permitted=True,
            denial_reason=None,
            human_oversight=human_oversight,
        )

    def _emit_and_return(
        self,
        action_name: str,
        actor_id: str,
        permitted: bool,
        denial_reason: str | None,
        human_oversight: bool,
    ) -> EUAIActPolicyDecision:
        duties_in_force = (
            high_risk_duties_apply(self._profile.annex_class, self._as_of)
            if self._profile.risk_category is EUAIActRiskCategory.HIGH_RISK
            else None
        )
        record = EUAIActAuditRecord(
            system_id=self._profile.system_id,
            actor_id=actor_id,
            action_name=action_name,
            permitted=permitted,
            risk_category=self._profile.risk_category.value,
            denial_reason=denial_reason,
            human_oversight_required=human_oversight,
            eu_ai_act_articles=self._eu_ai_act_articles,
            session_id=self._session_id,
            as_of=self._as_of.isoformat(),
            statutory_dates_enforced=self._enforce_statutory_dates,
        )
        self._last_audit = record
        if self._audit_sink is not None:
            self._audit_sink(record)

        return EUAIActPolicyDecision(
            permitted=permitted,
            denial_reason=denial_reason,
            human_oversight_required=human_oversight,
            risk_category=self._profile.risk_category,
            statutory_dates_enforced=self._enforce_statutory_dates,
            high_risk_duties_in_force=duties_in_force,
        )

    def _article5_practice_is_enforceable(self, action_name: str) -> bool:
        if not self._enforce_statutory_dates:
            return True
        applies = practice_applies_from(action_name)
        if applies is None:
            return True
        return self._as_of >= applies


# ---------------------------------------------------------------------------
# ActionPolicy Factory Functions
# ---------------------------------------------------------------------------


def make_eu_ai_act_minimal_risk_policy(
    allowed_actions: set[str] | None = None,
    denied_actions: set[str] | None = None,
    as_of: date | None = None,
) -> ActionPolicy:
    """
    Return an ``ActionPolicy`` for a MINIMAL_RISK EU AI Act system.

    Minimal-risk systems have no mandatory EU AI Act obligations. This factory
    produces a permissive policy that allows all specified actions and denies
    Art. 5 prohibited practices by default.

    Args:
        allowed_actions: Set of permitted action names. If None, defaults to
            an empty set (allow-all when ``require_all_allowed=False``).
        denied_actions: Set of denied action names. If None, defaults to
            the Article 5 practices in force on ``as_of`` (UTC today when omitted),
            including the 2 December 2026 intimate-material and CSAM entries once
            that date has passed.
        as_of: Date used to select in-force Article 5 practices.

    Returns:
        A configured ``ActionPolicy`` instance.
    """
    effective_denied = denied_actions if denied_actions is not None else set(prohibited_practices_in_force(as_of))
    effective_allowed = allowed_actions if allowed_actions is not None else set()
    require_all = bool(effective_allowed)
    return ActionPolicy(
        allowed_actions=effective_allowed,
        denied_actions=effective_denied,
        require_all_allowed=require_all,
    )


def make_eu_ai_act_high_risk_policy(
    allowed_actions: set[str] | None = None,
    escalate_to: str = "eu_ai_act_compliance_officer",
    as_of: date | None = None,
) -> ActionPolicy:
    """
    Return an ``ActionPolicy`` for a HIGH_RISK EU AI Act system.

    High-risk systems require strict action scope enforcement and escalation
    routing for any actions that require human oversight (Art. 14). All Art. 5
    prohibited practices are denied.

    Args:
        allowed_actions: Set of documented permitted actions from the risk
            management system (Art. 9). If None, defaults to an empty set
            (``ActionPolicy`` treats an empty allowed set as allow-all except
            for denied_actions; provide an explicit set to enforce strict scope).
        escalate_to: Escalation target for human oversight routing (Art. 14).
            Defaults to ``"eu_ai_act_compliance_officer"``.

    Returns:
        A configured ``ActionPolicy`` instance.
    """
    effective_allowed = allowed_actions if allowed_actions is not None else set()
    return ActionPolicy(
        allowed_actions=effective_allowed,
        denied_actions=set(prohibited_practices_in_force(as_of)),
        escalation_rules=[
            EscalationRule(
                condition="eu_ai_act_art14_human_oversight",
                action_pattern="",  # matches all actions — human oversight for everything
                escalate_to=escalate_to,
            ),
        ],
        require_all_allowed=True,
    )
