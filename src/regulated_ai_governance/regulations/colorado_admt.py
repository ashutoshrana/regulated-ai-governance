"""Colorado Automated Decision-Making Technology checks (SB26-189).

Senate Bill 26-189 was signed on 14 May 2026. It repeals and reenacts the
Colorado AI Act provisions that Senate Bill 24-205 added. Deployer duties for
consequential decisions apply to decisions made on or after 1 January 2027.

This module checks caller-supplied metadata. It does not detect whether a
system is covered ADMT, whether a notice was actually shown, or whether a
record was retained. The Colorado Attorney General adopted implementing rules
on 19 November 2026. Those rules were not yet final on 3 December 2026 (an
Attorney General opinion and Secretary of State publication were still
pending, and finality follows 20 days after publication). Rule text is not
encoded here.

Covered deployer checks, from the enacted bill and the General Assembly summary:

- clear and conspicuous notice at the point of interaction before a covered
  ADMT materially influences a consequential decision
- a plain-language description of the covered ADMT's role within 30 days after
  an adverse outcome
- meaningful human review on request after an adverse outcome
- records necessary to demonstrate compliance retained for at least 3 years
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime

from regulated_ai_governance.regulations.timeline import (
    COLORADO_ADMT_CONSEQUENTIAL_DECISIONS,
    COLORADO_ADMT_RULES_ADOPTED,
    COLORADO_ADMT_SIGNED,
    STATUS_AS_OF,
)

ADVERSE_EXPLANATION_DAYS = 30
RECORD_RETENTION_YEARS = 3


@dataclass(frozen=True)
class ColoradoADMTObligation:
    """One SB26-189 deployer duty and the date it applies."""

    obligation_id: str
    citation: str
    summary: str
    applies_from: date


COLORADO_ADMT_OBLIGATIONS: tuple[ColoradoADMTObligation, ...] = (
    ColoradoADMTObligation(
        obligation_id="point_of_interaction_notice",
        citation="SB26-189, deployer notice before a covered ADMT influences a consequential decision",
        summary="Clear and conspicuous notice at the point of interaction.",
        applies_from=COLORADO_ADMT_CONSEQUENTIAL_DECISIONS,
    ),
    ColoradoADMTObligation(
        obligation_id="adverse_outcome_explanation",
        citation="SB26-189, plain-language description within 30 days of an adverse outcome",
        summary="Plain-language explanation of the covered ADMT's role after an adverse outcome.",
        applies_from=COLORADO_ADMT_CONSEQUENTIAL_DECISIONS,
    ),
    ColoradoADMTObligation(
        obligation_id="human_review_on_request",
        citation="SB26-189, consumer right to meaningful human review after an adverse outcome",
        summary="Human review is available when the consumer requests it after an adverse outcome.",
        applies_from=COLORADO_ADMT_CONSEQUENTIAL_DECISIONS,
    ),
    ColoradoADMTObligation(
        obligation_id="record_retention",
        citation="SB26-189, developer and deployer record retention",
        summary="Records needed to demonstrate compliance are retained for at least 3 years.",
        applies_from=COLORADO_ADMT_CONSEQUENTIAL_DECISIONS,
    ),
)


def _require_decision_date(value: object, name: str) -> date:
    """Return *value* if it is a calendar date; otherwise raise a clear error.

    SB26-189 applies by the date of the decision, so there is no safe default.
    A missing date would otherwise decide scope from the wrong day, so it is
    rejected instead of guessed.
    """
    if value is None:
        raise ValueError(f"{name} is required: pass the date the consequential decision was made")
    if isinstance(value, datetime) or not isinstance(value, date):
        raise TypeError(f"{name} must be a datetime.date (the decision date), not {type(value).__name__}")
    return value


def consequential_duties_apply(on: date) -> bool:
    """Return whether SB26-189 consequential-decision duties apply to a decision made on *on*.

    *on* is required. Passing ``None`` raises ``ValueError``.
    """
    return _require_decision_date(on, "on") >= COLORADO_ADMT_CONSEQUENTIAL_DECISIONS


@dataclass(frozen=True)
class ColoradoADMTEvidence:
    """Caller-supplied facts for one consequential-decision interaction.

    Boolean fields are attestations. ``None`` on an adverse-outcome field means
    the caller has not supplied that fact.

    ``as_of`` is the date the consequential decision was made. It is required
    and has no default, because SB26-189 duties apply to decisions made on or
    after 1 January 2027. Omitting it raises ``TypeError``; ``None`` raises
    ``ValueError``; a non-date raises ``TypeError``.
    """

    consequential_decision: bool
    point_of_interaction_notice: bool
    adverse_outcome: bool
    plain_language_explanation_within_30_days: bool | None
    human_review_available_on_request: bool
    records_retained_at_least_3_years: bool
    as_of: date

    def __post_init__(self) -> None:
        _require_decision_date(self.as_of, "as_of")


@dataclass(frozen=True)
class ColoradoADMTDecision:
    """Result of a metadata check. ``applicable`` is false outside the duty's date or scope."""

    permitted: bool
    applicable: bool
    gaps: tuple[str, ...]
    as_of: date
    applies_from: date
    rules_status: str

    @property
    def denial_reason(self) -> str | None:
        if self.permitted:
            return None
        return "; ".join(self.gaps)


def rules_status() -> str:
    """Describe the 19 November 2026 rule adoption without treating it as final."""
    return (
        f"ADMT and Chatbot Safety rules were adopted by the Colorado Department of Law "
        f"on {COLORADO_ADMT_RULES_ADOPTED.isoformat()}. On {STATUS_AS_OF.isoformat()} they "
        "were not yet final: an Attorney General opinion and Secretary of State filing "
        "were still pending, and the rules become final 20 days after publication. "
        "This check uses the enacted statute (signed "
        f"{COLORADO_ADMT_SIGNED.isoformat()}), not the unpublished rule text."
    )


def evaluate_colorado_admt(evidence: ColoradoADMTEvidence) -> ColoradoADMTDecision:
    """Check supplied evidence against SB26-189 deployer duties for the decision date ``evidence.as_of``.

    A decision that is not consequential, or made before 1 January 2027, is
    not a denial. Missing attestations on or after that date are gaps. The
    decision date must be supplied; it is never defaulted.
    """
    status = rules_status()
    if not evidence.consequential_decision or not consequential_duties_apply(evidence.as_of):
        return ColoradoADMTDecision(
            permitted=True,
            applicable=False,
            gaps=(),
            as_of=evidence.as_of,
            applies_from=COLORADO_ADMT_CONSEQUENTIAL_DECISIONS,
            rules_status=status,
        )

    gaps: list[str] = []
    if not evidence.point_of_interaction_notice:
        gaps.append("point-of-interaction notice was not attested")
    if evidence.adverse_outcome:
        if evidence.plain_language_explanation_within_30_days is not True:
            gaps.append(
                f"plain-language explanation within {ADVERSE_EXPLANATION_DAYS} days "
                "of the adverse outcome was not attested"
            )
        if not evidence.human_review_available_on_request:
            gaps.append("human review on request was not attested after the adverse outcome")
    if not evidence.records_retained_at_least_3_years:
        gaps.append(f"record retention of at least {RECORD_RETENTION_YEARS} years was not attested")

    return ColoradoADMTDecision(
        permitted=not gaps,
        applicable=True,
        gaps=tuple(gaps),
        as_of=evidence.as_of,
        applies_from=COLORADO_ADMT_CONSEQUENTIAL_DECISIONS,
        rules_status=status,
    )
