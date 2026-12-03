"""SB26-189 metadata checks. Dates follow the enacted bill and the AG rulemaking page."""

from datetime import date

from regulated_ai_governance.regulations.colorado_admt import (
    COLORADO_ADMT_OBLIGATIONS,
    ColoradoADMTEvidence,
    consequential_duties_apply,
    evaluate_colorado_admt,
)
from regulated_ai_governance.regulations.timeline import (
    COLORADO_ADMT_CONSEQUENTIAL_DECISIONS,
    COLORADO_ADMT_RULES_ADOPTED,
)


def _evidence(**overrides: object) -> ColoradoADMTEvidence:
    values: dict[str, object] = dict(
        consequential_decision=True,
        point_of_interaction_notice=True,
        adverse_outcome=True,
        plain_language_explanation_within_30_days=True,
        human_review_available_on_request=True,
        records_retained_at_least_3_years=True,
        as_of=date(2027, 1, 1),
    )
    values.update(overrides)
    return ColoradoADMTEvidence(**values)  # type: ignore[arg-type]


def test_duties_start_on_1_january_2027() -> None:
    assert COLORADO_ADMT_CONSEQUENTIAL_DECISIONS == date(2027, 1, 1)
    assert consequential_duties_apply(date(2026, 12, 31)) is False
    assert consequential_duties_apply(date(2027, 1, 1)) is True
    assert all(item.applies_from == date(2027, 1, 1) for item in COLORADO_ADMT_OBLIGATIONS)


def test_before_application_date_is_not_a_denial() -> None:
    decision = evaluate_colorado_admt(
        _evidence(
            as_of=date(2026, 12, 3),
            point_of_interaction_notice=False,
            records_retained_at_least_3_years=False,
        )
    )
    assert decision.permitted is True
    assert decision.applicable is False
    assert decision.applies_from == date(2027, 1, 1)


def test_non_consequential_decision_is_out_of_scope() -> None:
    decision = evaluate_colorado_admt(_evidence(consequential_decision=False, point_of_interaction_notice=False))
    assert decision.applicable is False
    assert decision.permitted is True


def test_complete_adverse_outcome_evidence_is_permitted() -> None:
    decision = evaluate_colorado_admt(_evidence())
    assert decision.permitted is True
    assert decision.applicable is True
    assert decision.gaps == ()


def test_missing_notice_retention_and_adverse_outcome_duties_are_gaps() -> None:
    decision = evaluate_colorado_admt(
        _evidence(
            point_of_interaction_notice=False,
            plain_language_explanation_within_30_days=False,
            human_review_available_on_request=False,
            records_retained_at_least_3_years=False,
        )
    )
    assert decision.permitted is False
    assert len(decision.gaps) == 4
    assert decision.denial_reason is not None
    assert "point-of-interaction" in decision.denial_reason
    assert "30 days" in decision.denial_reason
    assert "human review" in decision.denial_reason
    assert "3 years" in decision.denial_reason


def test_adverse_outcome_explanation_is_not_required_without_an_adverse_outcome() -> None:
    decision = evaluate_colorado_admt(_evidence(adverse_outcome=False, plain_language_explanation_within_30_days=None))
    assert decision.permitted is True


def test_rules_adoption_is_recorded_as_not_yet_final() -> None:
    decision = evaluate_colorado_admt(_evidence())
    assert COLORADO_ADMT_RULES_ADOPTED == date(2026, 11, 19)
    assert "not yet final" in decision.rules_status
    assert "2026-11-19" in decision.rules_status
