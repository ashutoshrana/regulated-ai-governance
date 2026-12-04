"""HIPAA Privacy Rule 2026 timeline and the still-pending Security Rule NPRM."""

from datetime import date

from regulated_ai_governance.regulations.hipaa import (
    access_deadline_days,
    privacy_rule_2026_status,
    security_rule_nprm_is_mandatory,
    security_rule_nprm_reference,
)


def test_security_rule_nprm_is_not_mandatory() -> None:
    assert security_rule_nprm_is_mandatory() is False
    reference = security_rule_nprm_reference()
    assert "0945-AA22" in reference
    assert "2027-07" in reference
    assert "not mandatory" in reference


def test_privacy_rule_dates() -> None:
    assert privacy_rule_2026_status(date(2026, 11, 18)) == "not_yet_published"
    assert privacy_rule_2026_status(date(2026, 11, 19)) == "published"
    assert privacy_rule_2026_status(date(2027, 1, 19)) == "effective"
    assert privacy_rule_2026_status(date(2027, 7, 18)) == "effective"
    assert privacy_rule_2026_status(date(2027, 7, 19)) == "compliance_due"


def test_access_deadline_changes_on_the_compliance_date() -> None:
    assert access_deadline_days(date(2026, 12, 3)) == 30
    assert access_deadline_days(date(2027, 7, 18)) == 30
    assert access_deadline_days(date(2027, 7, 19)) == 15
