"""Dated regulatory milestones shared by the policy modules.

Status as of 3 December 2026. These dates are citations for the library's
metadata checks. They are not a legal opinion, and a passing check is not a
determination that a deployment complies.

Sources are listed in ``docs/SOURCES.md``. Months without a published day,
such as the HIPAA Security Rule's projected final action, stay strings.
"""

from __future__ import annotations

from datetime import date

STATUS_AS_OF = date(2026, 12, 3)

# Regulation (EU) 2024/1689 Article 113, as amended by Regulation (EU) 2026/1744.
EU_AI_ACT_CHAPTERS_I_II = date(2025, 2, 2)
EU_AI_ACT_ARTICLE5_OMNIBUS = date(2026, 12, 2)
EU_AI_ACT_ARTICLE50 = date(2026, 8, 2)
EU_AI_ACT_ARTICLE50_MARKING_GRACE_ENDS = date(2026, 12, 2)
EU_AI_ACT_ANNEX_III_HIGH_RISK = date(2027, 12, 2)
EU_AI_ACT_ANNEX_I_HIGH_RISK = date(2028, 8, 2)

# 90 FR-equivalent Privacy Rule final rule, 91 Fed. Reg. document 2026-23429.
HIPAA_PRIVACY_RULE_2026_PUBLISHED = date(2026, 11, 19)
HIPAA_PRIVACY_RULE_2026_EFFECTIVE = date(2027, 1, 19)
HIPAA_PRIVACY_RULE_2026_COMPLIANCE = date(2027, 7, 19)
HIPAA_ACCESS_DEADLINE_DAYS_BEFORE_COMPLIANCE = 30
HIPAA_ACCESS_DEADLINE_DAYS_AFTER_COMPLIANCE = 15
# RIN 0945-AA22. Unified Agenda stage: Long-Term Actions. Final action 07/2027.
HIPAA_SECURITY_RULE_NPRM_PUBLISHED = date(2025, 1, 6)
HIPAA_SECURITY_RULE_FINAL_ACTION_PROJECTED = "2027-07"

# Colorado SB26-189. Consequential-decision duties apply on and after this date.
# Specified rulemaking sections took effect on the 14 May 2026 signature date.
COLORADO_ADMT_CONSEQUENTIAL_DECISIONS = date(2027, 1, 1)
COLORADO_ADMT_SIGNED = date(2026, 5, 14)
# Department of Law adopted rules on this date. They were not yet final:
# an Attorney General opinion and Secretary of State filing were still pending,
# and adopted rules become final 20 days after publication.
COLORADO_ADMT_RULES_ADOPTED = date(2026, 11, 19)

# EO 14148 section 2(ggg), signed 20 January 2025, revoked EO 14110.
EO_14110_RESCINDED = date(2025, 1, 20)
# EO 14365, 11 December 2025. Directs a DOJ task force to challenge state AI
# laws. It does not itself preempt those laws.
EO_14365_ISSUED = date(2025, 12, 11)
