# Source and attribution register

Reviewed 2026-12-03 for the items below. Earlier rows were reviewed 2026-11-13.
This is a scoped citation register, not a full legal, license, provenance or
security audit of every regulation module.

## Application dates (status as of 3 December 2026)

| Item | Date | Source | What the code does |
|---|---|---|---|
| EU AI Act Chapters I and II, original Article 5 | 2 February 2025 | Regulation (EU) 2026/1744 amending Article 113 | `EUAIActObligation` `article_5_original` |
| EU AI Act Article 5(1) points (ba), (bb) and Article 5(1a), (1b) | 2 December 2026 | Same amendment | New action names; not a content detector |
| EU AI Act Article 50 | 2 August 2026; marking grace through 2 December 2026 for systems placed on the market earlier | Article 113 and recital 38 of Regulation (EU) 2026/1744 | Obligation metadata |
| EU AI Act Annex III Chapter III Sections 1–3 | 2 December 2027 | Article 113(3)(c)(i) | Statutory mode skips these gates before the date |
| EU AI Act Annex I Chapter III Sections 1–3 | 2 August 2028 | Article 113(3)(c)(ii) | Same, for `annex_class=annex_i` |
| EO 14110 rescission | 20 January 2025 | EO 14148 section 2(ggg), 90 FR 8237 | Example 15 does not deny on the rescinded order |
| EO 14365 | 11 December 2025 | White House presidential action | Recorded as a DOJ challenge posture, not preemption |
| Colorado SB26-189 consequential decisions | 1 January 2027 | Enacted bill; General Assembly summary; signed 14 May 2026 | `evaluate_colorado_admt` (the decision date `as_of` is required) |
| Colorado ADMT rules | Adopted 19 November 2026; not yet final on 3 December 2026 | coag.gov/ai/ | Rule text is not encoded |
| HIPAA Privacy Rule final rule 2026-23429 | Effective 19 January 2027; compliance 19 July 2027; access deadline 15 calendar days from the compliance date | Federal Register | `access_deadline_days`; existing action policies unchanged |
| HIPAA Security Rule RIN 0945-AA22 | NPRM 6 January 2025; Long-Term Action; final action projected July 2027 | reginfo.gov | `security_rule_nprm_is_mandatory()` is false |
| OWASP LLM Top 10 2026 | 3 August 2026 | genai.owasp.org resource page | 2026 enum plus 2025 identifier crosswalk |
| Python 3.10 end of life | 1 October 2026 | Python Insider, 3.10.22 final release | `requires-python` is `>=3.11` in version 0.48.0 |

| Material | Primary source | Use and limits |
|---|---|---|
| OWASP Agentic 2026 taxonomy | [OWASP resource](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/), [OWASP playbook](https://github.com/OWASP/secure-agent-playbook/blob/main/plugins/ai-security-skills/plays/agentic-ai-risk-assess.md) | Category identifiers/names; project-authored mappings, not certification. OWASP site materials state CC BY-SA 4.0 unless noted otherwise. Third-party text retains its own license. |
| EU AI Act classification | [Article 6](https://ai-act-service-desk.ec.europa.eu/en/ai-act/article-6) | Intended use and exceptions must be assessed; not sector-only classification. |
| EU AI Act registration | [Article 49](https://ai-act-service-desk.ec.europa.eu/en/ai-act/article-49) | Roles, scope and exceptions matter. |
| EU AI Act transparency | [Article 13](https://ai-act-service-desk.ec.europa.eu/en/ai-act/article-13), [Article 50](https://ai-act-service-desk.ec.europa.eu/en/ai-act/article-50) | Deployer information and direct-interaction disclosure are different duties. |
| EU AI Act penalties/timing | [Article 99](https://ai-act-service-desk.ec.europa.eu/en/ai-act/article-99), [Article 113](https://ai-act-service-desk.ec.europa.eu/en/ai-act/article-113) | Commission explorer identifies July 27, 2026 consolidated version; check applicable transitional provisions. |
| Prior release metadata checked during source review | [v0.47.0 release](https://github.com/ashutoshrana/regulated-ai-governance/releases/tag/v0.47.0) | Released November 2, 2026. This historical source review is distinct from the current version in CITATION.cff. |

No OWASP, regulator or framework-vendor endorsement is implied. The MIT software
license does not grant rights to third-party publications, marks or logos.
Do not copy third-party source material into the repository without checking its
license and preserving required notices. Refer to original material directly.

For new or revised regulatory claims, record source URL, version/date, applicable
actor/use, assumptions, runtime evidence, tests and limitations using
[CONTROL_EVIDENCE.md](CONTROL_EVIDENCE.md). A passing metadata check is not proof
of source authenticity, implementation effectiveness, or complete compliance.
