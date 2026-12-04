# Changelog

## [Unreleased]

## [0.48.0] — 2026-12-04

### Fixed

- **Behavior change:** the Colorado ADMT check no longer defaults the decision date to 3 December 2026. `ColoradoADMTEvidence.as_of` is now a required keyword with no default, and `consequential_duties_apply(on)` requires `on`. Previously a caller that omitted the date was scored as of 3 December 2026, so a decision made on or after 1 January 2027 was treated as out of scope even with missing notice and retention evidence. Omitting `as_of` raises `TypeError`, and `None` raises `ValueError`. A value that is not a `datetime.date`, including a `datetime`, raises `TypeError`. Pass the date the decision was made. This API was added in this release, so no published version is affected.

### Changed

- Require Python 3.11 or newer. Python 3.10 ended on 1 October 2026. CI, ruff, and mypy no longer target 3.10.
- EU AI Act obligations carry `applies_from` dates from Regulation (EU) 2026/1744: Annex III Chapter III duties from 2 December 2027, Annex I from 2 August 2028, and the new Article 5 intimate-material and CSAM prohibitions from 2 December 2026. `enforce_statutory_dates=True` follows those dates. The default preparatory gates are unchanged.
- Example 15 records EO 14110 as rescinded on 20 January 2025 by EO 14148 and no longer denies a deployment for a missing EO 14110 control. NIST AI RMF stays. EO 14365 (11 December 2025) is noted as a DOJ challenge posture that does not preempt state law.
- AutoGen wrappers emit `DeprecationWarning`. The install extra stays removed because `microsoft/autogen` is archived. Microsoft Agent Framework remains the supported path; the native skill job installs `agent-framework-core` 1.26.0.
- Restore the CrewAI extra at `crewai>=1.15.42,<1.16` for Python `<3.14`, without ChromaDB, after `pip-audit` reported no known vulnerabilities for 1.15.48 on Python 3.12.3. Add a `google-adk>=2.15.1,<3` extra. `as_adk_plugin` wraps the existing callbacks in ADK `BasePlugin`.
- HIPAA notes: the Security Rule NPRM (RIN 0945-AA22) is a Long-Term Action with final action projected for July 2027 and is not a mandatory control. The 19 November 2026 Privacy Rule is effective 19 January 2027 with compliance on 19 July 2027, including a 15-calendar-day access deadline from that compliance date.
- OWASP LLM Top 10 2026 identifiers (published 3 August 2026) sit beside the existing 2025 identifiers.
- Correct remaining Agentic Top 10 titles against the December 2025 list. ASI07 is Insecure Inter-Agent Communication, ASI08 is Cascading Failures, and ASI09 is Human-Agent Trust Exploitation. Example 40 keeps its config field names and `GOV-OASI-*` ids. New ADK tool-audit records store `LOCAL-AUDIT` instead of `ASI-09`.

### Added

- `regulations/colorado_admt.py`: SB26-189 metadata checks for consequential decisions on or after 1 January 2027 (point-of-interaction notice, 30-day plain-language explanation after an adverse outcome, human review on request, 3-year retention). Rules adopted on 19 November 2026 are not encoded; they were not yet final.
- `GovernanceAgentMiddleware` for LangChain 1.x `wrap_tool_call` / `before_model`. A denial is a `ToolMessage`. The `langchain` extra still installs `langchain-core` only; the middleware needs the `langchain` package.
- `regulations/timeline.py`: shared dates, status as of 3 December 2026.

## [0.47.1] — 2026-11-13

Documentation and example-attribution correction release; core runtime policy behavior is unchanged.

- Complete integration-documentation reconciliation in the README tree, package module index and LlamaIndex API example; regression-test the documented query-wrapper example. No runtime behavior changed.

- Correct OWASP Agentic 2026 category mappings, distinguish supplemental local controls, and document metadata/review limitations without changing example decision predicates. Citation/reason strings changed; see MIGRATION.md.
- Correct the archived EU AI Act developer guide with a dated notice, preserved history, current source links, and qualified classification, timing, transparency, registration and penalty guidance.
- Reconcile integration names/support boundaries and released citation metadata; add a scoped source/attribution register.

- Reconcile DSPy documentation: source wrappers and stub-based tests exist, but native SDK support is not qualified and no DSPy install extra is provided.
- Distinguish downloads and maintainer-reported project contexts from independent adoption evidence; remove unsupported production and comparative claims from the adoption page.

## [0.47.0] — 2026-11-02

### Fixed

- Deny private categories in the LangChain FERPA callback when grants are omitted, `None` or empty; an intentional wildcard requires the strict boolean `unrestricted_categories=True`.
- Record correlated terminal cancellation/failure outcomes for guarded synchronous actions and re-raise the original action error. If terminal audit delivery also fails, keep the action error primary and chain the delivery failure.
- Re-raise a sink's `CancelledError` unchanged, with `action_executed` and `correlation_id` markers identifying whether the action was invoked. Ordinary sink errors remain `AuditDeliveryError`; neither outcome implies rollback or safe automatic retry. See [audit guarantees](docs/AUDIT_GUARANTEES.md).
- Remove requested student/institution identifiers from the FERPA callback's empty-result error text.

### Compatibility

- Quarantine the legacy AutoGen install extra while retaining object wrappers; its old SDK graph brings an unresolved DiskCache advisory. Native installation remains unsupported; do not substitute the newer AgentChat API without a reviewed migration.
- Raise security-supported floors to LangChain Core 1.3.3 and LlamaIndex Core 0.13.0.
- On 2026-11-02, native checks covered minimum/current snapshots: Haystack 2.20.0/3.4.1, LangChain Core 1.3.3/1.7.4 and LlamaIndex Core 0.13.0/0.14.25. These snapshots do not guarantee every intermediate or future SDK release.
- Preserve Python 3.10 core compatibility. Native SDK CI covers Python 3.11/3.12 separately from newer-interpreter core checks; the existing Python 3.11+ extra requirements and CrewAI quarantine remain in effect. Review [migration guidance](MIGRATION.md).

## [0.46.0] — 2026-11-02

- Preserve Python 3.10 core support while requiring Python 3.11+ patched dependencies for affected SDK extras; reject unsafe older fallback resolution.

- Security quarantine: remove CrewAI extras and all-extras membership while preserving legacy adapter APIs; see SECURITY.md.

- Make the installed core quick start executable without optional SDKs or repository-only imports.
- Require patched Werkzeug in the Semantic Kernel extra; upstream ChromaDB audit findings remain unresolved.

- Repair native LangChain enforcement and result filtering, skill factories and the Microsoft Agent Framework middleware bridge.
- Forward required audit-sink configuration through integration factories and retain fail-closed sink failures.
- Add the Microsoft Agent Framework SDK extra and native adapter coverage.

## [0.45.0] — prepared 2026-09-11 (not yet published)

- Gate publishing on stable release identity, tagged-commit tests, validated wheel/sdist
  metadata and a clean installed-wheel import.

- Freeze nested audit context and return independent JSON exports.
- Add mandatory sink configuration and opt-in correlated execution outcomes.
- Distinguish audit failure before invocation from failure after a possible side effect.
- Document supplied evidence, applicability, audit storage assumptions and migration.
- These changes are not a claim of a new PyPI or GitHub release.


All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [0.39.0] — 2026-04-13

### Added — Brazil LGPD + ANPD AI Governance Framework (`36_brazil_lgpd_ai_governance.py`)

Four-layer governance filter for Brazil LGPD, ANPD AI guidelines, sectoral AI regulations, and cross-border controls; 8 ecosystem wrappers:

- `BrazilLGPDFilter` (LGPD Arts. 7/11/20/33) — no legal basis → DENIED; sensitive data without explicit consent → DENIED; cross-border to CN/RU/KP without SCCs/BCR → DENIED; automated decision without human review → REQUIRES_HUMAN_REVIEW
- `ANPDAIFilter` (LGPD Arts. 9(V)/10§3/38 + ANPD Resolutions) — high-risk processing without DPIA → DENIED; AI profiling without transparency → DENIED; legitimate interest without LIA → DENIED; credit scoring without SERASA/SCR compliance → REQUIRES_HUMAN_REVIEW
- `BrazilSectoralAIFilter` (CMN 4.993/2022 + BCB Circular 3.979 + CFM 2.314/2022 + ANATEL 740/2020 + TSE 23.732/2024) — financial AI without BCB notification → DENIED; health AI without CFM guidelines → DENIED; telecom AI without ANATEL framework → DENIED; electoral deepfake without TSE labeling → REQUIRES_HUMAN_REVIEW
- `BrazilCrossBorderFilter` (LGPD Art. 33 + Lei 9.613/1998 AML + Coaf 36/2021 + FATF) — personal data to CN/RU/KP without safeguards → DENIED; financial AI to FATF Black List jurisdiction → DENIED; Brazilian data offshore without ANPD authorization → DENIED; sensitive biometric transfer without ANPD notification → REQUIRES_HUMAN_REVIEW
- 8 ecosystem wrappers: `BrazilLangChainPolicyGuard`, `BrazilCrewAIGovernanceGuard`, `BrazilAutoGenGovernedAgent`, `BrazilSemanticKernelPlugin`, `BrazilLlamaIndexWorkflowGuard`, `BrazilHaystackGovernanceComponent`, `BrazilDSPyGovernanceModule`, `BrazilMAFPolicyMiddleware`

136 new tests. Total: **2159 passed**.

---

## [0.41.0] — 2026-04-13

### Added — UAE PDPL + Saudi NDMO AI Governance Framework (`38_uae_saudi_ai_governance.py`)

Four-layer governance filter for UAE Personal Data Protection Law, UAE AI Strategy 2031, Saudi Arabia PDPL, NDMO Data Governance Framework, and GCC cross-border controls; 8 ecosystem wrappers:

- `UAEPDPLFilter` (Federal Decree-Law No. 45/2021) — no legal basis Art. 6 → DENIED; sensitive data (health/financial/biometric/religious) Art. 9 → DENIED; cross-border without DTA Art. 22 → DENIED; automated decision without human review Art. 13 → REQUIRES_HUMAN_REVIEW
- `UAEAIRegFilter` (UAE AI Strategy 2031 + DFSA + FSRA) — high-risk AI without UAE AI Office impact assessment → DENIED; DIFC financial AI without DFSA RPP compliance → DENIED; ADGM financial AI without FSRA AI RMF → DENIED; GenAI without UAE AI Ethics transparency → REQUIRES_HUMAN_REVIEW
- `SaudiNDMOFilter` (Saudi PDPL Royal Decree M/19) — no consent Art. 5 → DENIED; sensitive (health/genetic/biometric/financial/criminal) Art. 23 → DENIED; cross-border without SDAIA authorization Art. 29 → DENIED; not NDMO DGF v2.0 compliant → REQUIRES_HUMAN_REVIEW
- `GCCCrossBorderFilter` — personal data to non-GCC-adequate country → DENIED; financial AI to FATF High-Risk (KP/IR/MM) → DENIED; Saudi citizen training data without SDAIA export approval → DENIED; critical data outside GCC national clouds → REQUIRES_HUMAN_REVIEW
- 8 ecosystem wrappers: `UAELangChainPolicyGuard`, `UAECrewAIGovernanceGuard`, `UAEAutoGenGovernedAgent`, `UAESemanticKernelPlugin`, `UAELlamaIndexWorkflowGuard`, `UAEHaystackGovernanceComponent`, `UAEDSPyGovernanceModule`, `UAEMAFPolicyMiddleware`

160 new tests. Total: **2451 passed**.

---

## [0.40.0] — 2026-04-13

### Added — India DPDP Act 2023 + MeitY AI Governance Framework (`37_india_dpdp_ai_governance.py`)

Four-layer governance filter for India's Digital Personal Data Protection Act 2023, MeitY AI advisory, sectoral AI regulations, and cross-border controls; 8 ecosystem wrappers:

- `IndiaDPDPFilter` (DPDP Act 2023 §§5/6/9/13/16) — no notice → DENIED; no consent → DENIED; sensitive data (financial/health/biometric/children) without explicit consent → DENIED; cross-border to RU/CN/KP/IR non-adequate → DENIED; automated processing without grievance redressal → REQUIRES_HUMAN_REVIEW
- `MeitYAIFilter` (MeitY Draft AI Policy + Advisory 2023/2024) — high-risk AI without impact assessment §4.2 → DENIED; no explainability §3.1 → DENIED; GenAI content without labeling/watermark §2 → DENIED; citizen-affecting AI without human oversight §5.3 → REQUIRES_HUMAN_REVIEW
- `IndiaSectoralAIFilter` (RBI/ICMR/TRAI/IRDAI) — financial AI without RBI/2023-24/73 compliance → DENIED; healthcare AI without ICMR ethics review → DENIED; telecom AI without TRAI consent → DENIED; insurance AI without IRDAI circular → REQUIRES_HUMAN_REVIEW
- `IndiaCrossBorderFilter` (DPDP §16 + MeitY + RBI) — personal data to restricted countries without adequacy → DENIED; critical data to non-empanelled cloud → DENIED; sensitive AI training data export without MeitY clearance → DENIED; payment data without RBI/2021-22/57 compliance → REQUIRES_HUMAN_REVIEW
- 8 ecosystem wrappers: `IndiaLangChainPolicyGuard`, `IndiaCrewAIGovernanceGuard`, `IndiaAutoGenGovernedAgent`, `IndiaSemanticKernelPlugin`, `IndiaLlamaIndexWorkflowGuard`, `IndiaHaystackGovernanceComponent`, `IndiaDSPyGovernanceModule`, `IndiaMAFPolicyMiddleware`

132 new tests. Total: **2291 passed**.

---

## [0.38.0] — 2026-04-13

### Added — South Korea AI Governance Framework (`35_south_korea_ai_governance.py`)

Four-layer governance filter for South Korea PIPA 2023, FSC AI governance, Korea AI Basic Act 2024, and cross-border controls; 8 ecosystem wrappers:

- `KoreaPIPAFilter` — Art. 15 consent → DENIED; Art. 23 sensitive categories (ideology/beliefs/union/political/health/sexual/biometric/criminal/genetic) → DENIED; Art. 28-8 cross-border (adequate: EU/UK/Canada; others PIPC approval required) → DENIED; Art. 37-2 automated decision without right to explanation → REQUIRES_HUMAN_REVIEW
- `KoreaFSCAIFilter` — FSCMA Art. 7 + Robo-Advisor Guidelines unregistered AI advisory → DENIED; CB Act Art. 26 + AI Guidelines 2021 credit scoring without FSC validation → DENIED; IBA Art. 176 + FSC Reg. Art. 7-8 insurance AI without actuarial cert → DENIED; FSCMA Art. 63 unregistered AI trading algorithm → REQUIRES_HUMAN_REVIEW
- `KoreaAIBasicActFilter` — Art. 47 high-impact AI without impact assessment → DENIED; Art. 35 AI without transparency disclosure → DENIED; Art. 36 GenAI without watermark/disclosure → DENIED; Art. 46 critical infrastructure without human oversight → REQUIRES_HUMAN_REVIEW
- `KoreaCrossBorderFilter` — PIPA Art. 28-8 + PIPC restricted jurisdictions (CN/RU/KP) → DENIED; FSC EFTA Art. 21-2 financial AI without safeguards → DENIED; FSC Cloud outside AWS/GCP/Azure Seoul whitelist → DENIED; PIPC biometric/health AI training without notification → REQUIRES_HUMAN_REVIEW
- 8 ecosystem wrappers: KoreaLangChainPolicyGuard, KoreaCrewAIGovernanceGuard, KoreaAutoGenGovernedAgent, KoreaSemanticKernelPlugin, KoreaLlamaIndexWorkflowGuard, KoreaHaystackGovernanceComponent, KoreaDSPyGovernanceModule, KoreaMAFPolicyMiddleware

111 new tests. Total: **2023 passed**.

---

## [0.37.0] — 2026-04-13

### Added — Japan AI Governance Framework (`34_japan_ai_governance.py`)

Four-layer governance filter for Japan APPI 2022, FSA AI governance, METI AI Governance Guidelines, and cross-border controls; 8 ecosystem wrappers:

- `JapanAPPIFilter` — Arts. 15/17 consent → DENIED; Art. 20 specially considered PI (race/creed/social status/medical/criminal/disability) → DENIED; Art. 28 cross-border adequacy (EU/UK adequate; others require individual consent) → DENIED; PPC AI Guidelines §3.2 automated profiling without opt-out → REQUIRES_HUMAN_REVIEW
- `JapanFSAAIFilter` — FIEA Art. 40 suitability → DENIED; FSA Principle 3 credit scoring explainability → DENIED; Insurance Business Act Art. 113 actuarial opinion → DENIED; FSA stress testing → REQUIRES_HUMAN_REVIEW
- `JapanAIGovernanceFilter` — METI Guideline v1.1 §4 self-assessment (10 items) → DENIED; AI Strategy §2.1 + METI §4.8 human oversight → DENIED; METI GenAI §3 eight principles → DENIED; Cabinet Office §3.3 public services → REQUIRES_HUMAN_REVIEW
- `JapanCrossBorderFilter` — APPI Art. 28 + PPC restricted jurisdictions (CN/RU/KP) → DENIED; AML Act + FSA AML/CFT FATF non-compliant → DENIED; FSA Cloud whitelist (aws_tokyo/gcp_tokyo/azure_japan_east) → DENIED; US adequacy pending → REQUIRES_HUMAN_REVIEW
- 8 ecosystem wrappers: JapanLangChainPolicyGuard, JapanCrewAIGovernanceGuard, JapanAutoGenGovernedAgent, JapanSemanticKernelPlugin, JapanLlamaIndexWorkflowGuard, JapanHaystackGovernanceComponent, JapanDSPyGovernanceModule, JapanMAFPolicyMiddleware

123 new tests. Total: **1973 passed**.

---

## [0.36.0] — 2026-04-13

### Added — Singapore AI Governance Framework (`33_singapore_ai_governance.py`)

Four-layer governance filter for Singapore PDPA, MAS FEAT Principles, AI Verify Framework, and cross-border financial/data controls; 8 ecosystem wrappers:

- `SingaporePDPAFilter` — §13 consent obligation → DENIED; §15A sensitive data (NRIC/FIN/health/financial/biometric) without enhanced consent → DENIED; §26 cross-border to non-adequate country → DENIED (approved: AU/CA/DE/JP/NZ/UK/EU); AI Advisory §4.2 automated decision without human review option → REQUIRES_HUMAN_REVIEW
- `MASFEATFilter` — Fairness §2.1 without assessment docs → DENIED; Accountability §4.1 without human accountability + audit trail → DENIED; Transparency §5.2 without explainability docs → DENIED; Ethics §3.3 without robustness testing → REQUIRES_HUMAN_REVIEW
- `AIVerifySingaporeFilter` — §3.1 high-impact AI without self-assessment → DENIED; §4.2 without explainability testing (LIME/SHAP) → DENIED; IMDA GenAI §5.1 without GenAI compliance → DENIED; §4.1 unmitigated bias in protected characteristics → REQUIRES_HUMAN_REVIEW
- `SingaporeCrossBorderFilter` — MAS TRM §4.1 financial AI data without contractual safeguards → DENIED; PDPC TIA for CN/RU/KP → DENIED; MAS Cloud outside AWS/GCP/Azure Singapore whitelist → DENIED; FATF non-compliant jurisdiction → REQUIRES_HUMAN_REVIEW
- 8 ecosystem wrappers: `SingaporeLangChainPolicyGuard`, `SingaporeCrewAIGovernanceGuard`, `SingaporeAutoGenGovernedAgent`, `SingaporeSemanticKernelPlugin`, `SingaporeLlamaIndexWorkflowGuard`, `SingaporeHaystackGovernanceComponent`, `SingaporeDSPyGovernanceModule`, `SingaporeMAFPolicyMiddleware`

112 new tests. Total: **1884 passed**.

---

## [0.35.0] — 2026-04-13

### Added — GDPR AI Accountability Governance Framework (`32_gdpr_ai_accountability.py`)

Four-layer governance filter for GDPR (Regulation 2016/679) automated decision-making, transparency, DPIA, and data minimisation requirements; 8 ecosystem wrappers:

- `GDPRAutomatedDecisionFilter` — Art. 22(1) automated decisions without legal basis → DENIED; Art. 22(3) + Recital 71 right to explanation absent → DENIED; Art. 22(4) + Art. 9 special category automated decisions without explicit consent → DENIED; Art. 21(2) direct marketing profiling without objection mechanism → REQUIRES_HUMAN_REVIEW
- `GDPRTransparencyFilter` — Art. 13(1) privacy notice absent at collection → DENIED; Art. 13(2)(f) + Recital 60 logic disclosure absent → DENIED; Art. 13(1)(f) third-country transfer safeguards absent → DENIED; Art. 13(2)(a) retention period absent → REQUIRES_HUMAN_REVIEW
- `GDPRDPIAFilter` — Art. 35(1) high-risk processing without DPIA → DENIED; Art. 35(3)(c) systematic public area monitoring without DPIA → DENIED; Art. 35(3)(b) large-scale special category processing without DPIA → DENIED; Art. 36(1) unacceptable residual risks without SA consultation → REQUIRES_HUMAN_REVIEW
- `GDPRDataMinimisationFilter` — Art. 5(1)(c) excess data collection → DENIED; Art. 5(1)(b) + Art. 89 purpose incompatibility → DENIED; Art. 25(1) privacy by design absent → DENIED; Art. 5(1)(e) storage limitation exceeded → REQUIRES_HUMAN_REVIEW
- 8 ecosystem wrappers: `GDPRLangChainPolicyGuard`, `GDPRCrewAIGovernanceGuard`, `GDPRAutoGenGovernedAgent`, `GDPRSemanticKernelPlugin`, `GDPRLlamaIndexWorkflowGuard`, `GDPRHaystackGovernanceComponent`, `GDPRDSPyGovernanceModule`, `GDPRMAFPolicyMiddleware`

88 new tests. Total: **1804 passed**.

---

## [0.34.0] — 2026-04-13

### Added — EU AI Act High-Risk Systems Governance Filter (`31_eu_ai_act_high_risk.py`)

Four-layer governance filter for EU AI Act 2024/1689 high-risk AI system requirements:

- `EUAIActHighRiskCategoryFilter` — Art. 5 prohibited practices (social scoring, real-time biometric surveillance) → DENIED; Annex III §1-4 (biometric/infrastructure/education) → Art. 43 conformity assessment DENIED; §5-6 (employment/law enforcement) → Art. 43(1) third-party conformity DENIED; §7-8 (migration/justice) → Art. 27 FRIA DENIED; Art. 49/71 EU database registration → REQUIRES_HUMAN_REVIEW
- `EUAIActTechnicalRequirementsFilter` — Arts. 9-14 risk management/data governance/technical docs/human oversight → DENIED; Art. 15 accuracy and robustness → REQUIRES_HUMAN_REVIEW
- `EUAIActTransparencyFilter` — Art. 50(1) AI interaction disclosure → DENIED; Art. 50(4) deepfake labeling → DENIED; Art. 50(3) emotion recognition disclosure → DENIED; Art. 13 instructions for use → REQUIRES_HUMAN_REVIEW
- `EUAIActCrossBorderFilter` — Art. 2(1)(c) export to CN/RU high-risk AI → DENIED; Art. 53 GPAI technical docs → DENIED; Art. 55 systemic risk adversarial testing → DENIED; Art. 53(1)(c) copyright compliance → REQUIRES_HUMAN_REVIEW; 8 ecosystem wrappers (LangChain/CrewAI/AutoGen/SK/LlamaIndex/Haystack/DSPy/MAF)

92 new tests. Total: **1716 passed**.

---

## [0.33.0] — 2026-04-13

### Added — US State AI Laws Governance Filter (`30_us_state_ai_laws.py`)

Four-layer governance filter for Colorado AI Act, Illinois BIPA AI provisions, and Virginia CDPA AI rules:

- `ColoradoSB205Filter` — Colorado AI Act 2024 (SB 24-205, effective Feb 1 2026): high-risk AI without impact assessment → DENIED (§6-1-1702); automated employment decisions without human oversight → DENIED (§6-1-1306); biometric in AI without written consent → DENIED (§6-1-1704); high-risk AI without bias testing → REQUIRES_HUMAN_REVIEW (§6-1-1703)
- `IllinoisBIPAAIFilter` — BIPA 740 ILCS 14/15: biometric without written consent → DENIED (§15(b)); no retention/destruction schedule → DENIED (§15(a)); AI video interview without 14-day consent → DENIED (Video Interview Act 820 ILCS 42); third-party sharing without consent → DENIED (§15(d))
- `VirginiaAIProvisionsFilter` — Va. Code §59.1-577/578/579/581: child-directed data → DENIED first (§59.1-578(B)); sensitive data opt-in required (§59.1-578(A)); high-risk AI impact assessment (§59.1-581); automated profiling without opt-out → REQUIRES_HUMAN_REVIEW (§59.1-579)
- `USStateAICrossBorderFilter` — IL biometric, CO high-risk AI, CA CPRA biometric → DENIED; VA/TX/CT opt-out → REQUIRES_HUMAN_REVIEW; 8 integration wrappers (LangChain, CrewAI, AutoGen, Semantic Kernel, LlamaIndex, Haystack, DSPy, MAF)

97 new tests. Total: **1624 passed**.

---

## [0.32.0] — 2026-04-13

### Added — GovernancePipeline base classes and public API foundation

- `src/regulated_ai_governance/base.py` — `FilterResult` (canonical dataclass with `is_denied`/`is_approved`/`requires_review` properties), `GovernanceFilter` (runtime-checkable Protocol), `GovernancePipeline` (chains filters, short-circuits on DENIED, optional `stop_on_review`, `filter_batch`/`approved_only` helpers)
- `py.typed` — PEP 561 type marker (confirmed present)
- `__init__.py` — `__version__ = "0.32.0"`, exports `FilterResult`, `GovernanceFilter`, `GovernancePipeline`, `__all__`
- `pyproject.toml` — `[tool.setuptools.package-data]` declares `py.typed`
- `.claude/skills/add-governance-filter.md` — Claude Code skill encoding conventions for adding new governance filter examples

36 new tests. Total: **1527 passed**.

---

## [0.31.0] — 2026-04-13

### Added — Eastern Europe AI Governance (`29_eastern_europe_ai_governance.py`)

Poland, Czech Republic, and Hungary national AI governance implementations:

- `PolandAIFilter` (UODO AI Guidelines 2023 + GDPR Act Dz.U. 2018 poz. 1000) — automated decision for legal/significant effect without human review → REQUIRES_HUMAN_REVIEW (Art. 22); sensitive data without Art. 9 basis → DENIED; high-risk profiling without DPIA → DENIED
- `CzechRepublicAIFilter` (ÚOOÚ AI Guidance 2023 + Act 110/2019 Coll.) — high-risk AI without registration → DENIED; biometric without explicit basis → DENIED; automated without transparency → REQUIRES_HUMAN_REVIEW
- `HungaryAIFilter` (NAIH AI Guidelines 2023 + Privacy Act CXII/2011) — sensitive data without statutory basis → DENIED; fully automated without opt-out → REQUIRES_HUMAN_REVIEW; cross-border to non-adequate country → DENIED
- `EasternEuropeCrossBorderFilter` — intra-EEA (30-jurisdiction) APPROVED; non-EEA with SCC/BCR APPROVED; non-EEA without safeguards DENIED with jurisdiction-specific GDPR citations

87 new tests. Total: **1491 passed**.

---

## [0.30.0] — 2026-04-13

### Added — Nordic/Scandinavia AI Governance (`28_nordic_ai_governance.py`)

Sweden, Denmark, and Finland national AI governance implementations:

- `SwedenAIFilter` (IMY AI Guidelines 2023 + SFS 2018:218) — public authority automated without oversight → DENIED; sensitive data without basis → DENIED; high-risk without transparency → REQUIRES_HUMAN_REVIEW
- `DenmarkAIFilter` (Datatilsynet AI Guidance 2023 + Act No. 502/2018) — high-risk sensitive without DPIA → DENIED; limited/high automated without oversight → REQUIRES_HUMAN_REVIEW; public sector unregistered → REQUIRES_HUMAN_REVIEW
- `FinlandAIFilter` (TSV AI Guidelines 2023 + Data Protection Act 1050/2018) — sensitive data without basis → DENIED; public authority automated without transparency → DENIED; high-risk without DPIA → REQUIRES_HUMAN_REVIEW
- `NordicCrossBorderFilter` — intra-EEA transfers APPROVED; non-EEA with Art. 46 safeguards APPROVED; non-EEA without safeguards DENIED with jurisdiction-specific citations

104 new tests. Total: **1404 passed**.

---


---

## [0.29.0] — 2026-04-13

### Added — ISO 42001:2023 AI Management System (`27_iso42001_compliance.py`)

ISO 42001:2023 AIMS compliance as composable governance filters:

- `ISO42001PolicyFilter` (Clause 5 — Leadership) — production without AI policy → REQUIRES_HUMAN_REVIEW; high-risk without policy → DENIED
- `ISO42001RiskFilter` (Clause 6 — Planning + Annex B) — limited/high-risk without risk assessment → DENIED; high-risk without impact assessment → REQUIRES_HUMAN_REVIEW; unacceptable risk → DENIED
- `ISO42001OperationsFilter` (Clause 8 — Operations) — autonomous AI without human oversight → DENIED; production without data governance → REQUIRES_HUMAN_REVIEW; third-party AI without supplier evaluation → REQUIRES_HUMAN_REVIEW
- `ISO42001PerformanceFilter` (Clause 9 + 10) — limited/high-risk without audit trail → DENIED; production without documented information → REQUIRES_HUMAN_REVIEW; high-risk without incident process → REQUIRES_HUMAN_REVIEW
- `ISO42001ComplianceReport` with `conformity_level`: FULL / PARTIAL / NON_CONFORMING

75 new tests. Total: **1300 passed**.

---


---

## [0.28.0] — 2026-04-13

### Added — Africa AI Governance (`26_africa_ai_governance.py`)

Kenya, Nigeria, and South Africa AI governance as composable filters:

- `KenyaAIFilter` (Kenya DPA 2019 §25/§30/§31 + Kenya National AI Strategy 2023) — significant automated decisions without human review → REQUIRES_HUMAN_REVIEW; sensitive data without explicit consent → DENIED; profiling without notice → DENIED
- `NigeriaAIFilter` (Nigeria NDPA 2023 §25/§34 + NITDA AI Policy §3.2) — high-risk automated processing without DPIA → REQUIRES_HUMAN_REVIEW; sensitive data → DENIED; high-risk AI without NITDA registration → REQUIRES_HUMAN_REVIEW
- `SouthAfricaAIFilter` (South Africa POPIA 2013 §26/§71 + FSCA AI Guidance 2023) — automated decisions without human review → REQUIRES_HUMAN_REVIEW; special information without consent → DENIED (research exemption applies); financial AI without FSCA notification → REQUIRES_HUMAN_REVIEW
- `AfricaCrossBorderFilter` (AU Data Policy Framework 2022) — adequate jurisdictions (KE/NG/ZA/GH/MA/TN/EG); non-adequate without safeguards → DENIED (per source jurisdiction law); safeguards present → APPROVED

72 new tests. Total: **1225 passed**.

---

## [0.27.0] — 2026-04-13

### Added — Middle East (GCC) AI Governance (`25_middle_east_ai_governance.py`)

UAE, Saudi Arabia, and Qatar AI governance as composable filters:

- `UAEAIFilter` (UAE PDPL Federal Decree-Law No. 45/2021 + UAE AI Ethics 2019) — Art. 7 consent required; Art. 10 biometric prohibition; Ethics Principle 3 transparency for automated decisions; Art. 16 DPO requirement for large-scale processing
- `SaudiAIFilter` (Saudi PDPL Royal Decree M/19 + NDMO + SAMA + SFDA) — Art. 4 consent; NDMO data classification; SAMA approval for financial AI; SFDA SaMD approval for medical AI
- `QatarAIFilter` (Qatar PDPA Law No. 13/2016 + Qatar AI Strategy 2030) — Art. 8 consent; automated decision explainability; Art. 9 profiling consent
- `GCCCrossBorderFilter` — GCC adequate states (AE/SA/QA/BH/KW/OM); UAE to non-GCC without consent → DENIED (Art. 26); Saudi to non-GCC → REQUIRES_HUMAN_REVIEW (Art. 29/SDAIA); Qatar to non-GCC without consent → DENIED (Art. 12/MOTC)

65 new tests. Total: **1153 passed**.

---


## [0.26.0] — 2026-04-13

### Added — South Korea AI Governance (`24_south_korea_ai_governance.py`)

Four-layer South Korea AI governance orchestrator covering the full Korean regulatory stack:

- `KoreaAIFrameworkActFilter` (Korea AI Framework Act, Jan 23 2024) — prohibited AI practices (Art. 10 social scoring/subliminal manipulation → DENIED), high-impact AI without transparency (Art. 6 → REQUIRES_HUMAN_REVIEW)
- `KoreaPIPAFilter` (PIPA 2020/2023) — lawful basis (Art. 15), sensitive data consent (Art. 23), automated decision right to contest (Art. 28-2), profiling consent (Art. 28-3), cross-border adequacy (Art. 39-3; adequate: KR/EU/UK/CH/JP/NZ/CA)
- `KoreaSectoralAIFilter` — Credit Information Act Art. 20 (financial credit explainability), employment hiring human review, Korean Medical Devices Act MFDS SaMD approval, physician oversight, public sector impact assessment (Art. 7)
- `KoreaDataGovernanceFilter` — significant/high-impact AI audit trail, automated decision contest mechanism

`KoreaAIGovernanceOrchestrator` + `KoreaAIGovernanceReport` with `overall_decision`/`is_compliant`/`compliance_summary`.

61 new tests. Total: **1088 passed**.

---

## [0.25.0] — 2026-04-13

### Added — India AI Governance (`23_india_ai_governance.py`)

Four-layer India AI governance orchestrator covering the full regulatory stack:

- `DPDPDataProtectionFilter` (DPDP Act 2023 §4/6/9/12/16) — lawful basis, consent validity, children's data/parental consent, data principal access (immediate APPROVED), cross-border to restricted countries (CN/RU/PK → DENIED)
- `MEITYAIAdvisoryFilter` (MEITY AI Advisory March 2024) — synthetic media labelling (REQUIRES_HUMAN_REVIEW), election AI without safeguards (DENIED), generative AI bias/hallucination testing for MEDIUM/HIGH risk (REQUIRES_HUMAN_REVIEW)
- `IndiaITActFilter` (IT Act §43A + IT Rules 2011) — body corporate SPDI without security practices, written consent for sensitive data, third-party disclosure consent
- `IndiaSectoralFilter` — RBI AI Guidance 2024 (banking credit AI → model risk management), IRDAI Guidelines (insurance automated underwriting → human review), CDSCO SaMD Guidance (healthcare clinical AI → CDSCO approval required)

`IndiaAIGovernanceOrchestrator` + `IndiaAIGovernanceReport` with `overall_decision`/`is_compliant`/`compliance_summary`.

44 new tests. Total: **1027 passed**.

---

## [0.24.0] — 2026-04-13

### Added — Japan AI Governance (APPI + METI AI Principles + MHLW Medical AI + Cabinet Office)

**`examples/21_japan_ai_governance.py`** — four-layer Japan AI governance orchestrator covering
the Act on Protection of Personal Information (APPI) 2022 amendments including sensitive
personal information opt-in consent and cross-border transfer controls, METI AI Governance
Guidelines v1.1 (2022) principles for human oversight, fairness, transparency, and
accountability, Ministry of Health Labour and Welfare (MHLW) medical AI guidelines requiring
physician oversight, and Cabinet Office Social Principles of Human-Centric AI (2019) for
public sector deployments.

**New classes:**
- `JapanAIRiskLevel` — HIGH / MEDIUM / LOW
- `JapanAIDecision` — APPROVED / DENIED / REQUIRES_HUMAN_REVIEW / REDACTED
- `JapanSector` — HEALTHCARE / FINANCIAL_SERVICES / PUBLIC_SECTOR / MANUFACTURING / GENERAL
- `JapanAIContext` — frozen dataclass (20 fields): APPI consent/transfer fields, medical AI flags, public sector flags, METI principle compliance fields
- `JapanAIDocument` — frozen dataclass (7 fields): personal information, sensitive PI, medical, government flags
- `JapanAIFilterResult` — filter output with `is_denied` property and regulation citation
- `APPIDataProtectionFilter` — APPI Article 20-2 sensitive PI opt-in, Article 27 third-party provision basis, Article 28 cross-border transfer adequacy, data minimization
- `METIAIPrinciplesFilter` — METI Guidelines v1.1 Principles 2/3/5/6/7: human oversight, fairness testing, explainability, accountability chain, safety assessment
- `MHLWMedicalAIFilter` — physician oversight requirement for clinical AI; audit trail for medical data; medical explainability (applies only when is_medical_ai=True)
- `CabinetOfficeAIStrategyFilter` — Social Principles 3/5/7: human oversight, security/audit trail, fairness for public sector AI
- `JapanAIGovernanceOrchestrator` — runs all four filters
- `JapanAIGovernanceReport` — `overall_decision`, `is_compliant`, `compliance_summary` properties

**Tests:** 34 tests — all passing.

---

## [0.22.0] — 2026-04-13

### Added — Singapore AI Governance (PDPC Model AI Governance Framework + PDPA + MAS FEAT + IMDA Testing)

**`examples/20_singapore_ai_governance.py`** — four-layer Singapore AI governance orchestrator
covering the PDPC Model AI Governance Framework v2 (2020) for responsible AI deployment,
Personal Data Protection Act 2012 (PDPA) consent and cross-border transfer requirements,
Monetary Authority of Singapore FEAT Principles (Fairness, Ethics, Accountability,
Transparency) for financial services AI, and IMDA AI Testing Framework for model
registration and bias validation.

**New classes:**
- `SingaporeAIRiskLevel` — HIGH / MEDIUM / LOW
- `SingaporeAIDecision` — APPROVED / DENIED / REQUIRES_HUMAN_REVIEW / REDACTED
- `SingaporeSector` — FINANCIAL_SERVICES / HEALTHCARE / GOVERNMENT / GENERAL
- `SingaporeAIContext` — frozen dataclass (19 fields): PDPC/PDPA/MAS/IMDA compliance state, sector, automated decision flags, cross-border transfer, DPO presence
- `SingaporeAIDocument` — frozen dataclass (7 fields): personal data, financial, health, government flags, human decision requirement
- `SingaporeAIFilterResult` — filter output with `is_denied` property and regulation citation
- `PDPCModelAIGovernanceFilter` — PDPC Framework v2 Section 2.3/2.4/2.5: human oversight, explainability, audit trail, AI impact assessment
- `PDPADataProtectionFilter` — PDPA Section 13 consent, Section 26 cross-border transfer adequacy, DPO requirements
- `MASFEATFilter` — MAS FEAT Principles F.1 (bias testing), T.1 (transparency/explainability), A.2 (accountability/approval) for financial institutions
- `IMDATestingFilter` — IMDA model registration for high-risk AI, bias testing, human decision pathway validation
- `SingaporeAIGovernanceOrchestrator` — runs all four filters
- `SingaporeAIGovernanceReport` — `overall_decision`, `is_compliant`, `compliance_summary` properties

**Tests:** 32 tests — all passing.

---

## [0.21.0] — 2026-04-13

### Added — Australian AI Governance (AI Ethics Framework + Privacy Act APPs + DTA ADM + AHRC Guidelines)

**`examples/19_australia_ai_governance.py`** — four-layer Australian AI governance orchestrator
covering the Australian AI Ethics Framework (DIIS 8 principles), Privacy Act 1988 Australian
Privacy Principles (APPs), Digital Transformation Agency (DTA) Automated Decision-Making
(ADM) Framework for Commonwealth government agencies, and Australian Human Rights Commission
(AHRC) AI and Human Rights guidelines.

**New classes:**
- `AustralianAIRiskLevel` — HIGH_RISK / MEDIUM_RISK / LOW_RISK / EXEMPT
- `AustralianAIDecision` — APPROVED / APPROVED_WITH_CONDITIONS / DENIED
- `AustralianSector` — GOVERNMENT / PRIVATE_SECTOR / HEALTH / FINANCIAL_SERVICES / EDUCATION
- `AustraliaAIContext` (frozen) — 20-field context: system identity, risk level, sector,
  AI Ethics Framework fields (7 principles: wellbeing, human-centred, privacy, reliability,
  transparency, contestability, accountability), Privacy Act APPs fields (APP 1/3/6/11),
  DTA ADM fields (human review right, explanation obligation, record-keeping — government only),
  AHRC fields (non-discrimination assessment, accessible design)
- `AustraliaAIGovernanceResult` — per-layer result with is_denied / has_conditions properties
- `AustralianAIEthicsFilter` — DIIS 8 principles: Principles 1–7 individually enforced;
  EXEMPT systems approved with monitoring note; Principle 8 (Fairness) in conditions
- `PrivacyActAPPsFilter` — Privacy Act 1988: APP 1 (transparency), APP 3 (collection),
  APP 6 (use/disclosure), APP 11 (security); NDB scheme and APP 12/13 rights in conditions
- `DTAADMFilter` — DTA ADM Framework: applies to GOVERNMENT sector only; human review right,
  explanation obligation, FOI-compatible record-keeping; non-government → pass with note
- `AHRCAIGuidelinesFilter` — AHRC guidelines: non-discrimination and equality assessment;
  accessibility (Disability Discrimination Act 1992) for medium/high-risk only; First Nations
  consultation referenced in conditions
- `AustraliaAIGovernanceOrchestrator` — sequential four-layer evaluation
- `AustraliaAIGovernanceReport` — `summary()` with system metadata, sector, and per-layer results

**Tests:** 32 tests in `tests/test_australia_ai_governance.py`

---

## [0.20.0] — 2026-04-13

### Added — Canadian AI Governance (AIDA Bill C-27 + CPPA + OPC AI Guidelines + Québec Law 25)

**`examples/18_canada_ai_governance.py`** — four-layer Canadian AI governance orchestrator
for AI systems deployed in Canada, enforcing Bill C-27 Artificial Intelligence and Data Act
(AIDA) high-impact system requirements, Consumer Privacy Protection Act (CPPA, replacing
PIPEDA) data governance obligations, OPC AI Guidelines 2023 cross-cutting principles, and
Québec Law 25 (Act 25) algorithmic transparency and privacy impact assessment requirements
(in force September 2023).

**New classes:**
- `CanadianAIRiskLevel` — HIGH_IMPACT / MEDIUM_IMPACT / LOW_IMPACT / EXEMPT
- `CanadianAIDecision` — APPROVED / APPROVED_WITH_CONDITIONS / DENIED
- `CanadaAIContext` (frozen) — 18-field context: system identity, risk level, deploying
  province (QC triggers Law 25), AIDA fields (is_high_impact_system,
  impact_assessment_completed, transparency_notice_provided, ministerial_order_compliant),
  CPPA fields (meaningful_consent_obtained, purpose_limitation_documented,
  data_minimization_applied, cross_border_transfer_safeguards), OPC fields
  (human_oversight_available, accuracy_measures_in_place, accountability_framework_exists),
  Québec Law 25 fields (privacy_impact_assessment_done, algorithmic_transparency_published,
  data_governance_officer_designated)
- `CanadaAIGovernanceResult` — per-layer result with is_denied / has_conditions properties
- `AIDAComplianceFilter` — Bill C-27 AIDA s.6/9/10/11/35: HIGH_IMPACT system impact
  assessment, transparency notice, ministerial order compliance; EXEMPT and LOW_IMPACT paths
- `CPPADataGovernanceFilter` — CPPA s.12/13/15/24: meaningful consent, purpose limitation,
  data minimization, cross-border transfer safeguards; s.62/63 portability conditions
- `OPCGuidelinesFilter` — OPC AI Guidelines 2023 (1–5): consent, human oversight, accuracy,
  accountability; conditions reference annual privacy audit
- `QuebecLaw25Filter` — Act 25 s.3.1/12/63.3: PIA before deployment, algorithmic
  transparency publication, CPO designation; non-QC provinces approved with monitoring note
- `CanadaAIGovernanceOrchestrator` — sequential four-layer evaluation
- `CanadaAIGovernanceReport` — `summary()` with system metadata, province, and per-layer results

**Tests:** 34 tests in `tests/test_canada_ai_governance.py`

---

## [0.19.0] — 2026-04-13

### Added — UK AI Governance (UK GDPR Article 22 + ICO AI Auditing + Equality Act 2010 + DSIT Safety Principles)

**`examples/17_uk_ai_governance.py`** — four-layer UK AI governance orchestrator for AI
systems deployed in the United Kingdom, enforcing UK GDPR Article 22 Automated Decision-Making
safeguards (lawful basis, human review, opt-out rights, special category consent), ICO AI
Auditing Framework 2022 requirements (bias testing, explainability, accuracy validation),
Equality Act 2010 protections (indirect discrimination assessment, reasonable adjustments,
Public Sector Equality Duty for s.149), and DSIT AI White Paper 2023 cross-sector safety
principles (Safety, Security, Accountability, Transparency, Contestability).

**New classes:**
- `UKAIRiskTier` — HIGH_RISK / MEDIUM_RISK / LOW_RISK
- `UKAIDecision` — APPROVED / APPROVED_WITH_CONDITIONS / DENIED
- `UKAIContext` (frozen) — 23-field context: system identity, risk tier, deploying sector,
  UK GDPR ADM fields (is_solely_automated, decision_has_legal_effect,
  processes_sensitive_categories, lawful_basis_documented, explicit_consent_obtained,
  human_review_available, opt_out_mechanism_provided), ICO audit fields
  (bias_testing_completed, explainability_mechanism_in_place, accuracy_validated),
  Equality Act fields (disparate_impact_assessment_done, reasonable_adjustments_supported,
  public_sector_equality_duty, equality_impact_documented), DSIT fields
  (safety_testing_completed, adversarial_testing_done, responsible_officer_designated,
  stakeholder_disclosure_made, contestability_mechanism_provided)
- `UKAIGovernanceResult` — per-layer result with decision=APPROVED default, findings list,
  conditions list; `is_denied` / `has_conditions` properties
- `UKGDPRAutomatedDecisionFilter` — Article 22 ADM: non-automated or non-legal-effect →
  APPROVED_WITH_CONDITIONS; solely-automated + legal-effect: checks lawful_basis,
  human_review, opt_out, sensitive_category consent; violations → DENIED
- `ICOAIAuditingFilter` — ICO AI Auditing Framework: checks bias_testing,
  explainability_mechanism, accuracy_validated; any missing → DENIED with ICO reference
- `UKEqualityActFilter` — Equality Act 2010: s.19 disparate impact assessment required;
  s.20/21 reasonable adjustments required; s.149 PSED equality impact assessment required
  for public sector only (private sector exempt)
- `DSITAISafetyPrinciplesFilter` — DSIT White Paper 2023 five principles: safety testing
  (Safety), adversarial testing (Security), responsible officer (Accountability),
  stakeholder disclosure (Transparency), contestability mechanism (Contestability)
- `UKAIGovernanceOrchestrator` — sequential four-layer evaluation; any DENIED → DENIED;
  all pass with conditions → APPROVED_WITH_CONDITIONS
- `UKAIGovernanceReport` — `summary()` returns dict with system metadata, final_decision,
  and per-layer results list

**Tests:** 32 tests in `tests/test_uk_ai_governance.py`

---

## [0.18.0] — 2026-04-13

### Added — EU AI Act Governance (Articles 5–7, 9–10, 13–14, 43–49, 61–62, 73)

**`examples/16_eu_ai_act_governance.py`** — four-layer governance orchestrator for AI systems
subject to the EU AI Act (Regulation (EU) 2024/1689), enforcing Risk Classification and
Prohibited Practices (Articles 5–7, Annex III), Conformity Assessment and CE Marking
(Articles 9, 43–49), Data Governance and Bias Examination (Article 10), and Transparency,
Human Oversight, and Post-Market Monitoring (Articles 13–14, 26, 61–62, 73).

**New classes:**
- `EUAIActRiskLevel` — PROHIBITED / HIGH_RISK / LIMITED_TRANSPARENCY / MINIMAL_RISK
- `AnnexIIICategory` — 8 high-risk categories: BIOMETRIC_IDENTIFICATION,
  CRITICAL_INFRASTRUCTURE, EDUCATION_VOCATIONAL, EMPLOYMENT_WORKERS, ESSENTIAL_SERVICES,
  LAW_ENFORCEMENT, MIGRATION_ASYLUM, JUSTICE_DEMOCRACY
- `EUConformityAssessmentRoute` — INTERNAL_CONTROL / THIRD_PARTY_NOTIFIED / NOT_REQUIRED
- `EUGovernanceDecision` — APPROVED / APPROVED_WITH_CONDITIONS / DENIED
- `EUAIActContext` (frozen) — 22-field governance review context covering risk level,
  Annex III category, conformity assessment route, RMS establishment, residual risk
  acceptability, post-market plan, data quality, bias examination, conformity assessment
  completion, CE marking, instructions for use, disclosure obligations, human oversight
  measures, override capability, deployer logs, and incident reporting
- `EUGovernanceResult` — per-layer result with `is_denied` / `has_conditions` properties
- `EURiskClassificationFilter` — Layer 1: unconditional DENIED for Article 5 prohibited
  practices; DENIED for HIGH_RISK without Annex III category; conditions for LIMITED_TRANSPARENCY
  disclosure; conditions for MINIMAL_RISK voluntary code adherence
- `EUConformityAssessmentFilter` — Layer 2: non-HIGH_RISK passes; HIGH_RISK checks RMS
  (Article 9), residual risk acceptance (Article 9(4)), post-market plan (Article 72),
  conformity assessment completion (Article 43), and CE marking (Article 49)
- `EUDataGovernanceFilter` — Layer 3: HIGH_RISK requires training data quality documentation
  (Article 10(2)), bias examination for protected characteristics (Article 10(5)), and active
  data monitoring; non-HIGH_RISK receives best-practice condition
- `EUTransparencyHumanOversightFilter` — Layer 4: MINIMAL_RISK early return; all non-minimal
  check instructions for use (Article 13); HIGH_RISK additionally checks human oversight
  measures (Article 14), override capability (Article 14(4)(d)), deployer logs (Article 26(6)),
  and serious incident reporting (Article 73)
- `EUAIActGovernanceOrchestrator` — four-layer orchestrator; any DENIED → DENIED; no DENIED
  + any CONDITIONS → APPROVED_WITH_CONDITIONS; all APPROVED → APPROVED
- `EUAIActGovernanceReport` — aggregated report with `summary()` method returning structured dict

**Test coverage:** 41 tests across all four layers and orchestrator, including the critical
Article 73 incident-reporting boundary: not required for LIMITED_TRANSPARENCY systems.

---

## [0.17.0] — 2026-04-13

### Added — Public Sector AI Governance (OMB M-24-10 + EO 14110 + NIST AI RMF + Section 508)

**`examples/15_public_sector_ai_governance.py`** — four-layer governance orchestrator for AI
systems deployed by or on behalf of US federal agencies, enforcing OMB M-24-10 (March 2024)
agency AI governance obligations, Executive Order 14110 (October 2023) safety and security
requirements, NIST AI Risk Management Framework AI 100-1 (2023) four-function maturity
requirements, and Section 508 / ADA accessibility and plain-language explanation obligations.

**New classes:**
- `FederalAIUseCase` — 10 use cases from BENEFITS_DETERMINATION (rights-impacting) through
  DOCUMENT_CLASSIFICATION (minimum-impact)
- `AIImpactLevel` — RIGHTS_IMPACTING / SAFETY_IMPACTING / LOW_IMPACT / MINIMUM_IMPACT
  per OMB M-24-10 classification
- `EO14110RiskTier` — DUAL_USE_FOUNDATION / SAFETY_CRITICAL / HIGH_RISK / STANDARD
- `NISTRMFLevel` — FULL / PARTIAL / MINIMAL / NONE maturity levels for AI RMF implementation
- `PublicSectorAIContext` (frozen) — 21-field governance review context covering all four
  framework dimensions
- `PublicSectorGovernanceResult` (dataclass) — per-layer result with default APPROVED
  decision, findings list, and conditions list
- `OMBM2410Filter` — Layer 1: CAIO + inventory for all non-minimum-impact AI; human review
  + appeal for rights-impacting; safety testing + incident reporting for safety-impacting;
  minimum-impact: inventory only
- `EO14110Filter` — Layer 2: red-team + TEVV for DUAL_USE_FOUNDATION; TEVV + safety testing
  for SAFETY_CRITICAL; safety testing for HIGH_RISK (with quarterly review condition);
  STANDARD: documentation condition only
- `NISTAIRMFFilter` — Layer 3: FULL → annual review condition; PARTIAL → conditions with
  missing function list; MINIMAL/NONE → denied for non-minimum-impact; minimum-impact accepts
  MINIMAL or higher
- `Section508Filter` — Layer 4: minimum-impact → employee accessibility condition; public-
  facing → 508 compliance required; rights/safety/citizen-services → plain-language
  explanations required
- `PublicSectorGovernanceReport` — aggregated report with summary() dict method
- `PublicSectorGovernanceOrchestrator` — four-layer evaluation; any DENIED → final DENIED;
  all layers evaluated regardless of earlier failures

**New tests:** 44 tests across `tests/test_public_sector_ai_governance.py`

---

## [0.16.0] — 2026-04-13

### Added — Insurance AI Governance (NAIC 2023 + FCRA + NY DFS + ECOA Disparate Impact)

**`examples/14_insurance_ai_governance.py`** — four-layer governance framework for AI/ML models
used in insurance underwriting, claims adjudication, and credit-based insurance scoring, enforcing
NAIC Model AI Governance Bulletin 2023 (documentation/validation/monitoring/explainability by risk
level), FCRA 15 U.S.C. §1681m adverse action notice requirements for credit-based insurance scores
(specific principal reasons, not generic "AI decision"), NY DFS Circular Letter 2019-1 ECDIS source
inventory and proxy discrimination validation for NY operations, and ECOA Regulation B 4/5 rule
disparate impact analysis with insufficient-data blocking.

**New classes:**
- `InsuranceAIUseCase` — UNDERWRITING_DECISION, CLAIMS_ADJUDICATION, CREDIT_SCORED_PRICING,
  FRAUD_DETECTION, MARKETING_SEGMENTATION, OPERATIONAL_ANALYTICS
- `InsuranceModelRiskLevel` — HIGH / MEDIUM / LOW (NAIC Bulletin 2023 classification)
- `FCRAAdverseActionStatus` — REQUIRED / NOT_REQUIRED / USES_PROHIBITED_FACTOR
- `DisparateImpactStatus` — PASS / FAIL / INSUFFICIENT_DATA
- `InsuranceGovernanceDecision` — APPROVED / APPROVED_WITH_CONDITIONS / DENIED
- `InsuranceModelContext` (frozen dataclass) — model_id, risk_level, use_case, intended_states,
  is_model_documented, is_model_validated, is_monitoring_active, is_explainability_available,
  uses_consumer_report, uses_credit_based_insurance_score, adverse_action_reasons_specific,
  uses_prohibited_factor, ecdis_sources_documented, non_discrimination_validated,
  disparate_impact_ratio, protected_class_sample_size, min_sample_size_for_di_test
- `InsuranceGovernanceResult` (dataclass) — layer, decision, findings, conditions; `is_denied` and
  `has_conditions` properties
- `NAICFilter` — Layer 1: documentation required all risk levels; HIGH/MEDIUM require independent
  validation + monitoring + explainability; HIGH adds annual review condition
- `FCRAFilter` — Layer 2: prohibited factor check (blocks regardless of other compliance);
  CBIS/consumer report in adverse action use cases requires specific reasons and explainability;
  APPROVED_WITH_CONDITIONS with notice requirement when compliant
- `NYDFSFilter` — Layer 3: NY-only ("NY" not in intended_states → pass-through APPROVED);
  requires ECDIS source inventory and proxy-discrimination validation
- `ECOADisparateImpactFilter` — Layer 4: 4/5 rule (ratio < 0.80 → DENIED); insufficient sample
  size blocks deployment; None ratio with sufficient sample → DENIED; non-adverse-action use
  cases pass through
- `InsuranceGovernanceReport` (dataclass) — model_id, final_decision, layer_results list,
  `summary()` dict
- `InsuranceGovernanceOrchestrator` — NAIC → FCRA → NY DFS → ECOA; all layers evaluated
  regardless of earlier failures; any DENIED → DENIED; else conditions → APPROVED_WITH_CONDITIONS

**Tests:** 45 new tests in `tests/test_insurance_ai_governance.py`

---

## [0.15.0] — 2026-04-13

### Added — Financial Model Risk Governance (FRB SR 11-7 + Basel III/IV + EU DORA + OCC 2011-12)

**`examples/13_financial_ai_governance.py`** — four-layer governance framework for AI/ML models
used in financial risk management contexts (credit risk, market risk, AML/BSA, capital calculation),
enforcing FRB SR 11-7 Model Risk Management guidance (April 2011), Basel III/IV (BCBS 239 Principles
+ CRR III/FRTB IMA requirements), EU DORA (Regulation 2022/2554, effective January 2025), and
OCC Bulletin 2011-12/2023-17 Third-Party Risk Management independently and simultaneously.

New classes (self-contained in the example):
- `ModelTier` — TIER_1 (capital/trading/AML; highest scrutiny), TIER_2 (credit scoring/pricing),
  TIER_3 (operational/analytical; lowest scrutiny)
- `ModelApprovalStatus` — APPROVED, CONDITIONAL_APPROVAL, PENDING_REVIEW, REJECTED, NOT_REQUIRED
- `DORAClassification` — CRITICAL_ICT (full DORA requirements), IMPORTANT_ICT (lighter oversight),
  NON_CRITICAL (Chapter II basic requirements only)
- `ThirdPartyRiskLevel` — CRITICAL (full DD + audit rights + annual reassessment), HIGH (enhanced DD),
  MODERATE (standard DD), LOW (simplified)
- `FinancialGovernanceDecision` — APPROVED, APPROVED_WITH_CONDITIONS, DENIED
- `FinancialModelContext` — frozen dataclass: model_id, model_name, tier, is_validated_independently,
  validation_findings_resolved, ongoing_monitoring_active, last_performance_review_days_ago,
  model_approval_status, is_capital_model, bcbs239_lineage_verified, frtb_backtesting_passed,
  dora_classification, dora_resilience_documented, dora_incident_reporting_active, is_third_party,
  third_party_risk_level, third_party_due_diligence_complete, third_party_contract_has_audit_rights,
  intended_jurisdiction (tuple), model_inventory_registered
- `FinancialFilterResult` — layer, decision, violations, conditions, notes; `is_denied` property
- `SR117Filter` — Layer 1: `_MAX_REVIEW_AGE = {TIER_1: 365, TIER_2: 730, TIER_3: 1095}`; Tier 1/2:
  independent validation required (developer ≠ validator), validation findings must be resolved,
  ongoing monitoring required; all tiers: inventory registration + review age check; Tier 3 note
  (recommended not required); Tier 1/2 approved with quarterly/semi-annual monitoring conditions
- `Basel3Filter` — Layer 2: non-capital model → APPROVED pass-through; capital model: supervisor
  approval required (CRR III Art. 143); BCBS 239 data lineage verification required; Tier 1 capital
  model: FRTB IMA backtesting required (Basel IV §325bc); CONDITIONAL_APPROVAL → condition note
- `DORAFilter` — Layer 3: non-EU jurisdiction → APPROVED pass-through; NON_CRITICAL → basic requirements;
  CRITICAL/IMPORTANT: resilience documentation (Art. 11) + incident reporting (Art. 19) required;
  CRITICAL third-party without Art. 28 contract → DENIED; CRITICAL approved → TLPT condition (Art. 26)
- `OCC2011Filter` — Layer 4: non-third-party → APPROVED pass-through; `_DD_REQUIRED_LEVELS` =
  {CRITICAL, HIGH, MODERATE}; `_AUDIT_RIGHTS_REQUIRED_LEVELS` = {CRITICAL, HIGH}; CRITICAL/HIGH
  approved → annual reassessment condition
- `FinancialGovernanceResult` — model_id, model_name, final_decision, layer_results, all_violations,
  all_conditions, all_notes, review_id (UUID); `summary()` → formatted string
- `FinancialModelGovernanceOrchestrator` — four-layer orchestrator (SR 11-7 → Basel → DORA → OCC);
  any DENIED → overall DENIED; mix with APPROVED_WITH_CONDITIONS → overall APPROVED_WITH_CONDITIONS

Four demo scenarios: (A) Tier 1 IRB credit model fully compliant → APPROVED_WITH_CONDITIONS;
(B) Tier 1 VaR trading model with unresolved findings → DENIED (SR 11-7); (C) third-party AML
screening AI with DORA Critical ICT and no resilience docs → DENIED (DORA); (D) Tier 3 internal
operational model → APPROVED.

**Tests:** `tests/test_financial_ai_governance.py` — 54 tests covering all four governance layers,
all tier combinations, jurisdiction scoping, third-party risk levels, and orchestrator decision
aggregation. Full suite: 690 passed.

---

## [0.14.0] — 2026-04-13

### Added — Medical Device AI Governance (FDA SaMD + IEC 62304 + ISO 14971 + EU MDR/MDCG 2021-1)

**`examples/12_medtech_ai_governance.py`** — four-layer governance framework for AI systems
embedded in or used alongside medical devices, enforcing FDA Software as a Medical Device
guidance (2019) + 21 CFR Part 820, IEC 62304:2006+AMD1:2015 software lifecycle requirements,
ISO 14971:2019 risk management, and EU MDR 2017/745 + MDCG 2021-1 AI/ML guidance.

New classes (self-contained in the example):
- `IEC62304SafetyClass` — CLASS_A (no injury possible), CLASS_B (non-serious injury possible),
  CLASS_C (death or serious injury possible); drives required lifecycle rigor
- `FDASaMDClass` — CLASS_I (general controls), CLASS_II (510(k) + special controls),
  CLASS_III (PMA required)
- `FDAClearancePathway` — EXEMPT, K510_CLEARED, PMA_APPROVED, DE_NOVO, NOT_CLEARED
- `EUMDRClass` — CLASS_I (self-certification), CLASS_IIA (NB QMS), CLASS_IIB (NB technical file),
  CLASS_III (NB + clinical evaluation)
- `ISO14971RiskLevel` — ACCEPTABLE (deploy), ALARP (deploy with PMS conditions), UNACCEPTABLE (block)
- `SaMDChangeType` — PERFORMANCE_IMPROVEMENT (within PCCP), INTENDED_USE_CHANGE (new 510(k)),
  OUTPUT_TYPE_CHANGE (new 510(k)), MINOR_BUG_FIX (no submission required)
- `DeploymentDecision` — APPROVED, APPROVED_WITH_CONDITIONS, DENIED
- `MedicalAIRequestContext` — frozen dataclass: system_id, system_name, safety class, FDA class,
  clearance pathway, EU MDR class, residual risk level, intended use, has_notified_body_certificate,
  has_pccp, lifecycle_documentation_complete, formal_verification_complete,
  risk_management_file_complete, clinical_validation_study_complete, change_type, intended_markets
- `FilterResult` — single-layer result: layer name, decision, violations, conditions, notes;
  `is_denied` property
- `IEC62304SafetyFilter` — Layer 1: Class A → lightweight lifecycle permitted (no block);
  Class B → lifecycle docs required; Class C → lifecycle docs + formal verification required
  (IEC 62304 §5.5.3); conditions for change management on Class B/C deployments
- `ISO14971RiskFilter` — Layer 2: UNACCEPTABLE residual risk → DENY (§8 risk controls insufficient);
  incomplete risk management file → DENY (§9); ALARP → APPROVED_WITH_CONDITIONS with PMS note
  (§10); ACCEPTABLE → APPROVED; all paths check risk_management_file_complete
- `FDASaMDFilter` — Layer 3 (US market only): Class I exempt → APPROVED_WITH_CONDITIONS (general
  controls); Class II → K510_CLEARED or DE_NOVO required + clinical study complete; no-PCCP →
  condition added (PCCP required for adaptive algorithms per FDA AI/ML Action Plan 2021);
  INTENDED_USE_CHANGE/OUTPUT_TYPE_CHANGE → new 510(k) required even with current clearance;
  Class III → PMA_APPROVED required; non-US markets → pass-through
- `MDCGEUFilter` — Layer 4 (EU market only): Class I → self-certification + MDCG 2021-1 IFU
  transparency; Class IIa → Notified Body required; Class IIb/III → NB + clinical validation;
  Class III → formal verification + EU AI Act Annex I §5 high-risk note; EU AI Act registration
  required for Class III; PMS/PSUR conditions for Class IIa+; non-EU markets → pass-through
- `MedicalDeviceGovernanceResult` — aggregated result: final_decision, layer_results list,
  all_violations, all_conditions, all_notes; `summary()` method for human-readable report
- `MedicalDeviceAIOrchestrator` — four-layer orchestrator; any DENIED layer → overall DENIED;
  any APPROVED_WITH_CONDITIONS → overall APPROVED_WITH_CONDITIONS; violations and conditions
  aggregated across all layers

4 end-to-end scenarios: (A) Class IIb diagnostic imaging assistant (ALARP → approved with PCCP/PMS
conditions), (B) Class I administrative scheduling optimizer (exempt, fully approved), (C) Class III
autonomous chemotherapy dosing with unacceptable residual risk and no PMA (denied by ISO 14971 + FDA),
(D) Class II/IIa sepsis monitoring AI with valid NB cert but incomplete clinical study (denied by FDA).

Tests: 43 new tests in `tests/test_medtech_ai_governance.py` — TestIEC62304SafetyFilter (9),
TestISO14971RiskFilter (7), TestFDASaMDFilter (9), TestMDCGEUFilter (7),
TestMedicalDeviceAIOrchestrator (7), TestScenarios (4)

---

## [0.13.0] — 2026-04-13

### Added — Automotive / Transportation AI Governance (UNECE WP.29 R155/R156 + ISO 26262 + NHTSA AV)

**`examples/11_automotive_ai_governance.py`** — layered governance framework for AI deployed in
automotive and mobility systems, covering three regulatory pillars: ISO 26262 Functional Safety
(ASIL classification), UNECE WP.29 Regulations R155 (cybersecurity management) and R156 (software
update management), and NHTSA AV safety guidance.

New classes (self-contained in the example):
- `ASILLevel` — QM, ASIL_A, ASIL_B, ASIL_C, ASIL_D (ISO 26262-1:2018 §3.6)
- `SAELevel` — L0 through L5 (SAE J3016 automation taxonomy)
- `AISystemFunction` — 14 automotive AI functions including EMERGENCY_BRAKING (ASIL D),
  STEERING_CONTROL (ASIL D), PATH_PLANNING (ASIL C), LANE_KEEP_ASSIST (ASIL B),
  OTA_UPDATE_EXECUTION (ASIL D per ISO 26262-8 §7), INFOTAINMENT (QM)
- `GovernanceOutcome` — ALLOW, ALLOW_WITH_CONDITIONS, ESCALATE_HUMAN, DENY
- `SafetyClassifier` — ISO 26262 ASIL assignment table; `verify_requirements_met()` checks that
  all ASIL-required verification activities (unit_testing, code_review, fmea_complete, hara_complete,
  independent_safety_assessment, safety_case_documented, formal_verification,
  safety_element_out_of_context) have been completed
- `CybersecurityContext` — frozen dataclass: csms_certified, csms_certificate_id, threat_assessment_current,
  known_vulnerabilities_mitigated, intrusion_detection_active, incident_response_tested, security_logging_enabled
- `R155CybersecFilter` — UNECE WP.29 R155 CSMS compliance; missing CSMS cert (§7.3.1) or
  unmitigated vulnerabilities (§7.3.3) → DENY; missing IDS (§7.3.5) or logging (§7.3.7) →
  ALLOW_WITH_CONDITIONS
- `SoftwareUpdateContext` — frozen dataclass: sums_documented, update_cryptographically_signed,
  rollback_capability_present, over_the_air, driver_consent_obtained, installation_state_verified,
  asil_change_requires_reapproval
- `R156SUMSFilter` — UNECE WP.29 R156 SUMS compliance; unsigned OTA (§7.2.2) or no rollback (§7.2.4) →
  DENY; ASIL D + any violation → DENY; OTA without consent (§7.2.6) → ALLOW_WITH_CONDITIONS for lower ASILs
- `NHTSAAVContext` — frozen dataclass: sae_level, odd_documented, safety_performance_tested,
  cybersecurity_compliance, crash_avoidance_validated, sgo_reporting_enabled,
  fallback_minimal_risk_condition, human_machine_interface_tested, data_recording_capability
- `NHTSAAVFilter` — NHTSA AV Safety Principles and SGO 2021-01; missing ODD or safety testing →
  DENY; L3+ without MRC → DENY; L2+ without SGO reporting → ALLOW_WITH_CONDITIONS
- `AutomotiveGovernanceAuditRecord` — OEM-grade audit: all per-layer outcomes, ASIL level,
  missing activities, final_outcome, denial_reasons, conditions
- `AutomotiveAIOrchestrator` — orchestrates all four checks; DENY from any layer blocks deployment;
  conditions surfaced in audit even when final outcome is ALLOW

Four scenarios: ADAS lane-keep (ASIL B fully compliant → ALLOW), L3 conditional automation
(no CSMS → DENY), OTA update to ASIL D (unsigned + no rollback → DENY), L4 robotaxi
(SGO reporting not wired → ALLOW_WITH_CONDITIONS).

**Test coverage:** 36 tests (`tests/test_automotive_ai_governance.py`)

---

## [0.12.0] — 2026-04-13

### Added — EU AI Act Standalone Governance Example (Regulation 2024/1689)

**`examples/10_eu_ai_act_governance.py`** — standalone EU AI Act governance framework
implementing the full risk-based approach: prohibited practices (Article 5), high-risk
classification (Article 6 / Annex III), transparency obligations (Article 13), human
oversight (Article 14), accuracy/robustness (Article 15), and GPAI model obligations
(Articles 51–55).

New classes (self-contained in the example):
- `AIRiskLevel` — UNACCEPTABLE_RISK (Article 5 prohibited), HIGH_RISK (Annex III),
  LIMITED_RISK (Article 50 transparency), MINIMAL_RISK (voluntary code only)
- `AnnexIIICategory` — 8 high-risk domains: BIOMETRIC_ID, CRITICAL_INFRASTRUCTURE,
  EDUCATION, EMPLOYMENT, ESSENTIAL_SERVICES, LAW_ENFORCEMENT, MIGRATION_BORDER, JUSTICE
- `ProhibitedAIType` — 7 Article 5(1) prohibited practices: real-time biometric ID
  in public spaces, social scoring, subliminal manipulation, vulnerability exploitation,
  predictive policing of individuals, emotion recognition in workplace/schools,
  untargeted facial image scraping
- `GovernanceOutcome` — ALLOW, ALLOW_WITH_CONDITIONS, ESCALATE_HUMAN, DENY
- `EUAIActRequestContext` — governance evaluation boundary: annex_iii_category,
  prohibited_ai_type, is_gpai, gpai_flops_training, transparency/oversight/accuracy/
  robustness flags, model_card_published, adversarial_testing_completed,
  incident_reporting_capability, conformity_assessment_done, public authority/space flags
- `Article5ProhibitionGuard` — absolute prohibition guard; Article 5 denials have no
  mitigation path regardless of safeguards or oversight measures in place
- `Article6ClassificationGuard` — Annex III classification + Article 43 conformity
  assessment verification; covers all 8 Annex III domains
- `Article13TransparencyGuard` — high-risk AI systems must have complete capability
  documentation, accuracy ranges, intended purpose, and oversight specifications
- `Article14OversightGuard` — high-risk AI systems must have meaningful review
  capability, override mechanism, and active monitoring duty
- `Article15RobustnessGuard` — accuracy validation (Art. 15(1)) and resilience
  against errors, faults, and adversarial inputs (Art. 15(2))
- `GPAIGuard` — Articles 51–55: model card required for all GPAI (Art. 53(1)(d));
  systemic risk threshold 10^25 FLOPs (Art. 51) triggers adversarial testing
  (Art. 55(1)(a)) and incident reporting capability (Art. 55(1)(c))
- `EUAIActGovernanceOrchestrator` — applies all 6 guards; outcome priority:
  DENY > ESCALATE_HUMAN > ALLOW_WITH_CONDITIONS > ALLOW; notified body required
  for biometric ID, law enforcement, migration/border, and justice categories
- `EUAIActAuditRecord` — conformity assessment required flag, notified body required
  flag, applicable articles list, all violations, risk level, GPAI systemic risk flag

Key design decisions:
- **Article 5 prohibitions are absolute:** no safeguard, transparency measure, or
  oversight mechanism makes a prohibited AI practice lawful — DENY with no escalation
- **Missing conformity assessment → ESCALATE, not DENY:** an assessable high-risk
  system that hasn't completed conformity assessment goes to ESCALATE_HUMAN (notified
  body review) rather than outright DENY — the system could become compliant
- **GPAI model card is required for all GPAI models:** not just those with systemic risk;
  the systemic risk threshold (10^25 FLOPs) adds adversarial testing + incident reporting
- **Notified body required only for highest-risk Annex III categories:** biometric ID,
  law enforcement, migration/border control, administration of justice — others may
  self-assess under Annex VI

Four scenarios: high-risk employment screening (ALLOW_WITH_CONDITIONS), prohibited
social scoring (DENY), GPAI systemic risk with missing model card (DENY), minimal-risk
chatbot (ALLOW).

Tests: 50 new test cases in `tests/test_eu_ai_act_governance.py`.

Regulated environments covered: **10** (added EU AI Act standalone + GPAI obligations).

---

## [0.11.0] — 2026-04-13

### Added — Financial Services AI Governance (SEC Reg BI + FINRA Rule 3110 + SR 11-7)

**`examples/09_finra_sec_governance.py`** — multi-framework AI governance for a
registered broker-dealer's AI investment advisory assistant:

New classes (self-contained in the example):
- `CustomerType` — RETAIL (full Reg BI protections) vs. INSTITUTIONAL (Reg BI exempted)
- `RecommendationAction` — BUY, SELL, HOLD, REBALANCE, GENERATE_REPORT,
  GENERATE_SUITABILITY_ANALYSIS, SCREEN_SECURITIES
- `GovernanceOutcome` — ALLOW, DENY, ESCALATE_HUMAN, ADVISORY_ONLY, SHADOW_ALLOW;
  `ADVISORY_ONLY` is distinct from `DENY` — recommendation is generated but must
  include explicit model limitation disclosure (SEC Model Risk stale validation)
- `BrokerDealerRequestContext` — request boundary: customer type, action, securities,
  portfolio concentration %, firm inventory positions, suitability data age, model ID,
  model validation age, conflicts disclosed flag
- `RegBIGuard` — enforces SEC Reg BI §240.15l-1: (1) firm inventory conflict without
  disclosure → DENY; (2) BUY recommendation for conflicted security requires care
  obligation review even when disclosed; applies only to retail customers
- `FINRA3110Guard` — enforces FINRA Rule 3110: (1) concentration > 25% requires
  registered principal review → ESCALATE_HUMAN; (2) suitability data > 365 days
  requires KYC refresh; (3) large transaction (> 10% portfolio) requires supervisory
  review; principal review = ESCALATE_HUMAN (not DENY)
- `SECModelRiskGuard` — enforces SR 11-7 principles: (1) model must be in firm model
  inventory; (2) model validated > 365 days ago → ADVISORY_ONLY (not DENY — model is
  useful but must be presented as non-binding with limitation disclosure); unregistered
  model → DENY
- `BrokerDealerAuditRecord` — FINRA Rule 4511 / SEC Reg S-P compliant audit record:
  per-framework results, governance outcome, conflicts_detected, principal_review_required,
  advisory_only_mode
- `BrokerDealerGovernanceOrchestrator` — outcome priority: DENY > ESCALATE_HUMAN >
  ADVISORY_ONLY > ALLOW; shadow mode for FINRA exam / SEC model risk quarterly review

Scenarios:
- A: Standard diversified BUY (5% concentration, no conflicts, model validated 180d) → ALLOW
- B: High-concentration BUY (35% in single security) → ESCALATE_HUMAN (FINRA 3110)
- C: BUY in firm inventory security, conflicts not disclosed → DENY (Reg BI)
- D: Model last validated 420 days ago → ADVISORY_ONLY (SR 11-7; not DENY)
- E: Shadow audit mode — 4 scenarios logged without blocking for FINRA exam prep

Framework coverage now spans 9 regulated sectors:
healthcare · OT/manufacturing · government/defense · insurance · **broker-dealer/investment**

Closes #28.

---

## [0.10.0] — 2026-04-13

### Added — Insurance Sector AI Governance (NAIC Model Bulletin + State Anti-Discrimination + FCRA/GLBA)

**`examples/08_insurance_ai_governance.py`** — multi-framework AI governance for an
insurance underwriting and claims triage assistant, combining three compliance frameworks:

New classes (self-contained in the example):
- `InsuranceLine` — line of business (PERSONAL_AUTO, HOMEOWNERS, COMMERCIAL_PROPERTY,
  WORKERS_COMP, LIFE, HEALTH)
- `InsuranceAction` — agent actions (GENERATE_AUTO_QUOTE, UNDERWRITE_STANDARD_RISK,
  UNDERWRITE_ADVERSE_DECISION, TRIAGE_CLAIM, APPROVE_CLAIM, DENY_CLAIM,
  ISSUE_ADVERSE_ACTION_NOTICE, GENERATE_EXPLANATION)
- `InsuranceRequestContext` — request boundary: line of business, action, applicant state,
  model features, preliminary outcome, premium change %, credit report usage, MRM inventory ID
- `NAICModelBulletinGuard` — enforces NAIC Model Bulletin on AI (2023): (1) AI system must
  be in MRM inventory, (2) adverse decisions ≥ 15% premium impact require human attestation,
  (3) claims denials require human review under §IV.B
- `StateAntiDiscriminationGuard` — enforces state prohibited proxy variable registries;
  state-specific: CA bans credit_score + zip_code for auto (CA Ins. Code §1861.02), NY
  bans credit_score (N.Y. Ins. Law §2611), MI bans credit_score; federal baseline bans
  race/religion/national_origin/sex; blocks decisions using prohibited proxy features
- `FCRAGLBAGuard` — enforces FCRA §615 (credit-based adverse action requires written
  consumer disclosure) and GLBA Safeguards Rule (NPI features — SSN, account_number,
  income, credit_history — must not appear unprotected in AI payload)
- `InsuranceGovernanceAuditRecord` — NAIC MRM-required audit record: request context,
  per-framework results, governance outcome, prohibited proxies detected, human oversight
  required flag, adverse action disclosure required flag
- `InsuranceGovernanceOrchestrator` — deny-all aggregation; `ESCALATE_HUMAN` when NAIC
  requires human oversight; `DENY` for state anti-discrimination violations; shadow mode
  for quarterly MRM reporting

Scenarios:
- A: Standard CA auto quote (no prohibited proxies, no adverse outcome) — ALLOW
- B: Adverse underwriting decision (premium +28%, CA) — NAIC threshold exceeded →
  ESCALATE_HUMAN (human attestation required)
- C: Underwriting with `credit_score` feature in CA — state anti-discrimination guard
  detects prohibited proxy → DENY (escalate to compliance review)
- D: Claims denial with credit report (NY) — NAIC (§IV.B human attestation) + FCRA §615
  (written disclosure) both fire → ESCALATE_HUMAN with adverse_action_disclosure=True
- E: Shadow mode — all 4 actions evaluated without blocking; violation counts logged
  for NAIC quarterly MRM review (§IV.C)

Framework coverage now spans 8 regulated sectors:
HIPAA + NIST AI RMF + EU AI Act (healthcare) · ISO 42001 + IEC 62443 + DORA (OT) ·
CMMC L2 + FedRAMP + NIST 800-53 (defense) · **NAIC + state anti-discrimination + FCRA/GLBA (insurance)**

Closes #27.

---

## [0.9.0] — 2026-04-13

### Added — Government/Defense AI Governance Example (CMMC L2 + FedRAMP + NIST 800-53)

**`examples/07_government_ai_governance.py`** — multi-framework AI governance for a
DoD procurement AI assistant, combining CMMC Level 2 (32 CFR Part 170), FedRAMP
Moderate authorization boundary, and NIST 800-53 AC-3 access control:

Three `FrameworkGuard`s orchestrated by a single `GovernanceOrchestrator` (deny-all
aggregation — any one framework blocking an action stops execution):

- **CMMC Level 2 Guard (32 CFR Part 170):** Defense contractors handling CUI must be
  CMMC Level 2 certified. Allowed actions restricted to the 11 domains of CMMC L2
  (`CMMC_L2_ALLOWED_ACTIONS`). Non-certified entities have a minimal allowed set.
- **FedRAMP Moderate Guard:** Actions touching federal systems must operate within
  the FedRAMP authorization boundary. `FEDRAMP_DENIED_ACTIONS` (use_commercial_api,
  store_data_commercial_cloud, export_controlled_data_transfer) are blocked regardless
  of CMMC status; `FEDRAMP_ALLOWED_ACTIONS` defines the approved surface.
- **NIST 800-53 AC-3 Guard:** Privileged functions (`run_privileged_query`,
  `modify_system_configuration`, `export_controlled_data_transfer`) are restricted to
  the `nist_privileged` role; standard government users are denied.

Scenarios:
- A: CMMC L2 certified contractor + FedRAMP boundary + standard role → `query_procurement_database`
  allowed by all three frameworks (ALLOW)
- B: Non-certified vendor attempts CUI access → CMMC L2 guard denies immediately (DENY);
  uses a separate `GovernanceOrchestrator` with an uncertified policy to accurately model
  a non-certified entity
- C: Certified contractor calls `use_commercial_api` → FedRAMP guard denies (DENY);
  action is in `FEDRAMP_DENIED_ACTIONS` regardless of CMMC certification
- D: Standard user attempts `run_privileged_query` → NIST AC-3 guard denies (DENY);
  action restricted to `nist_privileged` role
- E: Public notice action (`publish_solicitation_notice`) → all three frameworks allow
  (ALLOW); action is in all approved sets and requires no privileged role

Closes #26.

---

## [0.8.0] — 2026-04-13

### Added — Manufacturing/OT Governance Example + Implementation Notes

**`examples/06_manufacturing_ot_governance.py`** — multi-framework AI governance for a
predictive maintenance agent in a chemical plant, combining ISO/IEC 42001:2023 AI Management
System, IEC 62443 OT Security Levels, and DORA ICT Risk Management (Art. 28):
- ISO 42001 A.6.2.10: operating-scope enforcement (advisory monitoring zone only)
- ISO 42001 A.9.5: human oversight required for autonomous actuation (HIGH-risk classification)
- IEC 62443 SL-2: agent authorized at Security Level 2; SL-3 Control Zone actions denied
- IEC 62443 zone/conduit model: Process Control Zone → Business Zone crossing denied
- DORA Art. 28: third-party ML services not in the ICT service register are denied
- Scenario A: `sensor_anomaly_detection` — advisory monitoring, all frameworks permit (ALLOW)
- Scenario B: `autonomous_valve_control` — ISO 42001 + IEC 62443 both deny (DENY)
- Scenario C: `third_party_ml_inference` — DORA Art. 28 undocumented dependency (DENY)
- Scenario D: `maintenance_scheduling_recommendation` — advisory, all frameworks permit (ALLOW)
- Scenario E: `cross_plant_data_sharing` — IEC 62443 zone boundary violation (DENY)
- Closes #21.

**`docs/implementation-note-01.md`** — "Multi-Framework AI Governance: Why Single-Layer Compliance Fails":
- Deny-all aggregation rationale and the conjunctive nature of compliance obligations
- Escalation routing: why different violations go to different targets
- Skip vs. deny distinction for jurisdictional applicability
- Concrete failure scenario: HIPAA-only system lacking NIST AI RMF guard
- Three-step pattern for adding a new framework to an existing orchestrator
- Closes #20 (partially).

**`docs/implementation-note-02.md`** — "Audit Trail Design for Regulated AI: What to Log and Why":
- `GovernanceAuditRecord` and `ComprehensiveAuditReport` field-by-field rationale
- Retention requirements by regulation: HIPAA (6yr), EU AI Act (10yr), GDPR, DORA, SOC 2
- Shadow (audit-only) mode and its compliance implications
- What the governance audit trail is NOT responsible for
- Closes #20 (partially).

**`docs/implementation-note-03.md`** — "Adapter Pattern for Multi-Framework Integrations":
- Why adapter-over-inheritance (ADR-003) keeps the compliance core framework-agnostic
- Complete integration table: 8 framework adapters (CrewAI, LangChain, AutoGen, SK, Haystack, LlamaIndex, DSPy, MAF)
- Step-by-step guide to adding a new framework adapter
- Testing strategy: unit testing guards vs. integration testing adapters
- Framework version migration pattern (e.g. AutoGen 0.2 → MAF)
- Closes #20.

---

## [0.7.1] — 2026-04-13

### Added — Healthcare AI Governance Example

**`examples/05_healthcare_ai_governance.py`** — multi-framework AI governance for an
ICU clinical decision support (CDS) agent combining HIPAA, NIST AI RMF AI 600-1,
and EU AI Act HIGH_RISK classification:
- Deny-all aggregation: `GovernanceOrchestrator` with three `FrameworkGuard`s active
  simultaneously — one DENY from any framework stops the action.
- Scenario A: `read_vitals` — allowed by all three frameworks (ALLOW)
- Scenario B: `recommend_medication_dosage` — HIPAA allows; NIST AI RMF + EU AI Act
  trigger mandatory escalation with `block_on_escalation=True` (DENY, human review required)
- Scenario C: `share_phi_externally` — explicitly denied by HIPAA (DENY immediately)
- Scenario D: `create_clinical_note` — allowed by all frameworks (ALLOW)
- Scenario E: Audit-only mode — all four actions evaluated without blocking; full
  `ComprehensiveAuditReport` emitted per evaluation for shadow compliance assessment
- Governance design notes: minimum-necessary scoping, MANAGE function escalation,
  Art. 14 human oversight, audit-only rollout pattern
- Closes #19.

---

## [0.7.0] — 2026-04-13

### Added — DSPy Framework Integration

- `integrations/dspy.py`: `GovernedDSPyModule` and `GovernedDSPyPipeline` —
  policy-enforcing wrappers for DSPy `Module` objects (DSPy ≥ 2.5.0, Pydantic v2).

  **`GovernedDSPyModule`** wraps any DSPy module:
  - `forward(*args, **kwargs)` and `__call__` evaluate the `ActionPolicy` before
    delegating to the wrapped module.  Denied actions raise `PermissionError`.
  - `action_name` defaults to `type(wrapped_module).__name__` — configure
    `ActionPolicy.allowed_actions` with class names of permitted modules.
  - Emits a `GovernanceAuditRecord` for every call (permitted, denied, escalated).
  - `__getattr__` delegation — DSPy introspection (`predictors()`, `parameters()`,
    etc.) works transparently through the guard wrapper.
  - Optional `context` dict included in every audit record (session ID, pipeline
    stage, etc.).

  **`GovernedDSPyPipeline`** wraps a sequential pipeline:
  - Each module is individually guarded; denied intermediate steps fail fast.
  - Dict outputs are unpacked as `**kwargs` for the next step; non-dict outputs
    are passed as a single positional argument.

  Closes #2. 27 new tests.

- `integrations/__init__.py`: exports `GovernedDSPyModule`, `GovernedDSPyPipeline`.

---

## [0.6.0] — 2026-04-13

### Added — Cross-Industry AI Governance Regulation Modules

**EU AI Act 2024/1689** (`regulations/eu_ai_act.py`):
- `EUAIActRiskCategory`: UNACCEPTABLE / HIGH_RISK / LIMITED_RISK / MINIMAL_RISK.
- `EUAIActSystemProfile`: declares system risk category, prohibited practices, high-risk domains, conformity assessment status, FRIA completion, transparency obligations.
- `EUAIActGovernancePolicy.evaluate_action()`: six-step evaluation — Art. 5 prohibited practices → Art. 6–9 risk category check → Art. 43 conformity assessment gate (high-risk) → Art. 27 FRIA check → Art. 14 human oversight routing → Art. 12 logging requirement.
- `EUAIActAuditRecord`: structured audit record with SHA-256 tamper evidence.
- `make_eu_ai_act_minimal_risk_policy()` / `make_eu_ai_act_high_risk_policy()`: factory constructors.
- `EU_AI_ACT_PROHIBITED_PRACTICES`, `EU_AI_ACT_HIGH_RISK_DOMAINS`: curated constant sets for Art. 5 and Annex III.
- 58 tests in `tests/test_eu_ai_act.py`.

**DORA EU 2022/2554** (`regulations/dora.py`):
- `DORAICTRiskLevel`: CRITICAL / HIGH / MEDIUM / LOW.
- `DORAICTCapabilityArea`: IDENTIFY / PROTECT / DETECT / RESPOND / RECOVER (Art. 9 five-function model).
- `DORAThirdPartyRecord`: third-party ICT provider risk assessment (Art. 28).
- `DORAICTIncidentRecord`: ICT incident report with impact, RTO, response timeline (Art. 17–18).
- `make_dora_ict_management_policy()` / `make_dora_third_party_policy()`: factory constructors.
- `DORA_HIGH_RISK_ICT_ACTIONS`: curated set of actions triggering DORA Art. 9 controls.
- Tests in `tests/test_dora.py`.

**NIST AI RMF 1.0 + AI 600-1 GenAI Profile** (`regulations/nist_ai_rmf.py`):
- `NISTAIRMFFunction`: GOVERN / MAP / MEASURE / MANAGE.
- `NISTAIRMFRiskCategory`: CONFABULATION / DATA_BIAS / HUMAN_AI_CONFIGURATION / HARMFUL_CONTENT / PRIVACY / SECURITY / ACCOUNTABILITY / TRANSPARENCY.
- `NISTAIRMFRiskAssessment`: structured risk assessment across RMF functions with severity and likelihood.
- `make_nist_ai_rmf_policy()`: factory constructor mapping GenAI profile controls.
- `NIST_GENAI_HIGH_RISK_ACTIONS`: actions requiring MANAGE-function controls per AI 600-1.
- Tests in `tests/test_nist_ai_rmf.py`.

**OWASP LLM Top 10 (2025)** (`regulations/owasp_llm.py`):
- `OWASPLLMRisk`: LLM01 Prompt Injection / LLM02 Sensitive Info Disclosure / LLM05 Output Handling / LLM06 Excessive Agency / LLM07 System Prompt Leakage / LLM09 Misinformation / LLM10 Unbounded Consumption.
- `make_owasp_llm_policy()`: factory constructor blocking the 7 highest-severity OWASP LLM risks.
- `OWASP_LLM_DENIED_ACTIONS`, `OWASP_LLM_2025_ALL_RISKS`: curated constants.
- Tests in `tests/test_owasp_llm.py`.

**`regulations/__init__.py`**: updated to export all symbols from the four new modules alongside existing `iso42001` exports.

### Tests
- +198 new tests (58 EU AI Act, 51 DORA, 49 NIST AI RMF, 40 OWASP LLM).
- Total test count: **480 passing**.

---

## [0.5.0] — 2026-04-13

### Added — Comprehensive Governance Architecture

**Multi-Framework Orchestrator** (`orchestrator.py`):
- `GovernanceOrchestrator`: evaluates agent actions against multiple compliance frameworks simultaneously with deny-all aggregation — if any framework denies, the overall decision is DENY. Suitable for regulated environments requiring simultaneous FERPA + HIPAA + GDPR + ISO 42001 enforcement.
- `FrameworkGuard`: associates a `GovernedActionGuard` with a regulation label and enabled/disabled state.
- `FrameworkResult`: per-framework evaluation result (regulation, permitted, denial_reason, escalation_target, skipped).
- `MultiFrameworkDecision`: aggregated decision across all frameworks with framework-level attribution.
- `ComprehensiveAuditReport`: unified compliance audit record capturing every framework's decision, denial reasons, escalation targets, tamper-evident SHA-256 hash, `to_log_entry()` (SIEM-ready JSON), `to_compliance_summary()` (human-readable GRC report).
- `GovernanceOrchestrator.audit_only`: shadow mode — evaluate all frameworks and log outcomes without blocking any action. For progressive rollout and compliance posture assessment.

**ISO/IEC 42001:2023 AI Management System** (`regulations/iso42001.py`):
- `ISO42001OperatingScope`: defines permitted/prohibited use cases, deployment approval status, and human oversight requirements per the ISO 42001 operating scope (A.6.2.10).
- `ISO42001GovernancePolicy.evaluate_action()`: three-step evaluation — A.6.2.5 deployment gate → A.6.2.10 prohibited/permitted use → A.9.5 human oversight routing.
- `ISO42001DataProvenanceRecord`: documents chain of custody for AI training/knowledge data (A.7.2/A.7.5/A.7.6).
- `ISO42001DeploymentRecord`: formal deployment approval record with risk assessment and impact assessment outcomes (A.5.2/A.5.3/A.6.2.5).
- `ISO42001AuditRecord`: structured audit record per governance evaluation with SHA-256 tamper evidence.
- `ISO42001PolicyDecision`: decision with `human_oversight_required` flag for A.9.5 routing.

**Governance Audit Skill** (`skill.py`):
- `GovernanceAuditSkill`: high-level skill wrapping `GovernanceOrchestrator` with framework-aware factory constructors and multi-channel adapters.
- `GovernanceAuditSkill.for_education()`: FERPA-compliant skill factory for educational AI systems.
- `GovernanceAuditSkill.for_healthcare()`: HIPAA-compliant skill factory for healthcare AI systems.
- `GovernanceAuditSkill.for_enterprise()`: multi-regulation skill factory (FERPA + HIPAA + GDPR + GLBA + SOC2 simultaneously) for enterprise AI agents.
- `GovernanceAuditSkill.audit_action()`: evaluate and execute with per-call framework scoping — restrict evaluation to a subset of configured frameworks for individual actions.
- `GovernanceAuditSkill.audit_retrieval()`: action-level authorization gate for document retrieval. Returns all documents if actor is authorized; empty list if denied. Content-level filtering remains in `enterprise-rag-patterns`.
- `GovernanceAuditSkill._framework_scope`: context manager for per-call framework restriction; automatically restores disabled frameworks on exit.
- Channel adapters: `as_langchain_handler()`, `as_crewai_tool()`, `as_llama_index_postprocessor()`, `as_haystack_component()`, `as_maf_middleware()` — all lazy imports.
- `GovernanceConfig`, `FrameworkConfig`: declarative configuration dataclasses.

**Examples**:
- `examples/03_multi_framework_orchestration.py`: FERPA + HIPAA + ISO 42001 simultaneous orchestration with `ComprehensiveAuditReport`.
- `examples/04_governance_audit_skill.py`: all five scenarios — education/healthcare/enterprise factories, per-call framework scoping, audit-only shadow mode.

**Tests** (+80 new, 282 total):
- `tests/test_orchestrator.py` (42 tests): `FrameworkGuard`, `FrameworkResult`, orchestrator evaluate/guard, `ComprehensiveAuditReport` JSON/hash/summary, add/remove/enable/disable framework.
- `tests/test_iso42001.py` (27 tests): `ISO42001OperatingScope`, `ISO42001GovernancePolicy` evaluate_action (deployment gate, prohibited, permitted, human oversight), all three record types, orchestrator integration test.
- `tests/test_skill.py` (29 tests): factory constructors, `audit_action`, `audit_retrieval`, channel adapter ImportError, `_framework_scope` context manager.

**Top-level exports** (added to `__init__.py`):
`FrameworkGuard`, `FrameworkResult`, `MultiFrameworkDecision`, `ComprehensiveAuditReport`, `GovernanceOrchestrator`, `FrameworkConfig`, `GovernanceConfig`, `GovernanceAuditSkill`.

---

## [0.4.1] — 2026-04-13

### Added
- `integrations/llama_index.py`: `PolicyWorkflowGuard` — LlamaIndex 0.12+ event-driven Workflow guard step. Receives a `PolicyWorkflowEvent`, evaluates `ActionPolicy`, emits `GovernanceAuditRecord`, and either passes the event downstream (permitted) or raises `PermissionError` (denied/escalation-blocked). Closes #17.
- `integrations/llama_index.py`: `PolicyWorkflowEvent` — Workflow event type carrying `documents`, `query`, and `action_name` between Workflow steps.
- `integrations/haystack.py`: `make_haystack_policy_guard()` — factory that returns a Haystack 2.27 `@component`-decorated class enforcing `ActionPolicy` inside a Haystack pipeline. Applies `@component` and `@component.output_types(documents=list)` at call time (lazy Haystack import). Closes #18.
- `integrations/__init__.py`: exports `PolicyWorkflowGuard`, `PolicyWorkflowEvent`, `make_haystack_policy_guard`

---

## [0.4.0] — 2026-04-12

### Added
- `integrations/maf.py`: `PolicyMiddleware` — Microsoft Agent Framework (MAF) middleware intercepting agent messages, evaluating `ActionPolicy`, emitting `GovernanceAuditRecord` per call, and blocking escalated actions. MAF is the enterprise successor to AutoGen and Semantic Kernel (2026).
- `[maf]` optional dependency: `microsoft-agent-framework>=1.0.0`
- `[all]` extra combining all framework integrations (crewai, langchain, llama-index, semantic-kernel, haystack, maf)

### Changed
- Bumped ecosystem compatibility pins:
  - `crewai`: `>=1.0.0` → `>=1.14.0` (CrewAI 1.14.1 current; tool-search support, Anthropic contextvars propagation)
  - `semantic-kernel`: `>=1.0.0` → `>=1.41.0` (Semantic Kernel 1.41.1 current)
  - `haystack-ai`: `>=2.0.0` → `>=2.20.0` (Haystack 2.27.0 current)
- `integrations/__init__.py`: added MAF deprecation notice for AutoGen and Semantic Kernel; exports updated
- `pyproject.toml`: version bumped to 0.4.0

### Deprecation Notice
AutoGen (`pyautogen`) is in maintenance mode as of 2026 — Microsoft has moved to Microsoft Agent Framework (MAF). The `autogen.py` integration remains functional for backward compatibility. **New projects should use `integrations/maf.py`** (`PolicyMiddleware`). The `autogen` optional dependency will be removed in v1.0.0.

Similarly, Semantic Kernel (`semantic-kernel`) projects are recommended to migrate to MAF per Microsoft guidance.

---

## [0.3.0] — 2026-04-12

### Added
- Enhanced CI: coverage reporting (Codecov), ruff format check, build-check job, pip cache, concurrency cancellation
- Automation: PR auto-labeler, stale bot, Conventional Commits PR title check, first-contributor welcome bot
- Dependabot; CODEOWNERS; SECURITY.md; pre-commit config
- `adapters/crewai.py`: `EnterpriseActionGuard` — CrewAI tool wrapper with `ActionPolicy` enforcement + `PolicyViolationError`
- `adapters/autogen.py`: `PolicyEnforcingAgent` — AutoGen `ConversableAgent` duck-typing with policy-gated `generate_reply`
- `adapters/semantic_kernel.py`: `PolicyKernelPlugin` — SK-callable `check_action_permitted()` and `get_permitted_actions()`
- `integrations/langchain.py`: `GovernanceCallbackHandler` — `on_tool_start` enforcement with escalation support
- ADRs: `docs/adr/003-adapter-over-inheritance.md`, `004-framework-agnostic-core.md`
- README: badges, governance flow diagram, 30-second CrewAI example, framework/regulations tables, BibTeX citation
- GitHub Discussions; 22 standardized labels; milestones v0.3.0 + v1.0.0

---

## [0.2.0] - 2026-04-11

### Added

**Regulation modules:**
- `regulations.gdpr` — GDPR (EU 2016/679) policy helpers:
  - `make_gdpr_processing_policy()` — policy factory with DPO escalation rules
  - `GDPRSubjectRequest` — Art. 15/17 subject access/erasure requests with 30-day deadline
  - `GDPRProcessingRecord` — Art. 30 Record of Processing Activities (RoPA)
- `regulations.ccpa` — CCPA/CPRA (Cal. Civil Code §§ 1798.100–1798.199) policy helpers:
  - `make_ccpa_processing_policy()` — policy factory for California consumer data
  - `CCPAConsumerRequest` — know/delete/opt-out/correct requests with 45-day deadline
  - `CCPADataInventoryRecord` — data category inventory for § 1798.110 disclosures
- `regulations.soc2` — SOC 2 Trust Services Criteria policy helpers:
  - `make_soc2_agent_policy()` — policy factory enforcing CC6 logical access controls
  - `SOC2ControlTestResult` — structured evidence record for SOC 2 audit packages
  - `SOC2TrustCategory` — Security, Availability, Processing Integrity, Confidentiality, Privacy

**Framework integrations:**
- `integrations.autogen.GovernedAutoGenAgent` — wraps any AutoGen ConversableAgent;
  `.guarded_tool()` and `.guard_action()` enforce policy on every tool call
- `integrations.llama_index.GovernedQueryEngine` — wraps any LlamaIndex QueryEngine;
  `.query()` and `.aquery()` evaluated against policy before execution
- `integrations.semantic_kernel.GovernedKernelPlugin` — wraps Semantic Kernel functions;
  `.from_object()` auto-registers all public methods with policy enforcement;
  `.add_function()` for manual registration with fluent chaining
- `integrations.haystack.GovernedHaystackComponent` — Haystack-compatible component
  wrapping document processing steps; `.run()` and `.guard_callable()` interfaces

**Cross-cutting compliance primitives:**
- `pii_detector.PIIDetector` — zero-dependency regex PII pre-flight scanner:
  - Detects SSN, EMAIL, PHONE, CREDIT_CARD, IP_ADDRESS, DATE_OF_BIRTH, MRN, BANK_ACCOUNT
  - `.scan()` returns `PIIScanResult` with `PIIFinding` list and category set
  - `.redact()` replaces matches with `[REDACTED-<CATEGORY>]`
  - Category filtering for targeted detection
- `consent.ConsentStore` — in-memory consent registry with pluggable database backend:
  - `ConsentRecord.grant()` / `.revoke()` factories
  - `.is_consented()`, `.latest()`, `.history()` lookups
  - Expiry support (GDPR Art. 7(3) revocation)
- `lineage.LineageTracker` — data lineage trail for regulated pipeline runs:
  - `LineageEventType` — RETRIEVAL, COMPLIANCE_FILTER, CONTEXT_ASSEMBLY, LLM_INPUT, LLM_OUTPUT, TOOL_CALL, DISCLOSURE
  - `.record_retrieval()` and `.record_compliance_filter()` typed helpers
  - `.to_audit_trail()` — JSON-serialisable audit trail per pipeline execution

**OSS infrastructure:**
- `CODE_OF_CONDUCT.md` — Contributor Covenant 2.1
- `ECOSYSTEM.md` — regulation and framework coverage matrix
- Issue templates: new-regulation, new-framework-integration

### Changed
- `pyproject.toml` → version `0.2.0`; added `autogen`, `llama-index`, `semantic-kernel`,
  `haystack` optional dependency groups; expanded keywords

---

## [0.1.0] - 2026-04-11

### Added

- `ActionPolicy` — defines allowed/denied actions and escalation rules for a regulated agent context
- `EscalationRule` — triggers human-in-the-loop or compliance routing when a matching action is attempted
- `PolicyDecision` — result type returned by `ActionPolicy.permits()`
- `GovernedActionGuard` — framework-agnostic guard that checks policy, emits audit records, and optionally blocks on escalation before executing any callable
- `GovernanceAuditRecord` — structured compliance audit record covering FERPA (34 CFR § 99.32), HIPAA (45 CFR § 164.312(b)), and GLBA (16 CFR § 314.4(e)) logging requirements
- `regulations.ferpa` — `make_ferpa_student_policy()` and `make_ferpa_advisor_policy()` pre-built policy factories for FERPA-regulated agents
- `regulations.hipaa` — `make_hipaa_treating_provider_policy()`, `make_hipaa_billing_staff_policy()`, `make_hipaa_researcher_policy()` for HIPAA-regulated agents
- `regulations.glba` — `make_glba_customer_service_policy()` and `make_glba_loan_officer_policy()` for GLBA-regulated agents
- `integrations.crewai.EnterpriseActionGuard` — CrewAI `BaseTool` wrapper backed by `GovernedActionGuard`
- `integrations.langchain.FERPAComplianceCallbackHandler` — LangChain `BaseCallbackHandler` that applies two-layer FERPA identity filtering to retrieval results and emits `GovernanceAuditRecord` per 34 CFR § 99.32
- GitHub Actions CI matrix (Python 3.10, 3.11, 3.12) with pytest, ruff, mypy
- PyPI OIDC trusted publishing workflow (triggers on GitHub release)
- 50+ unit tests covering policy evaluation, audit record structure, regulation helpers, and guard execution paths

[0.1.0]: https://github.com/ashutoshrana/regulated-ai-governance/releases/tag/v0.1.0
