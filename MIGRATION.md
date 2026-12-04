# Migration notes

## 0.48.0: Python 3.11 floor

Python 3.10 reached end of life on 1 October 2026 (final release 3.10.22). Version 0.48.0 and later require Python 3.11 or newer. The 3.10 CI cell, the 3.10 classifier, and the ruff/mypy 3.10 targets are removed. Extras no longer carry a `python_version >= '3.10'` marker because the package floor is already 3.11. Published 0.47.1 and earlier still declare 3.10.

## 0.48.0: Colorado ADMT decision date is required

`ColoradoADMTEvidence.as_of` has no default and `consequential_duties_apply(on)` requires `on`. Pass the date the consequential decision was made. Omitting it raises `TypeError`, `None` raises `ValueError`, and a non-date (including `datetime`) raises `TypeError`. A decision dated before 1 January 2027 is out of scope, and one dated on or after that day is scored for notice, explanation, human review and retention.

## 0.48.0: EU AI Act dates and rescinded EO 14110

`EUAIActObligation.applies_from` follows Regulation (EU) 2026/1744. Annex III Chapter III duties apply from 2 December 2027 and Annex I from 2 August 2028. New Article 5 action names for non-consensual intimate material and child sexual abuse material apply from 2 December 2026 and are included in the factory deny lists once that date has passed. `enforce_statutory_dates=True` skips Chapter III gates before the annex date. The default remains the previous preparatory gates.

Example 15 no longer denies a deployment because an EO 14110 control is missing. The order was revoked on 20 January 2025 by EO 14148. `EO14110Filter(enforce_historical=True)` replays the old checks. NIST AI RMF is unchanged. EO 14365 (11 December 2025) is recorded as a DOJ challenge posture, not as preemption of state modules.

AutoGen wrappers emit `DeprecationWarning`. The install extra stays removed. Microsoft Agent Framework `PolicyMiddleware.as_native()` is the supported path. The native skill job installs `agent-framework-core==1.26.0`.

## CrewAI extra restored (0.48.0)

The 0.46.0 quarantine removed the CrewAI extra because the SDK graph installed ChromaDB. CrewAI 1.15.42 made ChromaDB optional. This tree restores `crewai>=1.15.42,<1.16` for Python `<3.14` and puts it back in `all`, without the `chromadb` extra. A 3 December 2026 `pip-audit` of crewai 1.15.48 on Python 3.12.3 reported no known vulnerabilities. Do not add `crewai[chromadb]`. The Semantic Kernel extra still requires Werkzeug>=3.1.9.

## CrewAI security quarantine (0.46.0)

Historical note: the CrewAI extra was removed from package metadata and `[all]` in 0.46.0 because that SDK graph brought unresolved ChromaDB advisories. The restoration above supersedes that removal for CrewAI 1.15.42 and later without ChromaDB. The Semantic Kernel extra separately requires Werkzeug>=3.1.9 to exclude its affected transitive versions.

## Python support by installation path

The core package requires Python 3.11 or newer. Python 3.10 is end of life and is no longer a supported install target. See [CI](.github/workflows/ci.yml) for the SDKs actually exercised; an install extra does not by itself establish native coverage.

## Category and audit boundary migration (0.47.0)

Omitted, `None` and empty category grants now deny private categories. An intentional trusted wildcard must set `unrestricted_categories=True`; only actual booleans are accepted (strings such as `"false"` and integers such as `1` are rejected). Explicit public classification remains an ingestion trust decision, and identity/tenant checks remain mandatory. Authenticate the caller and derive grants in the host application; this option is not authentication or legal eligibility.

`FERPAComplianceCallbackHandler(..., allowed_categories={"academic_record"})` supplies a finite grant. The old identity-only `None` behavior now requires `unrestricted_categories=True`; do not silently pass an empty caller grant set as unrestricted. The callback filters retrieval results after the read; use a governance start guard when the read itself must be authorized.

With `audit_execution=True`, synchronous action cancellation now emits a correlated `execution` event with outcome `cancelled` and re-raises the original cancellation. Other action failures emit `failed` and re-raise the original action exception. If terminal audit delivery also fails, the original action exception remains primary and the delivery error is chained as its cause (ordinary sink errors retain `AuditDeliveryError.action_executed=True`). A terminal sink BaseException is likewise chained without replacing the original action error. A sink failure after a successful action still raises `AuditDeliveryError(action_executed=True)`. No rollback, blind retry, awaited async-completion or abrupt-process-exit guarantee is added.

The security-supported SDK floors are now LangChain Core 1.3.3 and LlamaIndex Core 0.13.0; older functional minimums are no longer advertised because they match known official advisories. Haystack 2.20.0 remains the minimum native pipeline test version. Current SDK versions are not upgraded solely for novelty.

## Legacy AutoGen install quarantine (0.47.0)

The `autogen` extra is removed: the advertised pyautogen 0.4 minimum brings DiskCache with unresolved advisories, while current pyautogen releases target a different AgentChat API. A direct-package advisory lookup returning no findings does not clear that transitive graph. Existing object wrappers and callable APIs remain for compatibility, but native SDK installation/support is quarantined. Do not treat an unknown-extra pip warning as SDK installation or migrate silently to a different agent API. No licenses or third-party history are removed. Restoration requires a reviewed clean dependency graph and native boundary tests for the actual supported API.

Sink cancellation keeps the original `CancelledError` identity and task semantics. It now carries `action_executed` and `correlation_id` (False before action invocation, True at terminal delivery) instead of being wrapped as an ordinary sink error. Inspect these markers and reconcile application state; do not assume cancellation means no side effect or automatically retry it.

## Corrected OWASP example citations (0.47.1)

Example 39 retains class names, metadata inputs and allow/deny/review predicates,
but its `regulation` and `reason` strings now use corrected category references.
Consumers that parsed these display strings must update mappings: old ASI04
poisoning -> ASI06; old ASI05 privilege -> ASI03; old ASI06 supply chain -> ASI04;
old ASI07 trust -> ASI09; old ASI10 composition -> ASI07. Output DLP and audit
checks use `LOCAL-DLP` and `LOCAL-AUDIT`; memory isolation uses ASI06.
The taxonomy constant now contains the official ten categories, including ASI05
code execution and ASI10 rogue agents, for which this example has no dedicated
check. It must not be represented as full Top 10 enforcement.

Example 40 and the Google ADK tool-audit record used the pre-correction titles:
ASI09 as an audit gap, and inter-agent sender checks under ASI10. Config field
names and `GOV-OASI-*` control ids are unchanged. New citation strings use ASI06
for memory and context poisoning, ASI08 for cascading failures, ASI07 for
inter-agent communication, and `LOCAL-AUDIT` for the audit write. Readers of
older ADK audit JSON should treat a stored `ASI-09` tool-audit token as
`LOCAL-AUDIT`, not as Human-Agent Trust Exploitation.

Existing missing-metadata and review behavior is unchanged: wrappers raise only
on `DENIED`. Explicitly stop and route `REQUIRES_HUMAN_REVIEW` before executing
an action. These duck-typed examples are not qualified SDK integrations or a
production security boundary. See [scope](docs/agentic-security-trends-2026.md).

## Google ADK BigQuery audit delivery (0.48.0)

`BigQueryAuditSink.flush()` and `write()` when it triggers a flush can now
raise `BigQueryAuditDeliveryError` for indexed row rejections or an unusable
acknowledgement, rather than silently dropping errors. An indexed partial
rejection leaves only the rejected rows buffered. An ambiguous outcome retains
the batch; reconcile the destination by record ID before allowing another
flush, including a flush triggered by a later write. Transport exceptions
still propagate. Insertion IDs offer best-effort deduplication, not exactly-once
delivery. Callers must handle these failures and explicitly flush pending
records at shutdown; this in-memory adapter is not a durable audit sink.
