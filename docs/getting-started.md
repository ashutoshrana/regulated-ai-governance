# Getting started with regulated-ai-governance

Start with a local action-policy test. It needs no model, SDK, credentials, or real records.

## 1. Install

```bash
python -m pip install 'regulated-ai-governance>=0.48.0'
```

Core requires Python 3.11 or later. Python 3.10 is end of life. For optional framework integrations, check the
[installation matrix](../MIGRATION.md) before choosing an extra. The CrewAI extra is restored without ChromaDB.
The legacy AutoGen extra is not offered; those wrappers are deprecated in favor of Microsoft Agent Framework.

## 2. Check a permitted and a denied action

The application supplies the verified actor identity and the policy. This example
uses an in-memory audit sink, so it demonstrates event ordering without claiming
durable storage.

```python
from regulated_ai_governance import ActionPolicy, GovernedActionGuard

records = []
case_rows = []

guard = GovernedActionGuard(
    ActionPolicy(allowed_actions={"create_case"}),
    regulation="application-policy",
    actor_id="synthetic-actor",
    audit_sink=records.append,
    require_audit=True,
    audit_execution=True,
    raise_on_deny=True,
)

guard.guard("create_case", lambda: case_rows.append("synthetic-case"))
try:
    guard.guard("archive_case", lambda: case_rows.clear())
except PermissionError:
    pass
else:
    raise AssertionError("The unlisted action should be denied")

assert case_rows == ["synthetic-case"]
assert [record.event_type for record in records] == ["decision", "execution", "decision"]
assert records[0].correlation_id == records[1].correlation_id
assert not records[2].permitted
```

The allow path records a decision before executing and a separate execution
outcome afterward. The blocked path records a decision without invoking the
callback. The application is responsible for routing protected calls through the
guard, binding the actor to its authenticated session, and retaining only approved
audit metadata. A policy decision does not establish regulatory compliance.

See [audit guarantees](AUDIT_GUARANTEES.md) for required audit delivery,
execution failures, and how to handle uncertainty before retrying an action.

## 3. Pick the integration boundary

- Use [multi-framework orchestration](../examples/03_multi_framework_orchestration.py)
  when one action must pass more than one configured policy.
- Use the [governance skill example](../examples/04_governance_audit_skill.py) for the
  higher-level API. Action-level retrieval authorization does not determine which
  individual records the requester should see.
- Review the [adapter notes](AUDIT_GUARANTEES.md) before wiring a framework SDK.
  A post-retrieval filter can control downstream delivery but cannot prevent an
  earlier read.

## 4. Run the repository checks

From a checkout, in a virtual environment:

```bash
python -m pip install -e '.[dev]'
python -m pytest -q
```

Core and optional SDK checks run separately in [CI](../.github/workflows/ci.yml).
A skipped SDK-specific test is not evidence that the SDK was exercised.

## See also

- [API reference](api-reference.md)
- [Jurisdiction coverage](../README.md#jurisdiction-and-regulation-coverage-matrix)
- [Architecture decision records](adr/)
- [Retrieval-layer filters](https://github.com/ashutoshrana/enterprise-rag-patterns)
