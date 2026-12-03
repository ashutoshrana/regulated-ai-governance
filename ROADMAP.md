# Roadmap

This roadmap supersedes historical future-version labels that fell behind source
releases. Source versions do not imply PyPI or GitHub release publication.

## Implemented in the reliability branch

- Immutable audit snapshots and independent serialization.
- Required audit sink configuration and optional execution outcome records.
- Correlated failure semantics with regression checks.
- Explicit control evidence and applicability guidance.

## Adoption validation

- Run the cross-repository synthetic service workflow on supported dependencies.
- Validate application-specific durable audit sinks and redaction requirements.
- Collect reproducible external integration reports; no external adoption is claimed.

## Expansion gate

Add a framework or jurisdiction only with a concrete use case, authoritative
control mapping, real integration tests, and a maintainer for version drift.

Colorado SB26-189 passed this gate on 3 December 2026 as a metadata check:
consequential-decision notice, a 30-day adverse-outcome explanation, human
review on request, and 3-year retention, each dated 1 January 2027. Sources
are the enacted bill, the General Assembly summary, and the Attorney General
rulemaking page. Tests live in `tests/test_colorado_admt.py`. The 19 November
2026 rules were adopted but not yet final, so rule text is not encoded.
Example 30's SB 24-205 filter stays as a superseded historical predicate.
Version drift is tracked in `docs/SOURCES.md` (status date 3 December 2026).
