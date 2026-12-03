# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| 0.2.x   | Yes       |
| 0.1.x   | No        |

## Reporting a Vulnerability

**Do not report security vulnerabilities through public GitHub issues.**

To report a security vulnerability, please use the [GitHub Security Advisory](../../security/advisories/new) feature, or email the maintainer directly.

You should receive a response within 72 hours. If you do not, please follow up to ensure your message was received.

Please include:
- Description of the vulnerability
- Steps to reproduce
- Potential impact
- Suggested fix (if any)

## Disclosure Policy

- We will confirm receipt within 72 hours
- We will provide an initial assessment within 7 days
- We aim to release a patch within 30 days of confirmed vulnerability
- We will coordinate with you on the disclosure timeline
- Credit will be given in the release notes unless you prefer anonymity

## Notes on Scope

This library implements **AI agent policy enforcement** for FERPA, HIPAA, and GLBA regulated environments. The security surface is:
- Policy rule evaluation — logic determining whether an agent action is permitted or denied
- Input validation in compliance interceptors (data_category, actor_role, resource_id fields)
- Audit record generation and log output — ensure no PII or PHI leaks into log lines
- Policy bypass edge cases — conditions where enforcement might be silently skipped
- Optional dependency imports (lazy import safety for LLM agent framework integrations)

This library does **not** manage authentication, network access, or cryptography directly. Integrating applications are responsible for securing LLM API keys, agent runtime credentials, and user identity context.

**Regulatory Note:** If you discover a bypass in FERPA, HIPAA, or GLBA policy enforcement logic — even theoretical — treat it as a **critical** vulnerability and report immediately via the Security Advisory channel. Do not publish proof-of-concept code publicly.

## Dependency review for this release

CrewAI is installable again as the `crewai` extra (`crewai>=1.15.42,<1.16`, Python `<3.14`). ChromaDB is not part of that extra. On 3 December 2026, `pip-audit` with no CVE ignore list reported no known vulnerabilities for:

- crewai 1.15.48 (ChromaDB absent, `opentelemetry-api` 1.45.3) on Python 3.12.3 and, after upgrading the audit environment's own setuptools off 79.0.1, on Python 3.11.18
- google-adk 2.15.1 (`opentelemetry-api` 1.45.2) on the same two interpreters, with the same setuptools note on 3.11
- langchain 1.5.2 (`langchain-core` 1.9.0) on Python 3.12.3
- the combined `all` extra, including CrewAI and Google ADK, on Python 3.12.3

The only 3.11 findings were the virtual environment's installer, setuptools 79.0.1 (PYSEC-2026-3447 and GHSA-xmj3-9gf7-h52w), which is not a CrewAI or ADK requirement. The 3.11 combined `all` resolution was not scanned. A clear scan does not establish absence of vulnerabilities or deployment security.

Do not install `crewai[chromadb]`. Chromadb 1.5.9 remains outside this extra.

Python 3.10 is no longer a supported cell: it reached end of life on 1 October 2026. Re-audit extras on each supported Python before treating a new SDK release as qualified. Record package versions and unresolved findings. Third-party attribution, licenses and history are preserved.

## Legacy AutoGen install quarantine (0.47.0)

The `autogen` extra is removed. The advertised pyautogen 0.4 minimum brings DiskCache with unresolved advisories, and current pyautogen releases target a different AgentChat API. `microsoft/autogen` is archived, so it receives no security fixes. Wrappers emit `DeprecationWarning` and remain callable. The supported path is Microsoft Agent Framework (`maf` extra, `PolicyMiddleware.as_native()`). Do not treat an unknown-extra pip warning as SDK installation. No licenses or third-party history are removed. The AutoGen extra is not a restoration candidate while the project is archived.
