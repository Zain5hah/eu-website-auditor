# AGENTS.md

## Project Overview
EU-Standard Website Auditor — deterministic static-analysis security and compliance auditing web application.

## Mandatory Rules

1. **Zero External AI/API Keys**: Every code, link, RBAC, and transaction audit MUST run deterministically using local AST/static analysis, regex signatures, and route/dependency graph checks. Never add external LLM APIs or paid keys.
2. **EU & Enterprise Compliance Mapping**: Tag every finding with:
   - Severity: `CRITICAL`, `HIGH`, `MEDIUM`, or `LOW`
   - OWASP ASVS category
   - EU standard reference (`GDPR Art. 25/32`, `EU Cyber Resilience Act`, `NIS2`, or `PSD2`)
3. **Mandatory Proof Fixtures**: Every security audit rule must include:
   - A `vulnerable.sample.*` file (must trigger detection)
   - A `secure.sample.*` file (must pass with 0 false positives)
