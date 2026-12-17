---
name: security-audit-unit
description: Build and verify deterministic static-analysis security rules for the EU-Standard Website Auditor web app.
---

# Security Audit Unit

## Instructions

1. **Local Deterministic Implementation**: Implement each rule parser locally in `src/rules/<unit-name>/` with zero network dependencies (using local AST/static analysis, regex signatures, and route/dependency graph checks).
2. **Structured Finding Output**: Output exact file path, line number, exploit scenario, EU/OWASP tag (severity, OWASP ASVS category, and EU standard reference: `GDPR Art. 25/32`, `EU Cyber Resilience Act`, `NIS2`, or `PSD2`), and copy-paste fix code.
3. **Proof Fixtures & Verification**: Create vulnerable (`vulnerable.sample.*`) and patched (`secure.sample.*`) test fixtures under `tests/fixtures/<unit-name>/` and verify 100% detection with 0 false positives before finishing.
