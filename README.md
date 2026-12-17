# EU-Standard Website Auditor

**Live Web App:** https://zain5hah.github.io/eu-website-auditor/  
**Repository:** https://github.com/Zain5hah/eu-website-auditor

A **100% deterministic, zero-AI, zero-API-key** security, link-integrity, and EU compliance auditing web application built with TypeScript, React, Vite, and `acorn`.

Designed to audit AI-generated ("vibe-coded") websites, source repositories, and client-accessible live URLs directly in the browser without sending code or secrets to any external LLM or third-party proxy.

---

## Core Design Guarantees

- **Zero AI & Zero API Keys**: Every check runs deterministically via local AST parsing (`acorn`), regex/lexical scanners, route/link-graph analysis, supply-chain inspection, and unauthenticated browser `fetch`.
- **Mandatory EU & OWASP ASVS Tagging**: Every finding carries `severity` (`CRITICAL` | `HIGH` | `MEDIUM` | `LOW`), `owaspAsvs` section, `euStandard` (`GDPR Art. 25/32`, `EU Cyber Resilience Act`, `NIS2`, `PSD2`), exact file/line/snippet, exploit scenario, and concrete remediation code.
- **Proof-Fixture Verified**: Every rule unit is paired with both a `vulnerable.sample.*` fixture (`>= 1` expected finding) and a `secure.sample.*` fixture (`0` false positives across `ALL_RULES`).
- **Explicit Client-Side Live URL CORS Transparency**: When auditing a live website URL in the browser, the engine inspects all CORS-accessible HTML, scripts, stylesheets, headers, and same-origin links, and explicitly reports when browser CORS (`Access-Control-Allow-Origin` / `Access-Control-Expose-Headers`) blocks deeper inspection—never silently failing or reporting an unverified CORS-blocked target as `PASS`.

---

## Supported Input Sources

| Mode | How It Works |
|---|---|
| **Paste Code** | Paste JS, TS, TSX, JSX, HTML, SQL, `.env`, or `package.json` snippets for instant line-exact auditing. |
| **Upload `.zip` / Local Folder** | Unpacks `.zip` archives locally via `jszip` or scans selected project directories in-browser (skipping `node_modules`, build artifacts, and binaries). |
| **Public GitHub Repo** | Fetches repository file trees and raw file contents directly from GitHub public endpoints (zero API key required for public repos). |
| **Live Website URL** | Fetches the live HTML document, accessible `<script>` / `<link>` assets, exposed security headers, and probes same-origin `<a href>` links via browser `fetch`, explicitly flagging `accessible`, `partial-cors`, `cors-blocked`, or `network-error` states. |

---

## Security & Compliance Coverage

### 11 Deterministic Rule Units (`src/rules/`)

| # | Rule Unit | What It Detects | Primary Standards |
|---|---|---|---|
| 1 | `single-admin-rbac` | Dual/multi-admin creation without a per-handler single-admin lock, multi-admin allowlists, wildcard permissions, mass assignment of `role`/`isAdmin`, client-controlled role headers/storage, hardcoded admin backdoors, unguarded `/api/admin` routes | `OWASP ASVS V4.1`, `NIS2` |
| 2 | `customer-identity-collision` | Customer/account lookups, merges, updates, or SQL `LIKE`/`ILIKE` queries keyed on mutable shared fields (`name`, `fullName`, `address`, `phone`, `postalCode`, `dob`) or client-supplied `customerId`/`tenantId` spoofing | `OWASP ASVS V4.2`, `GDPR Art. 25/32` |
| 3 | `client-price-tampering` | Trusting client-supplied `price`, `total`, `amount`, `discount`, unvalidated `quantity` multipliers (negative/zero/fractional), and HTML/JSX hidden pricing `<input type="hidden">` fields | `OWASP ASVS V11.1 / V5.1`, `PSD2` |
| 4 | `payment-webhook-idempotency` | Per-handler missing cryptographic webhook signature verification (`constructEvent`/HMAC) and missing event `id` idempotency deduplication, plus trusting client payment status flags | `OWASP ASVS V13.2 / V11.1`, `PSD2` |
| 5 | `exposed-secrets` | Hardcoded Stripe (`sk_live_`, `whsec_`), AWS, GitHub, SendGrid (`SG.`), OpenAI (`sk-`), JWT `Bearer` tokens, DB credentials, and client-bundled `VITE_*_SECRET` / `NEXT_PUBLIC_*_SECRET` vars (while safely ignoring `.env.example`/`.env.sample`/`.env.template`) | `OWASP ASVS V2.10 / V6.4`, `GDPR Art. 25/32` |
| 6 | `pii-leakage` | Logging or returning raw PII (`email`, `iban`, `ssn`, `passwordHash`) in `res.json` / `NextResponse.json` / `Response.json` / `reply.send`, browser `localStorage`/`sessionStorage` PII storage, and `<form method="GET">` PII submission | `OWASP ASVS V7.1 / V8.3`, `GDPR Art. 25/32` |
| 7 | `injection-idor-ssrf` | SQL injection (concatenation/interpolation), unsanitized XSS (`dangerouslySetInnerHTML` without `DOMPurify.sanitize`, `innerHTML`, `document.write`), per-handler IDOR missing ownership checks, SSRF, Path Traversal, Command Injection, and Open Redirect | `OWASP ASVS V5.3 / V4.2 / V12.6`, `EU Cyber Resilience Act` |
| 8 | `cors-csp-headers` | Order-independent `cors({ origin: '*', credentials: true })`, dynamic CORS origin reflection (`req.headers.origin`), permissive CSP (`unsafe-inline` / `unsafe-eval` / `*`), and missing clickjacking protection (`frame-ancestors` / `X-Frame-Options`) | `OWASP ASVS V14.4 / V14.5`, `EU Cyber Resilience Act` |
| 9 | `missing-rate-limit` | Per-route missing rate-limiting middleware on `/login`, `/register`, `/reset-password`, `/mfa`, `/otp`, `/checkout`, `/transfer`, `/refund`, and `/api/admin` endpoints | `OWASP ASVS V2.2 / V11.1`, `NIS2` |
| 10 | `auth-session-security` | `jwt.decode()` without `verify()`, `algorithms: ['none']`, `ignoreExpiration: true`, plaintext/`md5`/`sha1` password handling, `Math.random()` tokens, insecure cookie flags (`httpOnly: false`, `secure: false`), and disabled TLS verification | `OWASP ASVS V2 / V3 / V9`, `NIS2` |
| 11 | `enterprise-breach-controls` | `eval()` / `new Function()` / `vm.runInNewContext()` / unsafe `yaml.load()`, prototype pollution (`target[key] = ...`), HTTP `err.stack` leakage, silent `catch {}` on security paths, and state-changing `GET` endpoints | `OWASP ASVS V5 / V7 / V10`, `EU Cyber Resilience Act`, `NIS2`, `GDPR Art. 25/32` |

### Link Graph & Package Integrity Engines (`src/engine/`)

- **Link Graph Checker (`linkGraphChecker.ts`)**:
  - `LINK-001`: Broken internal routes/files (source mode) or HTTP `>= 400` probed links (live-URL mode)
  - `LINK-002` / `LINK-004`: Mixed-content `http://` scripts, forms, iframes, and assets
  - `LINK-003`: Reverse tabnabbing (`target="_blank"` missing `rel="noopener"`)
  - `LINK-005`: Dangerous `javascript:` URI links (XSS risk)
- **Package Integrity Detector (`packageDetector.ts`)**:
  - `PKG-001`: Typosquatted npm packages (Levenshtein + known typosquat dictionary)
  - `PKG-002`: AI-hallucinated / slopsquatting package names
  - `PKG-003`: Unpinned (`*`, `latest`, `>=`) or unencrypted (`http://`, `git://`) dependency specifiers
  - `PKG-004`: Undeclared phantom imports absent from `package.json`
  - `PKG-005`: Suspicious `preinstall` / `install` / `postinstall` lifecycle scripts invoking shell downloaders or inline execution

---

## EU & OWASP ASVS Compliance Matrix

| EU Framework | Covered Controls in Auditor |
|---|---|
| **GDPR Art. 25 / Art. 32** | Privacy-by-design identity isolation (preventing customer name/address/phone collision), PII redaction in logs/responses/browser storage, secret hygiene, secure error handling |
| **EU Cyber Resilience Act (CRA)** | Secure-by-default headers (CORS/CSP/clickjacking), injection/XSS/SSRF/path-traversal/command-injection elimination, SBOM & dependency integrity, `javascript:` URI & tabnabbing protection |
| **NIS2 Directive** | Single-admin RBAC enforcement, authentication/JWT/session/TLS hardening, brute-force rate limiting, service link availability, incident-resilient exception handling |
| **PSD2 (SCA & Transaction Integrity)** | Server-side authoritative pricing & quantity validation, cryptographic payment webhook verification, atomic event idempotency |

---

## Quick Start

```bash
# 1. Install dependencies
npm install

# 2. Run the deterministic test suite (Vitest)
npm test

# 3. Typecheck and build the production bundle
npm run build

# 4. Start local development server
npm run dev
```

## Self-Audit & Preservation

See [`SELF_AUDIT.md`](./SELF_AUDIT.md) for the complete technical record of bugs, false-negative/false-positive gaps, and compliance enhancements resolved during the repository self-audit.

## License

Licensed under the [MIT License](./LICENSE).
