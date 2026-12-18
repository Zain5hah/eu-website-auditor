import type { AuditFinding, AuditRule, ScannedFile } from '../../types/audit.ts';
import {
  createFinding,
  getLineAndColumn,
  isCodeFile,
  maskHtmlToInlineScriptsPreserveLines,
  scanPatterns,
  stripCommentsPreserveLines,
  stripHtmlCommentsPreserveLines,
  type PatternSpec,
} from '../shared.ts';

const RULE_META = {
  ruleId: 'pii-leakage',
  unitName: 'pii-leakage',
  severity: 'HIGH' as const,
  owaspAsvs: 'V7.1 / V8.2 Log & Sensitive Data Protection',
  euStandard: 'GDPR Art. 25/32' as const,
  category: 'gdpr-cra-hygiene' as const,
};

const CODE_PATTERNS: PatternSpec[] = [
  {
    regex:
      /(?:console\.(?:log|info|debug|warn|error)|logger\.(?:info|debug|warn|error))\s*\([^;\n]*\b(?:email|phone|phoneNumber|iban|ssn|taxId|address|street|password|passwd|creditCard|cardNumber)\b[^;\n]*\)/g,
    title: 'PII or credentials logged to console/application logs',
    severity: 'HIGH',
    exploitScenario:
      'Logging personal data (email, IBAN, SSN, address, password) persists unencrypted EU personal data into log aggregators and browser consoles in violation of GDPR Art. 25/32.',
    fixCode: `// Log only pseudonymous identifiers and masked metadata
console.info('User event processed', { userId: user.id, action: 'profile_updated' });`,
    remediationSummary:
      'Remove PII and credentials from console/logger calls; log only pseudonymous IDs.',
  },
  {
    regex:
      /(?:res\.(?:json|send)|reply\.send|(?:NextResponse|Response)\.json)\s*\(\s*(?:user|customer|account|profile|\{[^}]*\b(?:password|passwordHash|ssn|iban|taxId)\b[^}]*\})\s*(?:,|\))/g,
    title: 'Unmasked sensitive user/PII record returned directly in API response',
    severity: 'HIGH',
    exploitScenario:
      'Returning raw ORM user objects or unmasked SSN/IBAN/passwordHash fields via res.json, NextResponse.json, Response.json, or reply.send leaks sensitive personal data to clients and caches.',
    fixCode: `// Project only safe, masked DTO fields
return NextResponse.json({
  id: user.id,
  displayName: user.displayName,
  ibanLast4: user.iban.slice(-4),
});`,
    remediationSummary:
      'Return an explicit DTO that omits credentials and masks sensitive identifiers like IBAN/SSN.',
  },
  {
    regex:
      /(?:['"`][^'"`\n]*[?&](?:email|phone|iban|ssn|address|password)=|new\s+URLSearchParams\s*\(\s*\{[^}]*\b(?:email|phone|iban|ssn|password)\b)/g,
    title: 'PII or credentials placed in URL query parameters',
    severity: 'HIGH',
    exploitScenario:
      'Query parameters are recorded in browser history, proxy logs, analytics, and Referer headers, leaking personal data to third parties.',
    fixCode: `// Send personal data in encrypted HTTPS POST body, never in URL query params
await fetch('/api/customers/lookup', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ customerId }),
});`,
    remediationSummary:
      'Move PII out of URL query parameters and transmit via POST request bodies or opaque tokens.',
  },
  {
    regex:
      /(?:localStorage|sessionStorage)\.setItem\s*\(\s*(?:['"`][^'"`\n]*(?:email|ssn|iban|phone(?:[_-]?number)?|address|street|credit[_-]?card|card[_-]?number|tax[_-]?id)[^'"`\n]*['"`]\s*,|[^,)\n]+,\s*[^;\n]*\b(?:email|ssn|iban|phone|phoneNumber|address|street|creditCard|cardNumber|taxId)\b)/gi,
    title: 'Unencrypted PII stored in browser localStorage/sessionStorage',
    severity: 'HIGH',
    owaspAsvs: 'V8.2 Client-side Data Protection',
    exploitScenario:
      'Data saved in localStorage or sessionStorage is readable by any third-party script or XSS payload on the origin, exposing EU personal data.',
    fixCode: `// Keep PII in HttpOnly server-managed sessions and store only non-sensitive UI preferences
sessionStorage.setItem('uiLocale', 'de-DE');`,
    remediationSummary:
      'Never store PII (email, SSN, IBAN, phone, address, creditCard) in localStorage or sessionStorage.',
  },
];

const GET_FORM_RE = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi;
const METHOD_GET_RE = /\bmethod\s*=\s*(?:\{\s*)?['"`]get['"`]/i;
const FORM_PII_INPUT_RE =
  /<input\b[^>]*(?:\btype\s*=\s*['"`]password['"`]|\bname\s*=\s*['"`](?:email|phone|phoneNumber|iban|ssn|address|password|passwd|creditCard|cardNumber)['"`])/i;

function scanGetFormsWithPii(
  file: ScannedFile,
  cleanedContent: string,
  findings: AuditFinding[],
  seenKeys: Set<string>,
): void {
  const re = new RegExp(GET_FORM_RE.source, GET_FORM_RE.flags);
  let match: RegExpExecArray | null;
  while ((match = re.exec(cleanedContent)) !== null) {
    const attrs = match[1] ?? '';
    const body = match[2] ?? '';
    if (!METHOD_GET_RE.test(attrs) || !FORM_PII_INPUT_RE.test(body)) {
      continue;
    }
    const { line, column } = getLineAndColumn(cleanedContent, match.index);
    const title = 'HTML/JSX <form method="GET"> transmits PII or password fields in URL query string';
    const key = `${title}:${line}`;
    if (seenKeys.has(key)) continue;
    seenKeys.add(key);

    findings.push(
      createFinding({
        ...RULE_META,
        file,
        line,
        column,
        severity: 'HIGH',
        title,
        exploitScenario:
          'Submitting a form with method="GET" appends email, password, SSN, or IBAN inputs directly to the browser URL, exposing them in history, server access logs, and Referer headers.',
        fixCode: `<form method="POST" action="/api/account/submit">
  <!-- Sensitive fields transmitted in HTTPS request body -->
</form>`,
        remediationSummary:
          'Use method="POST" for any form collecting personal data or credentials.',
        index: findings.length,
      }),
    );
  }
}

export const piiLeakageRule: AuditRule = {
  id: RULE_META.ruleId,
  unitName: RULE_META.unitName,
  name: 'GDPR PII Leakage Prevention',
  description:
    'Detects PII (email, phone, IBAN, SSN, address, password) logged to console, returned unmasked in API responses (Express/Next/Fastify), stored in Web Storage, or submitted via GET forms/URL params.',
  category: RULE_META.category,
  severity: RULE_META.severity,
  owaspAsvs: RULE_META.owaspAsvs,
  euStandard: RULE_META.euStandard,
  supportedExtensions: [
    '.ts',
    '.tsx',
    '.js',
    '.jsx',
    '.mts',
    '.cts',
    '.mjs',
    '.cjs',
    '.html',
    '.htm',
  ],
  scan(file: ScannedFile): AuditFinding[] {
    if (file.language === 'html') {
      const cleanedHtml = stripHtmlCommentsPreserveLines(file.content);
      const inlineScriptCode = maskHtmlToInlineScriptsPreserveLines(file.content);
      const findings = scanPatterns(file, inlineScriptCode, CODE_PATTERNS, RULE_META);
      const seenKeys = new Set<string>(findings.map((f) => `${f.title}:${f.line}`));
      scanGetFormsWithPii(file, cleanedHtml, findings, seenKeys);
      return findings;
    }

    if (!isCodeFile(file)) return [];
    const cleaned = stripCommentsPreserveLines(file.content);
    const findings = scanPatterns(file, cleaned, CODE_PATTERNS, RULE_META);
    const seenKeys = new Set<string>(findings.map((f) => `${f.title}:${f.line}`));
    scanGetFormsWithPii(file, cleaned, findings, seenKeys);
    return findings;
  },
};
