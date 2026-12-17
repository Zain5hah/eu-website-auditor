import type { AuditFinding, AuditRule, ScannedFile } from '../../types/audit.ts';
import {
  createFinding,
  getLineAndColumn,
  isCodeFile,
  scanPatterns,
  stripCommentsPreserveLines,
  stripHtmlCommentsPreserveLines,
  type PatternSpec,
} from '../shared.ts';

const RULE_META = {
  ruleId: 'cors-csp-headers',
  unitName: 'cors-csp-headers',
  severity: 'HIGH' as const,
  owaspAsvs: 'V14.4 HTTP Security Headers',
  euStandard: 'NIS2' as const,
  category: 'gdpr-cra-hygiene' as const,
};

const PATTERNS: PatternSpec[] = [
  {
    regex:
      /(?:setHeader|header|set)\s*\(\s*['"`]Access-Control-Allow-Origin['"`]\s*,\s*['"`]\*['"`]|cors\s*\(\s*(?:\{[^}]*\borigin\s*:\s*(?:['"`]\*['"`]|true\b)[^}]*\}|\s*)\)/g,
    title: 'Wildcard or unrestricted CORS origin policy',
    severity: 'HIGH',
    exploitScenario:
      'Allowing any origin (*)—regardless of property order in cors({ credentials: true, origin: "*" })—lets malicious third-party sites read API responses via cross-origin requests.',
    fixCode: `const ALLOWED_ORIGINS = new Set(['https://app.example.eu']);
app.use(cors({
  origin: (origin, cb) => cb(null, !origin || ALLOWED_ORIGINS.has(origin)),
  credentials: true,
}));`,
    remediationSummary:
      'Replace wildcard CORS (*) with an explicit allowlist of trusted origins.',
  },
  {
    regex:
      /cors\s*\(\s*\{[^}]*\borigin\s*:\s*req\.headers(?:\.origin|\[['"`]origin['"`]\])[^}]*\}\s*\)|(?:setHeader|header|set)\s*\(\s*['"`]Access-Control-Allow-Origin['"`]\s*,\s*req\.headers(?:\.origin|\[['"`]origin['"`]\])/g,
    title: 'Dynamic CORS origin reflection trusts arbitrary request Origin header',
    severity: 'CRITICAL',
    exploitScenario:
      'Reflecting req.headers.origin directly into Access-Control-Allow-Origin (especially with credentials: true) lets any attacker domain make authenticated cross-origin requests and steal victim data.',
    fixCode: `const ALLOWED_ORIGINS = new Set(['https://app.example.eu']);
const reqOrigin = req.headers.origin;
if (reqOrigin && ALLOWED_ORIGINS.has(reqOrigin)) {
  res.setHeader('Access-Control-Allow-Origin', reqOrigin);
  res.setHeader('Vary', 'Origin');
}`,
    remediationSummary:
      'Validate req.headers.origin against an explicit allowlist before echoing it in Access-Control-Allow-Origin.',
  },
  {
    regex: /['"`]unsafe-inline['"`]|['"`]unsafe-eval['"`]/g,
    title: 'Unsafe Content-Security-Policy directive (unsafe-inline / unsafe-eval)',
    severity: 'HIGH',
    exploitScenario:
      'Permitting unsafe-inline or unsafe-eval neutralizes CSP XSS protections, allowing injected inline scripts or eval() payloads to execute freely.',
    fixCode: `res.setHeader(
  'Content-Security-Policy',
  "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
);`,
    remediationSummary:
      'Remove unsafe-inline and unsafe-eval from Content-Security-Policy and use nonces/hashes if needed.',
  },
];

const CSP_HEADER_SET_RE =
  /\b(?:res\.(?:setHeader|header|set)|reply\.header|headers\.set)\s*\(\s*(['"`])Content-Security-Policy\1\s*,/gi;

const CLICKJACKING_PROTECTION_RE = /\bX-Frame-Options\b|\bhelmet\s*\(/i;

function extractBalancedCallArgs(text: string, openParenIdx: number): string {
  if (text[openParenIdx] !== '(') return '';
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  let inTemplate = false;
  const limit = Math.min(text.length, openParenIdx + 2000);

  for (let i = openParenIdx; i < limit; i++) {
    const ch = text[i];
    if (inSingle) {
      if (ch === '\\') { i++; continue; }
      if (ch === "'") inSingle = false;
      continue;
    }
    if (inDouble) {
      if (ch === '\\') { i++; continue; }
      if (ch === '"') inDouble = false;
      continue;
    }
    if (inTemplate) {
      if (ch === '\\') { i++; continue; }
      if (ch === '`') inTemplate = false;
      continue;
    }
    if (ch === "'") { inSingle = true; continue; }
    if (ch === '"') { inDouble = true; continue; }
    if (ch === '`') { inTemplate = true; continue; }

    if (ch === '(') depth++;
    else if (ch === ')') {
      depth--;
      if (depth === 0) {
        return text.slice(openParenIdx, i + 1);
      }
    }
  }
  return text.slice(openParenIdx, limit);
}

export const corsCspHeadersRule: AuditRule = {
  id: RULE_META.ruleId,
  unitName: RULE_META.unitName,
  name: 'CORS & Content-Security-Policy Header Hardening',
  description:
    'Detects wildcard CORS policies (property-order independent), CORS origin reflection, unsafe CSP directives (unsafe-inline/unsafe-eval), missing clickjacking protection (frame-ancestors / X-Frame-Options), and missing Content-Security-Policy on HTML documents.',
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
    '.json',
  ],
  scan(file: ScannedFile): AuditFinding[] {
    if (!isCodeFile(file) && file.language !== 'html' && file.language !== 'json') {
      return [];
    }
    const cleaned = isCodeFile(file)
      ? stripCommentsPreserveLines(file.content)
      : file.language === 'html'
        ? stripHtmlCommentsPreserveLines(file.content)
        : file.content;

    const findings = scanPatterns(file, cleaned, PATTERNS, RULE_META);
    const seenKeys = new Set<string>(findings.map((f) => `${f.title}:${f.line}`));

    // Clickjacking protection check in header middleware setting Content-Security-Policy
    if (isCodeFile(file) && !CLICKJACKING_PROTECTION_RE.test(cleaned)) {
      const cspRe = new RegExp(CSP_HEADER_SET_RE.source, CSP_HEADER_SET_RE.flags);
      let match: RegExpExecArray | null;
      while ((match = cspRe.exec(cleaned)) !== null) {
        const openParenIdx = cleaned.indexOf('(', match.index);
        const callArgs = openParenIdx >= 0 ? extractBalancedCallArgs(cleaned, openParenIdx) : '';
        if (/\bframe-ancestors\b/i.test(callArgs)) {
          continue;
        }
        const { line, column } = getLineAndColumn(cleaned, match.index);
        const title = 'CSP header middleware missing clickjacking protection (frame-ancestors / X-Frame-Options)';
        const key = `${title}:${line}`;
        if (seenKeys.has(key)) continue;
        seenKeys.add(key);

        findings.push(
          createFinding({
            ...RULE_META,
            file,
            line,
            column,
            severity: 'MEDIUM',
            title,
            exploitScenario:
              'Setting Content-Security-Policy without frame-ancestors (and without X-Frame-Options or helmet) allows attackers to embed sensitive pages inside hidden iframes for clickjacking attacks.',
            fixCode: `res.setHeader(
  'Content-Security-Policy',
  "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
);`,
            remediationSummary:
              "Add frame-ancestors 'none' (or 'self') to Content-Security-Policy or set X-Frame-Options: DENY.",
            index: findings.length,
          }),
        );
      }
    }

    if (
      file.language === 'html' &&
      /<head\b/i.test(cleaned) &&
      !/Content-Security-Policy/i.test(cleaned)
    ) {
      const idx = cleaned.search(/<head\b/i);
      const { line, column } = getLineAndColumn(cleaned, idx);
      findings.push(
        createFinding({
          ...RULE_META,
          file,
          line,
          column,
          severity: 'MEDIUM',
          title: 'HTML document missing Content-Security-Policy meta/header',
          exploitScenario:
            'Without a Content-Security-Policy, any injected script or third-party supply-chain script can exfiltrate DOM data and session state.',
          fixCode: `<meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'" />`,
          remediationSummary:
            'Define a strict Content-Security-Policy header or meta tag for all HTML entrypoints.',
          index: findings.length,
        }),
      );
    }

    return findings;
  },
};
