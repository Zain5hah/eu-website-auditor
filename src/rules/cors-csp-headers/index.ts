import type { AuditFinding, AuditRule, ScannedFile } from '../../types/audit.ts';
import {
  analyzeCspPolicy,
  createFinding,
  getLineAndColumn,
  isCodeFile,
  parseCspDirectives,
  parseHelmetCspObject,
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
];

const CSP_HEADER_SET_RE =
  /\b(?:res\.(?:setHeader|header|set)|reply\.header|headers\.set)\s*\(\s*(['"`])Content-Security-Policy\1\s*,/gi;

const CSP_PROPERTY_RE =
  /['"`]Content-Security-Policy['"`]\s*:\s*(['"`])([\s\S]*?)\1/gi;

const HELMET_DIRECTIVES_RE = /\bdirectives\s*:\s*\{/g;
const META_TAG_RE = /<meta\b((?:[^>"']|"[^"]*"|'[^']*')*)>/gi;
const STANDALONE_CSP_STRING_RE =
  /(['"`])([^'"`\n]*(?:default-src|script-src|style-src|object-src|base-uri|frame-ancestors)[^'"`\n]*)\1/gi;

const CLICKJACKING_PROTECTION_RE = /\bX-Frame-Options\b|\bhelmet\s*\(/i;

function extractBalancedDelimited(
  text: string,
  openIdx: number,
  openChar: string,
  closeChar: string,
  maxLen = 3000,
): string {
  if (text[openIdx] !== openChar) return '';
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  let inTemplate = false;
  const limit = Math.min(text.length, openIdx + maxLen);

  for (let i = openIdx; i < limit; i++) {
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

    if (ch === openChar) depth++;
    else if (ch === closeChar) {
      depth--;
      if (depth === 0) {
        return text.slice(openIdx, i + 1);
      }
    }
  }
  return text.slice(openIdx, limit);
}

function extractStringLiteralsFromArg(argText: string): string {
  const parts: string[] = [];
  const strRe = /'([^'\\]*(?:\\.[^'\\]*)*)'|"([^"\\]*(?:\\.[^"\\]*)*)"|`([^`\\]*(?:\\.[^`\\]*)*)`/g;
  let m: RegExpExecArray | null;
  while ((m = strRe.exec(argText)) !== null) {
    const val = (m[1] ?? m[2] ?? m[3] ?? '').trim();
    if (val) parts.push(val);
  }
  return parts.join(' ');
}

function splitSecondArgFromCall(callArgs: string): string {
  const inner = callArgs.startsWith('(') && callArgs.endsWith(')')
    ? callArgs.slice(1, -1)
    : callArgs;
  let inSingle = false;
  let inDouble = false;
  let inTemplate = false;
  let depth = 0;
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i];
    if (inSingle) { if (ch === '\\') { i++; continue; } if (ch === "'") inSingle = false; continue; }
    if (inDouble) { if (ch === '\\') { i++; continue; } if (ch === '"') inDouble = false; continue; }
    if (inTemplate) { if (ch === '\\') { i++; continue; } if (ch === '`') inTemplate = false; continue; }
    if (ch === "'") inSingle = true;
    else if (ch === '"') inDouble = true;
    else if (ch === '`') inTemplate = true;
    else if (ch === '(' || ch === '{' || ch === '[') depth++;
    else if (ch === ')' || ch === '}' || ch === ']') depth = Math.max(0, depth - 1);
    else if (ch === ',' && depth === 0) {
      return inner.slice(i + 1).trim();
    }
  }
  return '';
}

function collectHtmlCspContext(cleanedHtml: string): {
  hasInlineScript: boolean;
  hasInlineHandlers: boolean;
  scriptCdns: string[];
  styleCdns: string[];
} {
  const hasInlineScript =
    /<script\b(?![^>]*\bsrc\s*=)[^>]*>[\s\S]*?<\/script>/i.test(cleanedHtml);
  const htmlOutsideScripts = cleanedHtml.replace(
    /<script\b[^>]*>[\s\S]*?<\/script>/gi,
    '',
  );
  const hasInlineHandlers = /<[a-zA-Z][^>]*\bon[a-z]+\s*=/i.test(htmlOutsideScripts);

  const scriptCdns = new Set<string>();
  const styleCdns = new Set<string>();

  const scriptSrcRe = /<script\b[^>]*\bsrc\s*=\s*['"](https:\/\/[^/'">\s]+)/gi;
  let m: RegExpExecArray | null;
  while ((m = scriptSrcRe.exec(cleanedHtml)) !== null) {
    scriptCdns.add(m[1]);
  }

  const linkHrefRe = /<link\b[^>]*\bhref\s*=\s*['"](https:\/\/[^/'">\s]+)/gi;
  while ((m = linkHrefRe.exec(cleanedHtml)) !== null) {
    styleCdns.add(m[1]);
  }

  return {
    hasInlineScript,
    hasInlineHandlers,
    scriptCdns: Array.from(scriptCdns).slice(0, 4),
    styleCdns: Array.from(styleCdns).slice(0, 4),
  };
}

export const corsCspHeadersRule: AuditRule = {
  id: RULE_META.ruleId,
  unitName: RULE_META.unitName,
  name: 'CORS & Content-Security-Policy Header Hardening',
  description:
    'Detects wildcard CORS policies (property-order independent), CORS origin reflection, directive-calibrated unsafe CSP directives (string headers, meta tags, and helmet objects), missing clickjacking protection (frame-ancestors / X-Frame-Options), and missing Content-Security-Policy on HTML documents.',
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
    const analyzedCspLines = new Set<number>();

    const emitCspIssues = (index: number, directives: Map<string, string[]>) => {
      const { line, column } = getLineAndColumn(cleaned, index);
      analyzedCspLines.add(line);
      const issues = analyzeCspPolicy(directives);
      for (const issue of issues) {
        const key = `${issue.title}:${line}`;
        if (seenKeys.has(key)) continue;
        seenKeys.add(key);
        findings.push(
          createFinding({
            ...RULE_META,
            file,
            line,
            column,
            severity: issue.severity,
            title: issue.title,
            exploitScenario: issue.exploitScenario,
            fixCode: issue.fixCode,
            remediationSummary: issue.remediationSummary,
            index: findings.length,
          }),
        );
      }
    };

    // 1. HTML / JSX <meta http-equiv="Content-Security-Policy" content="...">
    if (file.language === 'html' || file.language === 'tsx' || file.language === 'jsx') {
      const metaRe = new RegExp(META_TAG_RE.source, META_TAG_RE.flags);
      let match: RegExpExecArray | null;
      while ((match = metaRe.exec(cleaned)) !== null) {
        const attrs = match[1] ?? '';
        if (!/\bhttp-equiv\s*=\s*['"]Content-Security-Policy['"]/i.test(attrs)) {
          continue;
        }
        const contentMatch = /\bcontent\s*=\s*(?:"([^"]*)"|'([^']*)')/i.exec(attrs);
        const policy = contentMatch?.[1] ?? contentMatch?.[2] ?? '';
        if (policy.trim()) {
          emitCspIssues(match.index, parseCspDirectives(policy));
        }
      }
    }

    // 2. Code header middleware & Helmet CSP analysis + clickjacking check
    if (isCodeFile(file)) {
      const hasClickjackingGuard = CLICKJACKING_PROTECTION_RE.test(cleaned);
      const cspRe = new RegExp(CSP_HEADER_SET_RE.source, CSP_HEADER_SET_RE.flags);
      let match: RegExpExecArray | null;
      while ((match = cspRe.exec(cleaned)) !== null) {
        const openParenIdx = cleaned.indexOf('(', match.index);
        const callArgs = openParenIdx >= 0
          ? extractBalancedDelimited(cleaned, openParenIdx, '(', ')')
          : '';

        const policyArg = splitSecondArgFromCall(callArgs);
        const policyStr = extractStringLiteralsFromArg(policyArg);
        if (policyStr) {
          emitCspIssues(match.index, parseCspDirectives(policyStr));
        }

        if (!hasClickjackingGuard && !/\bframe-ancestors\b/i.test(callArgs)) {
          const { line, column } = getLineAndColumn(cleaned, match.index);
          const title = 'CSP header middleware missing clickjacking protection (frame-ancestors / X-Frame-Options)';
          const key = `${title}:${line}`;
          if (!seenKeys.has(key)) {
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
      }

      // 2b. Object literal 'Content-Security-Policy': "..."
      const propRe = new RegExp(CSP_PROPERTY_RE.source, CSP_PROPERTY_RE.flags);
      while ((match = propRe.exec(cleaned)) !== null) {
        const policy = match[2] ?? '';
        if (policy.trim()) {
          emitCspIssues(match.index, parseCspDirectives(policy));
        }
      }

      // 2c. Helmet directives: { defaultSrc: [...], scriptSrc: [...], ... }
      const helmetRe = new RegExp(HELMET_DIRECTIVES_RE.source, HELMET_DIRECTIVES_RE.flags);
      while ((match = helmetRe.exec(cleaned)) !== null) {
        const openBraceIdx = cleaned.indexOf('{', match.index);
        if (openBraceIdx < 0) continue;
        const objText = extractBalancedDelimited(cleaned, openBraceIdx, '{', '}');
        if (objText) {
          emitCspIssues(match.index, parseHelmetCspObject(objText));
        }
      }

      // 2d. Standalone CSP policy string literals (e.g. const csp = "default-src 'self' 'unsafe-inline'")
      const standaloneRe = new RegExp(
        STANDALONE_CSP_STRING_RE.source,
        STANDALONE_CSP_STRING_RE.flags,
      );
      while ((match = standaloneRe.exec(cleaned)) !== null) {
        const { line } = getLineAndColumn(cleaned, match.index);
        if (analyzedCspLines.has(line)) continue;
        const policy = match[2] ?? '';
        if (/unsafe-inline|unsafe-eval/i.test(policy)) {
          emitCspIssues(match.index, parseCspDirectives(policy));
        }
      }
    }

    // 3. Context-aware Missing CSP on HTML <head>
    if (
      file.language === 'html' &&
      /<head\b/i.test(cleaned) &&
      !/Content-Security-Policy/i.test(cleaned)
    ) {
      const idx = cleaned.search(/<head\b/i);
      const { line, column } = getLineAndColumn(cleaned, idx);
      const ctx = collectHtmlCspContext(cleaned);

      const scriptSources = ["'self'"];
      if (ctx.hasInlineScript || ctx.hasInlineHandlers) {
        scriptSources.push("'nonce-<random>'");
      }
      scriptSources.push(...ctx.scriptCdns);

      const styleSources = ["'self'"];
      styleSources.push(...ctx.styleCdns);

      const policyExample = `default-src 'self'; script-src ${scriptSources.join(' ')}; style-src ${styleSources.join(' ')}; object-src 'none'; base-uri 'self'`;
      const fixNotes: string[] = [];
      if (ctx.hasInlineScript || ctx.hasInlineHandlers) {
        fixNotes.push(
          "<!-- Inline scripts/handlers detected: authorize inline <script nonce=\"...\"> blocks with per-request nonces or SHA-256 hashes ('sha256-...') instead of 'unsafe-inline', and move inline on*= handlers to addEventListener(). -->",
        );
      }
      const allCdns = Array.from(new Set([...ctx.scriptCdns, ...ctx.styleCdns]));
      if (allCdns.length > 0) {
        fixNotes.push(
          `<!-- External CDN origins detected (${allCdns.join(', ')}): explicitly allowlist only trusted CDN origins and pair with Subresource Integrity (integrity="sha384-..."). -->`,
        );
      }

      const fixCode = [
        ...fixNotes,
        `<meta http-equiv="Content-Security-Policy" content="${policyExample}" />`,
      ].join('\n');

      const summaryParts = [
        'Define a strict Content-Security-Policy header (preferred, enabling frame-ancestors) or meta tag for all HTML entrypoints.',
      ];
      if (ctx.hasInlineScript || ctx.hasInlineHandlers) {
        summaryParts.push(
          "Because inline <script> or inline on*= event handlers are present, use cryptographic nonces ('nonce-...') or SHA-256 hashes ('sha256-...') and migrate inline handlers to external listeners rather than enabling 'unsafe-inline'.",
        );
      }
      if (allCdns.length > 0) {
        summaryParts.push(
          `Explicitly allowlist required external CDN origins (${allCdns.join(', ')}) in script-src/style-src instead of wildcards (*).`,
        );
      }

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
          fixCode,
          remediationSummary: summaryParts.join(' '),
          index: findings.length,
        }),
      );
    }

    return findings;
  },
};
