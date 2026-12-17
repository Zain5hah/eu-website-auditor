import type { AuditFinding, AuditRule, ScannedFile } from '../../types/audit.ts';
import {
  createFinding,
  extractEnclosingBlock,
  getLineAndColumn,
  isCodeFile,
  scanPatterns,
  stripCommentsPreserveLines,
  stripHtmlCommentsPreserveLines,
  type PatternSpec,
} from '../shared.ts';

const RULE_META = {
  ruleId: 'injection-idor-ssrf',
  unitName: 'injection-idor-ssrf',
  severity: 'CRITICAL' as const,
  owaspAsvs: 'V5.3 / V4.2 / V12.6 Injection, IDOR & SSRF',
  euStandard: 'EU Cyber Resilience Act' as const,
  category: 'access-control' as const,
};

const PATTERNS: PatternSpec[] = [
  {
    regex:
      /`[^`]*\b(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b[^`]*\$\{[^}]+\}[^`]*`|['"][^'"]*\b(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b[^'"]*['"]\s*\+\s*\w+/gi,
    title: 'SQL Injection via string concatenation or template interpolation',
    severity: 'CRITICAL',
    exploitScenario:
      'An attacker injects SQL syntax (e.g. \' OR 1=1 --) into the interpolated parameter to dump or modify the entire database.',
    fixCode: `// Use parameterized / prepared statements
const result = await db.query('SELECT id, title FROM orders WHERE id = $1 AND user_id = $2', [
  orderId,
  session.userId,
]);`,
    remediationSummary:
      'Replace SQL string concatenation and template interpolation with parameterized queries.',
  },
  {
    regex:
      /(?:fetch|axios(?:\.(?:get|post|put|delete|request))?|http\.get|https\.get|got(?:\.(?:get|post))?)\s*\(\s*(?:req\.(?:body|query|params)\.\w+|url|targetUrl)\s*(?:,|\))/g,
    title: 'Server-Side Request Forgery (SSRF) via unvalidated request URL',
    severity: 'CRITICAL',
    exploitScenario:
      'An attacker supplies http://169.254.169.254/latest/meta-data/ or internal service URLs to read cloud IAM credentials or scan internal networks.',
    fixCode: `// Enforce strict HTTPS + allowlisted hostname check before fetching
const parsed = new URL(inputUrl);
if (parsed.protocol !== 'https:' || !ALLOWED_HOSTS.has(parsed.hostname)) {
  throw new Error('Blocked disallowed outbound URL');
}`,
    remediationSummary:
      'Validate outbound URLs against an explicit protocol and hostname allowlist and block private/link-local IP ranges.',
  },
  {
    regex:
      /(?<![.\w])(?:child_process\s*\.\s*)?(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{[^}]+\}[^`]*`|[^)\n]*(?:\breq\.(?:body|query|params)\b|\+\s*\w+))|(?<![.\w])(?:child_process\s*\.\s*)?(?:spawn|spawnSync)\s*\([^;\n]*\bshell\s*:\s*true\b/g,
    title: 'OS Command Injection via unsanitized shell execution',
    severity: 'CRITICAL',
    owaspAsvs: 'V5.3.8 OS Command Injection',
    exploitScenario:
      'Interpolating request input into exec/execSync or spawn(..., { shell: true }) allows attackers to append shell metacharacters (; rm -rf / or && curl ...) and achieve remote code execution.',
    fixCode: `// Use execFile/spawn without shell: true and pass an argument array
import { execFile } from 'node:child_process';
execFile('/usr/bin/convert', [safeInputPath, safeOutputPath]);`,
    remediationSummary:
      'Avoid shell execution; use execFile/spawn with shell: false and strictly validated argument arrays.',
  },
];

const DANGEROUSLY_SET_INLINE_RE =
  /dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:\s*([^}]+)\}\}/g;
const DANGEROUSLY_SET_VAR_RE =
  /dangerouslySetInnerHTML\s*=\s*\{(\w+)\}/g;
const INNER_HTML_WRITE_RE =
  /\.innerHTML\s*=\s*([^;\n]+)|document\.write\s*\(/g;
const SANITIZER_CALL_RE = /\b(?:DOMPurify\.sanitize|sanitizeHtml|xss)\s*\(/;

const IDOR_ORM_CALL_RE =
  /\b(?:findById|findByPk|findUnique|findFirst|findOne|findOneAndUpdate|findByIdAndUpdate|findByIdAndDelete|deleteById)\s*\(/g;
const IDOR_DIRECT_ARG_RE = /^\(\s*req\.(?:params|query|body)\.\w+/;
const IDOR_KEYED_PARAM_RE =
  /\b(?:id|orderId|userId|invoiceId|accountId|documentId|fileId)\s*:\s*req\.(?:params|query|body)\.\w+/;

const OWNERSHIP_CHECK_RE =
  /\b(?:ownerId|userId|accountId|tenantId)\s*:\s*(?:req\.user|session|authUser)\.|authorizeOwnership|assertOwner|(?:===|!==|==|!=)\s*(?:req\.user|session|authUser)\./;

const PATH_TRAVERSAL_RE =
  /\bfs\.(?:readFile|readFileSync|writeFile|writeFileSync|createReadStream|unlink|unlinkSync|rm|rmSync|readdir|stat|statSync|access)\s*\([^;\n]*\b(?:req\.(?:params|query|body)|path\.(?:join|resolve)\s*\([^)\n]*\breq\.(?:params|query|body))|\bpath\.(?:join|resolve)\s*\([^;\n]*\breq\.(?:params|query|body)\.\w+/g;

const PATH_CONTAINMENT_RE =
  /path\.resolve\s*\([^)]*\)[\s\S]*\.startsWith\s*\(|path\.basename\s*\(/;

const OPEN_REDIRECT_RE =
  /\bres\.redirect\s*\(\s*(?:(?:301|302|303|307|308)\s*,\s*)?(?:req\.(?:query|body|params)\.\w+|`[^`]*\$\{[^}]*req\.(?:query|body|params))/g;

const REDIRECT_ALLOWLIST_RE =
  /ALLOWED_REDIRECT|ALLOWED_HOSTS|new\s+URL\s*\(|startsWith\s*\(\s*['"]\/['"]\s*\)/;

function extractBalancedParenArgs(text: string, openParenIdx: number): string | null {
  if (text[openParenIdx] !== '(') return null;
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  let inTemplate = false;
  const limit = Math.min(text.length, openParenIdx + 3000);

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
  return null;
}

export const injectionIdorSsrfRule: AuditRule = {
  id: RULE_META.ruleId,
  unitName: RULE_META.unitName,
  name: 'SQLi, XSS, IDOR, SSRF, Path Traversal & Command Injection Prevention',
  description:
    'Detects SQLi, unsanitized XSS sinks (exempting DOMPurify.sanitize), per-handler IDOR (including nested select/include queries), SSRF, OS command injection, path traversal, and open redirects.',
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
    if (!isCodeFile(file) && file.language !== 'html') return [];
    const cleaned = isCodeFile(file)
      ? stripCommentsPreserveLines(file.content)
      : stripHtmlCommentsPreserveLines(file.content);

    const findings = scanPatterns(file, cleaned, PATTERNS, RULE_META);
    const seenKeys = new Set<string>(findings.map((f) => `${f.title}:${f.line}`));

    const addFinding = (
      index: number,
      title: string,
      severity: AuditFinding['severity'],
      owaspAsvs: string,
      exploitScenario: string,
      fixCode: string,
      remediationSummary: string,
    ) => {
      const { line, column } = getLineAndColumn(cleaned, index);
      const key = `${title}:${line}`;
      if (seenKeys.has(key)) return;
      seenKeys.add(key);
      findings.push(
        createFinding({
          ...RULE_META,
          file,
          line,
          column,
          severity,
          owaspAsvs,
          title,
          exploitScenario,
          fixCode,
          remediationSummary,
          index: findings.length,
        }),
      );
    };

    // XSS checks (exempting DOMPurify.sanitize)
    const xssTitle = 'Cross-Site Scripting (XSS) sink via unescaped HTML injection';
    const xssExploit =
      'An attacker stores or reflects a <script> or onerror= payload that executes in victims’ browsers, stealing session tokens and performing actions as the user.';
    const xssFix = `// Render text safely via React JSX escaping or sanitize with DOMPurify allowlist
return <div className="bio" dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(userBio) }} />;`;
    const xssSummary =
      'Avoid unsanitized dangerouslySetInnerHTML, innerHTML, and document.write; use framework text escaping or DOMPurify.sanitize().';

    let match: RegExpExecArray | null;
    const inlineXssRe = new RegExp(DANGEROUSLY_SET_INLINE_RE.source, DANGEROUSLY_SET_INLINE_RE.flags);
    while ((match = inlineXssRe.exec(cleaned)) !== null) {
      if (SANITIZER_CALL_RE.test(match[1] ?? '')) continue;
      addFinding(match.index, xssTitle, 'HIGH', RULE_META.owaspAsvs, xssExploit, xssFix, xssSummary);
    }

    const varXssRe = new RegExp(DANGEROUSLY_SET_VAR_RE.source, DANGEROUSLY_SET_VAR_RE.flags);
    while ((match = varXssRe.exec(cleaned)) !== null) {
      const varName = match[1];
      const block = extractEnclosingBlock(cleaned, match.index);
      const safeVarAssign = new RegExp(
        `\\b${varName}\\b\\s*=\\s*\\{\\s*__html\\s*:\\s*(?:DOMPurify\\.sanitize|sanitizeHtml)\\s*\\(`,
      );
      if (safeVarAssign.test(block)) continue;
      addFinding(match.index, xssTitle, 'HIGH', RULE_META.owaspAsvs, xssExploit, xssFix, xssSummary);
    }

    const innerHtmlRe = new RegExp(INNER_HTML_WRITE_RE.source, INNER_HTML_WRITE_RE.flags);
    while ((match = innerHtmlRe.exec(cleaned)) !== null) {
      if (match[1] && SANITIZER_CALL_RE.test(match[1])) continue;
      addFinding(match.index, xssTitle, 'HIGH', RULE_META.owaspAsvs, xssExploit, xssFix, xssSummary);
    }

    if (!isCodeFile(file)) {
      return findings;
    }

    // Per-handler IDOR check with balanced call argument extraction (supports nested select/include)
    const idorRe = new RegExp(IDOR_ORM_CALL_RE.source, IDOR_ORM_CALL_RE.flags);
    while ((match = idorRe.exec(cleaned)) !== null) {
      const openParenIdx = match.index + match[0].length - 1;
      const argsText = extractBalancedParenArgs(cleaned, openParenIdx);
      if (!argsText) continue;
      if (!IDOR_DIRECT_ARG_RE.test(argsText) && !IDOR_KEYED_PARAM_RE.test(argsText)) {
        continue;
      }

      const block = extractEnclosingBlock(cleaned, match.index);
      if (OWNERSHIP_CHECK_RE.test(block)) continue;
      addFinding(
        match.index,
        'Insecure Direct Object Reference (IDOR) without ownership check',
        'HIGH',
        'V4.2 Access Control / IDOR',
        'An authenticated user modifies req.params.id, req.query.id, or req.body.id to read or modify another customer’s private record.',
        `// Scope query by both resource ID and authenticated owner ID
const order = await db.orders.findFirst({
  where: { id: req.params.id, userId: req.user.id },
});
if (!order) return res.status(404).json({ error: 'Not found' });`,
        'Scope every req.params/req.query/req.body resource lookup by the authenticated user/tenant ID inside that handler.',
      );
    }

    // Path Traversal check
    const pathRe = new RegExp(PATH_TRAVERSAL_RE.source, PATH_TRAVERSAL_RE.flags);
    while ((match = pathRe.exec(cleaned)) !== null) {
      const block = extractEnclosingBlock(cleaned, match.index);
      if (PATH_CONTAINMENT_RE.test(block)) continue;
      addFinding(
        match.index,
        'Path Traversal via unsanitized request path in filesystem operation',
        'HIGH',
        'V12.3 File & Path Validation',
        'An attacker passes ../../etc/passwd or ../../../.env in a request parameter to read or overwrite arbitrary files on the server.',
        `const safePath = path.resolve(UPLOAD_ROOT, path.basename(String(req.query.file ?? '')));
if (!safePath.startsWith(UPLOAD_ROOT + path.sep)) {
  return res.status(400).json({ error: 'Invalid file path' });
}`,
        'Canonicalize user-supplied filenames with path.basename/path.resolve and verify prefix containment inside the intended base directory.',
      );
    }

    // Open Redirect check
    const redirectRe = new RegExp(OPEN_REDIRECT_RE.source, OPEN_REDIRECT_RE.flags);
    while ((match = redirectRe.exec(cleaned)) !== null) {
      const block = extractEnclosingBlock(cleaned, match.index);
      if (REDIRECT_ALLOWLIST_RE.test(block)) continue;
      addFinding(
        match.index,
        'Unvalidated Open Redirect using client-controlled URL',
        'MEDIUM',
        'V5.1.5 Redirect Validation',
        'An attacker crafts a phishing link (?next=https://evil.example) using your trusted domain to redirect victims to a credential-harvesting site.',
        `const ALLOWED_REDIRECT_PATHS = new Set(['/dashboard', '/orders']);
const nextPath = ALLOWED_REDIRECT_PATHS.has(String(req.query.next)) ? String(req.query.next) : '/';
return res.redirect(nextPath);`,
        'Validate redirect targets against an allowlist of safe relative paths or trusted origins before calling res.redirect().',
      );
    }

    return findings;
  },
};
