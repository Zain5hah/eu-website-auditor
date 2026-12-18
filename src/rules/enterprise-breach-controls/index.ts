import type { AuditFinding, AuditRule, ScannedFile } from '../../types/audit.ts';
import {
  createFinding,
  extractEnclosingBlock,
  getLineAndColumn,
  isCodeFile,
  maskHtmlToInlineScriptsPreserveLines,
  scanPatterns,
  stripCommentsPreserveLines,
  type PatternSpec,
} from '../shared.ts';

const RULE_META = {
  ruleId: 'enterprise-breach-controls',
  unitName: 'enterprise-breach-controls',
  severity: 'CRITICAL' as const,
  owaspAsvs: 'V5.2 / V7.4 / V10.3 Breach & Resilience Controls',
  euStandard: 'EU Cyber Resilience Act' as const,
  category: 'gdpr-cra-hygiene' as const,
};

const PATTERNS: PatternSpec[] = [
  {
    regex:
      /(?<![.\w])eval\s*\(|\bnew\s+Function\s*\(|\bvm\.runIn(?:New)?Context\s*\(|\byaml\.load\s*\((?![^)\n]*(?:JSON_SCHEMA|CORE_SCHEMA|FAILSAFE_SCHEMA))/g,
    title: 'Dynamic code execution or unsafe YAML deserialization sink',
    severity: 'CRITICAL',
    owaspAsvs: 'V5.2 / V5.5 Code Injection & Deserialization',
    euStandard: 'EU Cyber Resilience Act',
    exploitScenario:
      'Passing untrusted strings into eval(), new Function(), vm.runInNewContext(), or unsafe yaml.load() allows arbitrary JavaScript execution on the server or client.',
    fixCode: `// Parse structured data strictly with JSON.parse + schema validation (e.g. Zod)
const parsed = ConfigSchema.parse(JSON.parse(rawInput));`,
    remediationSummary:
      'Eliminate eval/new Function/vm.runInNewContext and replace unsafe yaml.load() with JSON.parse or safe YAML schemas.',
  },
  {
    regex:
      /(?<![.\w$])(?:(?:window|globalThis)\s*\.\s*)?set(?:Timeout|Interval)\s*\(\s*(?:'[^'\n]*'|"[^"\n]*"|`[^`]*`)/g,
    title: 'String-based setTimeout/setInterval enables arbitrary code execution',
    severity: 'CRITICAL',
    owaspAsvs: 'V5.2 / V5.5 Code Injection',
    euStandard: 'EU Cyber Resilience Act',
    exploitScenario:
      'Passing a string literal or template literal to setTimeout() or setInterval() invokes implicit eval(), enabling arbitrary JavaScript execution and bypassing strict CSP.',
    fixCode: `// Pass a function reference instead of a code string
setTimeout(() => {
  refreshSessionStatus();
}, 1000);`,
    remediationSummary:
      'Replace string arguments in setTimeout() and setInterval() with function callbacks.',
  },
  {
    regex:
      /(?:res\.(?:json|send|status\s*\([^)]*\)\.(?:json|send))|reply\.send|(?:NextResponse|Response)\.json)\s*\([^;\n]*\b(?:err|error|e|exception)\.(?:stack|stackTrace)\b/g,
    title: 'Verbose error stack trace disclosed in HTTP response',
    severity: 'MEDIUM',
    owaspAsvs: 'V7.4 Error Handling & Information Leakage',
    euStandard: 'GDPR Art. 25/32',
    exploitScenario:
      'Returning err.stack in API responses reveals internal file paths, dependency versions, and code structure that aid targeted exploitation.',
    fixCode: `// Log full diagnostics internally and return an opaque correlation ID to clients
return res.status(500).json({ error: 'Internal server error', requestId: req.id });`,
    remediationSummary:
      'Never serialize err.stack into HTTP responses; return generic error messages with a correlation ID.',
  },
  {
    regex:
      /(?:app|router|server|fastify)\.get\s*\(\s*['"`][^'"`]*\/(?:delete|remove|transfer|promote|refund|approve|ban|disable|withdraw)(?:\/[^'"`]*)?['"`]/gi,
    title: 'State-changing operation exposed over HTTP GET endpoint',
    severity: 'HIGH',
    owaspAsvs: 'V4.2 / V13.1 Safe HTTP Methods (CSRF)',
    euStandard: 'PSD2',
    exploitScenario:
      'Exposing delete, transfer, promote, or refund mutations over GET lets attackers trigger unauthorized actions via a simple <img> tag, link prefetch, or CSRF.',
    fixCode: `// Use POST/DELETE with CSRF protection and authentication
router.post('/api/orders/:id/refund', csrfProtection, requireAuth, refundHandler);`,
    remediationSummary:
      'Move all state-changing operations from GET to POST/PUT/PATCH/DELETE protected with CSRF and authentication.',
  },
];

const PROTO_POLLUTION_RE =
  /\b(?:target|dest|dst|merged|out|output|result|config|obj)\s*\[\s*(?!(?:i|j|idx|index)\b)([a-zA-Z_$][\w$]*)\s*\]\s*=\s*(?:source|src|input|obj|payload|data|patch|updates|req\.body|req\.query)\s*\[\s*\1\s*\]|\b\w+\s*\[\s*(?:k|key|prop|attr|field)\s*\]\s*=\s*(?:source|src|input|obj|payload|data|patch|req\.body|req\.query)\s*\[\s*(?:k|key|prop|attr|field)\s*\]|\b\w+\s*\[\s*\w+\s*\]\s*\[\s*\w+\s*\]\s*=\s*(?:req\.body|req\.query|input|payload|val|value)\b/g;

const PROTO_GUARD_RE = /__proto__|constructor|prototype|Object\.hasOwn|hasOwnProperty/;

const EMPTY_CATCH_RE = /\btry\s*\{/g;
const CRITICAL_SECURITY_OP_RE =
  /\b(?:verify|auth|constructEvent|payment|charge|jwt|password|signature|permission|decrypt)\b/i;

const REGEX_PREFIX_KEYWORDS = new Set([
  'return',
  'throw',
  'case',
  'in',
  'of',
  'typeof',
  'void',
  'delete',
  'await',
  'yield',
  'else',
  'do',
  'new',
  'export',
  'default',
  'instanceof',
]);

const REGEX_PREFIX_CHARS = new Set([
  '=',
  '(',
  '[',
  ',',
  ':',
  ';',
  '!',
  '&',
  '|',
  '?',
  '{',
  '}',
  '~',
  '^',
  '%',
  '<',
  '>',
  '+',
  '-',
  '*',
]);

function extractMatchingBraceBody(
  content: string,
  openBraceIdx: number,
): { body: string; closeIdx: number } | null {
  if (content[openBraceIdx] !== '{') return null;

  type Mode =
    | { kind: 'code'; braceDepth: number }
    | { kind: 'single' }
    | { kind: 'double' }
    | { kind: 'template' };

  const modeStack: Mode[] = [{ kind: 'code', braceDepth: 0 }];
  let canStartRegex = true;
  let prevNonWsChar = '';
  let totalDepth = 0;
  let i = openBraceIdx;
  const len = content.length;

  while (i < len) {
    const mode = modeStack[modeStack.length - 1];
    const ch = content[i];
    const next = content[i + 1] ?? '';

    if (mode.kind === 'single') {
      if (ch === '\\' && i + 1 < len) { i += 2; continue; }
      if (ch === "'" || ch === '\n') {
        modeStack.pop();
        canStartRegex = ch === '\n';
        if (ch === "'") prevNonWsChar = "'";
      }
      i++;
      continue;
    }

    if (mode.kind === 'double') {
      if (ch === '\\' && i + 1 < len) { i += 2; continue; }
      if (ch === '"' || ch === '\n') {
        modeStack.pop();
        canStartRegex = ch === '\n';
        if (ch === '"') prevNonWsChar = '"';
      }
      i++;
      continue;
    }

    if (mode.kind === 'template') {
      if (ch === '\\' && i + 1 < len) { i += 2; continue; }
      if (ch === '$' && next === '{') {
        i += 2;
        modeStack.push({ kind: 'code', braceDepth: 0 });
        canStartRegex = true;
        prevNonWsChar = '{';
        continue;
      }
      if (ch === '`') {
        modeStack.pop();
        canStartRegex = false;
        prevNonWsChar = '`';
      }
      i++;
      continue;
    }

    if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n') {
      i++;
      continue;
    }

    const isJsxSelfClose = next === '>' && content[i + 2] !== '/';
    if (ch === '/' && canStartRegex && !isJsxSelfClose) {
      i++;
      let inCharClass = false;
      while (i < len) {
        const rc = content[i];
        if (rc === '\n' || rc === '\r') break;
        if (rc === '\\' && i + 1 < len && content[i + 1] !== '\n' && content[i + 1] !== '\r') {
          i += 2;
          continue;
        }
        if (rc === '[' && !inCharClass) inCharClass = true;
        else if (rc === ']' && inCharClass) inCharClass = false;
        else if (rc === '/' && !inCharClass) {
          i++;
          while (i < len && /[a-zA-Z]/.test(content[i])) i++;
          break;
        }
        i++;
      }
      canStartRegex = false;
      prevNonWsChar = '/';
      continue;
    }

    if (ch === "'") { modeStack.push({ kind: 'single' }); i++; continue; }
    if (ch === '"') { modeStack.push({ kind: 'double' }); i++; continue; }
    if (ch === '`') { modeStack.push({ kind: 'template' }); i++; continue; }

    if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch === '_' || ch === '$') {
      const start = i;
      i++;
      while (i < len && /[a-zA-Z0-9_$]/.test(content[i])) i++;
      const word = content.slice(start, i);
      canStartRegex = prevNonWsChar !== '.' && REGEX_PREFIX_KEYWORDS.has(word);
      prevNonWsChar = word[word.length - 1];
      continue;
    }

    if (ch >= '0' && ch <= '9') {
      i++;
      while (i < len && /[a-zA-Z0-9_$.]/.test(content[i])) i++;
      canStartRegex = false;
      prevNonWsChar = content[i - 1];
      continue;
    }

    if (ch === '{') {
      mode.braceDepth++;
      if (modeStack.length === 1) totalDepth++;
      canStartRegex = true;
      prevNonWsChar = '{';
      i++;
      continue;
    }

    if (ch === '}') {
      if (modeStack.length === 1) {
        totalDepth--;
        if (totalDepth === 0) {
          return { body: content.slice(openBraceIdx + 1, i), closeIdx: i };
        }
        mode.braceDepth = Math.max(0, mode.braceDepth - 1);
        canStartRegex = true;
      } else if (mode.braceDepth > 0) {
        mode.braceDepth--;
        canStartRegex = true;
      } else {
        modeStack.pop();
        canStartRegex = false;
      }
      prevNonWsChar = '}';
      i++;
      continue;
    }

    if (ch === '=' && next === '>') {
      canStartRegex = true;
      prevNonWsChar = '>';
      i += 2;
      continue;
    }

    if (ch === '<' && next === '/') {
      canStartRegex = false;
      prevNonWsChar = '/';
      i += 2;
      continue;
    }

    canStartRegex = ch === '/' || REGEX_PREFIX_CHARS.has(ch);
    prevNonWsChar = ch;
    i++;
  }

  return null;
}

export const enterpriseBreachControlsRule: AuditRule = {
  id: RULE_META.ruleId,
  unitName: RULE_META.unitName,
  name: 'Enterprise Breach Prevention & Resilience Controls',
  description:
    'Detects dynamic code injection (eval/new Function/vm/yaml.load), unguarded prototype pollution, HTTP stack-trace leakage, silent catch blocks on security paths, and state-changing GET routes.',
  category: RULE_META.category,
  severity: RULE_META.severity,
  owaspAsvs: RULE_META.owaspAsvs,
  euStandard: RULE_META.euStandard,
  supportedExtensions: ['.ts', '.tsx', '.js', '.jsx', '.mts', '.cts', '.mjs', '.cjs', '.html', '.htm'],
  scan(file: ScannedFile): AuditFinding[] {
    if (!isCodeFile(file) && file.language !== 'html') return [];
    const cleaned = isCodeFile(file)
      ? stripCommentsPreserveLines(file.content)
      : maskHtmlToInlineScriptsPreserveLines(file.content);
    const findings = scanPatterns(file, cleaned, PATTERNS, RULE_META);
    const seenKeys = new Set<string>(findings.map((f) => `${f.title}:${f.line}`));

    // Prototype pollution check
    const protoRe = new RegExp(PROTO_POLLUTION_RE.source, PROTO_POLLUTION_RE.flags);
    let match: RegExpExecArray | null;
    while ((match = protoRe.exec(cleaned)) !== null) {
      const block = extractEnclosingBlock(cleaned, match.index);
      if (PROTO_GUARD_RE.test(block)) continue;

      const { line, column } = getLineAndColumn(cleaned, match.index);
      const title = 'Unguarded dynamic property merge risks Prototype Pollution';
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
          owaspAsvs: 'V5.1 Input Validation & Prototype Safety',
          euStandard: 'EU Cyber Resilience Act',
          title,
          exploitScenario:
            'Merging untrusted keys without filtering "__proto__", "constructor", or "prototype" lets attackers pollute Object.prototype and bypass authorization checks.',
          fixCode: `if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
  throw new Error('Disallowed property key');
}`,
          remediationSummary:
            'Reject __proto__, constructor, and prototype keys or use Map / Object.create(null) when merging untrusted objects.',
          index: findings.length,
        }),
      );
    }

    // Silent exception swallowing on security-critical paths
    const tryRe = new RegExp(EMPTY_CATCH_RE.source, EMPTY_CATCH_RE.flags);
    while ((match = tryRe.exec(cleaned)) !== null) {
      const openIdx = match.index + match[0].length - 1;
      const trySpan = extractMatchingBraceBody(cleaned, openIdx);
      if (!trySpan) continue;

      const afterTry = cleaned.slice(trySpan.closeIdx + 1);
      const catchMatch = /^\s*catch\s*(?:\([^)]*\))?\s*\{/.exec(afterTry);
      if (!catchMatch) continue;

      const catchOpenIdx = trySpan.closeIdx + 1 + catchMatch[0].length - 1;
      const catchSpan = extractMatchingBraceBody(cleaned, catchOpenIdx);
      if (!catchSpan || catchSpan.body.trim().length > 0) continue;

      if (!CRITICAL_SECURITY_OP_RE.test(trySpan.body)) continue;

      const { line, column } = getLineAndColumn(cleaned, catchOpenIdx);
      const title = 'Silent empty catch block swallows security-critical failure';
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
          owaspAsvs: 'V7.4 Fail-Safe Error Handling',
          euStandard: 'NIS2',
          title,
          exploitScenario:
            'Swallowing exceptions around token verification, signature validation, or payment checks causes security controls to fail open silently without alerting or aborting.',
          fixCode: `catch (err) {
  logger.error('Security verification failed', { requestId: req.id });
  return res.status(401).json({ error: 'Verification failed' });
}`,
          remediationSummary:
            'Fail closed in catch blocks around authentication, signature verification, and payments, and log the failure.',
          index: findings.length,
        }),
      );
    }

    return findings;
  },
};
