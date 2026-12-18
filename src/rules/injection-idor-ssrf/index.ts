import type { AuditFinding, AuditRule, ScannedFile } from '../../types/audit.ts';
import {
  createFinding,
  extractEnclosingBlock,
  getLineAndColumn,
  isCodeFile,
  maskHtmlToInlineScriptsPreserveLines,
  stripCommentsPreserveLines,
} from '../shared.ts';

const RULE_META = {
  ruleId: 'injection-idor-ssrf',
  unitName: 'injection-idor-ssrf',
  severity: 'CRITICAL' as const,
  owaspAsvs: 'V5.3 / V4.2 / V12.6 Injection, IDOR & SSRF',
  euStandard: 'EU Cyber Resilience Act' as const,
  category: 'access-control' as const,
};

const SQL_CLAUSE_PAIR_RE =
  /\bSELECT(?!-)\b[\s\S]{1,180}?\bFROM\b|\bINSERT\s+INTO\b[\s\S]{1,180}?\b(?:VALUES|SET)\b|\bUPDATE\b[\s\S]{1,180}?\bSET\b|\bDELETE\s+FROM\b[\s\S]{1,180}?\b(?:WHERE|USING|RETURNING)\b/i;

const TAILWIND_OR_HTML_CLASS_RE =
  /\b(?:class|className)\s*=|\bselect-(?:none|all|text|auto)\b/i;

const SSRF_RE =
  /(?:fetch|axios(?:\.(?:get|post|put|delete|request))?|http\.get|https\.get|got(?:\.(?:get|post))?)\s*\(\s*(req\.(?:body|query|params)\.\w+|url|targetUrl)\s*(?:,|\))/g;

const SERVER_HANDLER_CONTEXT_RE =
  /\b(?:req\.|res\.(?:status\s*\(|send\s*\(|redirect\s*\(|setHeader\s*\(|writeHead\s*\(|cookie\s*\(|end\s*\(|render\s*\(|locals\b)|app\.|router\.|fastify\.|NextRequest\b)/;

const COMMAND_INJECTION_RE =
  /(?<![.\w])(?:child_process\s*\.\s*)?(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{[^}]+\}[^`]*`|[^)\n]*(?:\breq\.(?:body|query|params)\b|\+\s*\w+))|(?<![.\w])(?:child_process\s*\.\s*)?(?:spawn|spawnSync)\s*\([^;\n]*\bshell\s*:\s*true\b/g;

const DANGEROUSLY_SET_INLINE_RE =
  /dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:\s*([^}]+)\}\}/g;
const DANGEROUSLY_SET_VAR_RE =
  /dangerouslySetInnerHTML\s*=\s*\{(\w+)\}/g;
const INNER_OR_OUTER_HTML_RE =
  /\.(?:innerHTML|outerHTML)\s*=\s*(?!=)([^;\n]+)/g;
const INSERT_ADJACENT_HTML_RE = /\.insertAdjacentHTML\s*\(/g;
const DOCUMENT_WRITE_RE = /\bdocument\.write(?:ln)?\s*\(/g;
const SANITIZER_CALL_RE = /\b(?:DOMPurify\.sanitize|sanitizeHtml|xss)\s*\(/;
const EMPTY_STRING_LITERAL_RE = /^\s*(?:''|""|``)\s*$/;

const CLIENT_REDIRECT_SINK_RE =
  /\b(?:(?:window|document)(?:\s*\.\s*location|\s*\[\s*(?:'location'|"location")\s*\])|location)(?:\.href|\s*\[\s*(?:'href'|"href")\s*\])?\s*=\s*(?!=)([^;\n]+)|\b(?:(?:window|document)(?:\s*\.\s*location|\s*\[\s*(?:'location'|"location")\s*\])|location)(?:\.(?:assign|replace)|\s*\[\s*(?:'(?:assign|replace)'|"(?:assign|replace)")\s*\])\s*\(/g;
const URL_TAINT_SOURCE_RE =
  /\b(?:URLSearchParams\b|(?:window\.|document\.)?location\.(?:search|hash)|document\.(?:URL|referrer)\b)/;
const CLIENT_REDIRECT_GUARD_RE =
  /\b(?:ALLOWED_REDIRECT\w*|ALLOWED_HOSTS|ALLOWED_ORIGINS|allowedOrigins|SAFE_REDIRECT\w*)\b|\.origin\s*===\s*(?:window\.|document\.)?location\.origin|(?:window\.|document\.)?location\.origin\s*===\s*[\w$.]+\.origin|\.origin\s*!==\s*(?:window\.|document\.)?location\.origin\s*\)?\s*\{?\s*(?:return\b|throw\b)|\.startsWith\s*\(\s*['"]\/['"]\s*\)/i;
const JS_BUILTIN_SKIP = new Set([
  'window',
  'document',
  'location',
  'String',
  'Number',
  'Boolean',
  'Object',
  'Array',
  'JSON',
  'Math',
  'encodeURIComponent',
  'decodeURIComponent',
  'URL',
  'URLSearchParams',
  'const',
  'let',
  'var',
  'new',
  'return',
  'await',
  'typeof',
  'null',
  'undefined',
  'true',
  'false',
]);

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

function splitTopLevelCallArgs(innerArgs: string): string[] {
  const args: string[] = [];
  let parenDepth = 0;
  let braceDepth = 0;
  let bracketDepth = 0;
  let inSingle = false;
  let inDouble = false;
  let inTemplate = false;
  let start = 0;

  for (let i = 0; i < innerArgs.length; i++) {
    const ch = innerArgs[i];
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
    if (ch === '(') parenDepth++;
    else if (ch === ')') parenDepth = Math.max(0, parenDepth - 1);
    else if (ch === '{') braceDepth++;
    else if (ch === '}') braceDepth = Math.max(0, braceDepth - 1);
    else if (ch === '[') bracketDepth++;
    else if (ch === ']') bracketDepth = Math.max(0, bracketDepth - 1);
    else if (ch === ',' && parenDepth === 0 && braceDepth === 0 && bracketDepth === 0) {
      args.push(innerArgs.slice(start, i).trim());
      start = i + 1;
    }
  }
  const tail = innerArgs.slice(start).trim();
  if (tail) args.push(tail);
  return args;
}

function findTemplateLiteralSpans(text: string): Array<{ start: number; end: number; hasInterpolation: boolean }> {
  const spans: Array<{ start: number; end: number; hasInterpolation: boolean }> = [];
  let i = 0;
  const len = text.length;

  while (i < len) {
    const ch = text[i];
    if (ch === "'" || ch === '"') {
      const q = ch;
      i++;
      while (i < len) {
        if (text[i] === '\\') { i += 2; continue; }
        if (text[i] === q || text[i] === '\n') { i++; break; }
        i++;
      }
      continue;
    }
    if (ch === '`') {
      const start = i;
      let hasInterpolation = false;
      let braceDepth = 0;
      i++;
      while (i < len) {
        const tc = text[i];
        if (tc === '\\') { i += 2; continue; }
        if (braceDepth === 0 && tc === '$' && text[i + 1] === '{') {
          hasInterpolation = true;
          braceDepth = 1;
          i += 2;
          continue;
        }
        if (braceDepth > 0) {
          if (tc === '{') braceDepth++;
          else if (tc === '}') braceDepth--;
          i++;
          continue;
        }
        if (tc === '`') {
          i++;
          spans.push({ start, end: i, hasInterpolation });
          break;
        }
        i++;
      }
      continue;
    }
    i++;
  }
  return spans;
}

const RHS_CONTINUATION_END_RE = /(?:[.+?:,*\/%&|^=!<>\-]|\?\?|\|\||&&)$/;

function stripStringLiteralsKeepTemplateExprs(expr: string): string {
  let out = '';
  let i = 0;
  const len = expr.length;
  while (i < len) {
    const ch = expr[i];
    if (ch === "'" || ch === '"') {
      const q = ch;
      i++;
      while (i < len) {
        if (expr[i] === '\\') { i += 2; continue; }
        if (expr[i] === q) { i++; break; }
        i++;
      }
      out += ' ';
      continue;
    }
    if (ch === '`') {
      i++;
      let braceDepth = 0;
      while (i < len) {
        const tc = expr[i];
        if (tc === '\\') { i += 2; continue; }
        if (braceDepth === 0 && tc === '$' && expr[i + 1] === '{') {
          braceDepth = 1;
          out += ' ';
          i += 2;
          continue;
        }
        if (braceDepth > 0) {
          if (tc === '{') braceDepth++;
          else if (tc === '}') {
            braceDepth--;
            if (braceDepth === 0) {
              out += ' ';
              i++;
              continue;
            }
          }
          out += tc;
          i++;
          continue;
        }
        if (tc === '`') {
          i++;
          break;
        }
        i++;
      }
      out += ' ';
      continue;
    }
    out += ch;
    i++;
  }
  return out;
}

function extractStatementRhs(text: string, startIdx: number): string {
  let i = startIdx;
  while (i < text.length && (text[i] === ' ' || text[i] === '\t')) i++;
  const exprStart = i;
  let parenDepth = 0;
  let bracketDepth = 0;
  let braceDepth = 0;
  let inSingle = false;
  let inDouble = false;
  let inTemplate = false;
  const limit = Math.min(text.length, exprStart + 1000);

  for (; i < limit; i++) {
    const ch = text[i];
    if (inSingle) {
      if (ch === '\\') { i++; continue; }
      if (ch === "'" || ch === '\n') inSingle = false;
      continue;
    }
    if (inDouble) {
      if (ch === '\\') { i++; continue; }
      if (ch === '"' || ch === '\n') inDouble = false;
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

    if (ch === '(') { parenDepth++; continue; }
    if (ch === '[') { bracketDepth++; continue; }
    if (ch === '{') { braceDepth++; continue; }
    if (ch === ')') {
      if (parenDepth === 0 && bracketDepth === 0 && braceDepth === 0) break;
      parenDepth--;
      continue;
    }
    if (ch === ']') {
      if (parenDepth === 0 && bracketDepth === 0 && braceDepth === 0) break;
      bracketDepth--;
      continue;
    }
    if (ch === '}') {
      if (parenDepth === 0 && bracketDepth === 0 && braceDepth === 0) break;
      braceDepth--;
      continue;
    }

    if (parenDepth === 0 && bracketDepth === 0 && braceDepth === 0) {
      if (ch === ';' || ch === ',') break;
      if (ch === '\n' || ch === '\r') {
        const soFar = text.slice(exprStart, i).trimEnd();
        if (soFar.length > 0 && !RHS_CONTINUATION_END_RE.test(soFar)) {
          break;
        }
      }
    }
  }
  return text.slice(exprStart, i).trim();
}

function findMatchingOpenBraceBackwards(text: string, closeBraceIdx: number): number {
  let depth = 0;
  for (let i = closeBraceIdx; i >= 0; i--) {
    const ch = text[i];
    if (ch === '}') depth++;
    else if (ch === '{') {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function isLikelyDestructuringOpenBrace(text: string, openBraceIdx: number): boolean {
  let i = openBraceIdx - 1;
  while (i >= 0 && /\s/.test(text[i])) i--;
  if (i < 0) return true;
  const prevCh = text[i];
  if (prevCh === '(' || prevCh === ',' || prevCh === ';' || prevCh === '[') {
    return true;
  }
  let wordStart = i;
  while (wordStart >= 0 && /[a-zA-Z_$0-9]/.test(text[wordStart])) wordStart--;
  const prevWord = text.slice(wordStart + 1, i + 1);
  return prevWord === 'const' || prevWord === 'let' || prevWord === 'var';
}

function extractBoundIdentifiersFromObjectPattern(patternBody: string): string[] {
  const parts = splitTopLevelCallArgs(patternBody);
  const idents: string[] = [];

  for (const rawPart of parts) {
    const part = rawPart.trim();
    if (!part) continue;
    if (part.startsWith('...')) {
      const restName = part.slice(3).trim();
      if (/^[a-zA-Z_$][\w$]*$/.test(restName)) {
        idents.push(restName);
      }
      continue;
    }

    let lhs = part;
    let parenDepth = 0;
    let bracketDepth = 0;
    let braceDepth = 0;
    let inSingle = false;
    let inDouble = false;
    let inTemplate = false;
    let topEqIdx = -1;
    let topColonIdx = -1;

    for (let i = 0; i < part.length; i++) {
      const ch = part[i];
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
      if (ch === '(') parenDepth++;
      else if (ch === ')') parenDepth = Math.max(0, parenDepth - 1);
      else if (ch === '[') bracketDepth++;
      else if (ch === ']') bracketDepth = Math.max(0, bracketDepth - 1);
      else if (ch === '{') braceDepth++;
      else if (ch === '}') braceDepth = Math.max(0, braceDepth - 1);
      else if (parenDepth === 0 && bracketDepth === 0 && braceDepth === 0) {
        if (ch === ':' && topColonIdx < 0 && topEqIdx < 0) {
          topColonIdx = i;
        } else if (ch === '=' && topEqIdx < 0) {
          topEqIdx = i;
          break;
        }
      }
    }

    if (topEqIdx >= 0) {
      lhs = part.slice(0, topEqIdx).trim();
    }
    const target = (topColonIdx >= 0 ? lhs.slice(topColonIdx + 1) : lhs).trim();
    if (/^[a-zA-Z_$][\w$]*$/.test(target)) {
      idents.push(target);
    } else if (target.startsWith('{') && target.endsWith('}')) {
      idents.push(...extractBoundIdentifiersFromObjectPattern(target.slice(1, -1)));
    }
  }

  return idents;
}

function findIdentifierAssignments(scopeText: string, ident: string): string[] {
  const escaped = ident.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const assignRe = new RegExp(`\\b${escaped}\\s*=\\s*(?!=)`, 'g');
  const values: string[] = [];
  let m: RegExpExecArray | null;
  while ((m = assignRe.exec(scopeText)) !== null) {
    const rhs = extractStatementRhs(scopeText, m.index + m[0].length);
    if (rhs) values.push(rhs);
  }

  const destructuringRe = /\}\s*=\s*(?!=)/g;
  while ((m = destructuringRe.exec(scopeText)) !== null) {
    const openBraceIdx = findMatchingOpenBraceBackwards(scopeText, m.index);
    if (openBraceIdx < 0 || !isLikelyDestructuringOpenBrace(scopeText, openBraceIdx)) {
      continue;
    }
    const patternBody = scopeText.slice(openBraceIdx + 1, m.index);
    const boundIdents = extractBoundIdentifiersFromObjectPattern(patternBody);
    if (!boundIdents.includes(ident)) {
      continue;
    }
    const rhs = extractStatementRhs(scopeText, m.index + m[0].length);
    if (rhs) values.push(rhs);
  }

  return values;
}

function isExpressionRedirectTainted(
  expr: string,
  scopeText: string,
  depth = 0,
  visited = new Set<string>(),
): boolean {
  if (URL_TAINT_SOURCE_RE.test(expr)) {
    return true;
  }
  if (depth >= 4) {
    return false;
  }
  const codeWithoutStrings = stripStringLiteralsKeepTemplateExprs(expr);
  const identMatches = codeWithoutStrings.match(/\b[a-zA-Z_$][\w$]*\b/g) ?? [];
  for (const ident of identMatches) {
    if (JS_BUILTIN_SKIP.has(ident) || visited.has(ident)) continue;
    visited.add(ident);
    const assignedExprs = findIdentifierAssignments(scopeText, ident);
    for (const assigned of assignedExprs) {
      if (isExpressionRedirectTainted(assigned, scopeText, depth + 1, visited)) {
        return true;
      }
    }
  }
  return false;
}

export const injectionIdorSsrfRule: AuditRule = {
  id: RULE_META.ruleId,
  unitName: RULE_META.unitName,
  name: 'SQLi, XSS, IDOR, SSRF, Path Traversal & Command Injection Prevention',
  description:
    'Detects SQLi, unsanitized XSS sinks (exempting DOMPurify.sanitize), per-handler IDOR (including nested select/include queries), SSRF, OS command injection, path traversal, and client/server open redirects.',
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
      : maskHtmlToInlineScriptsPreserveLines(file.content);

    const findings: AuditFinding[] = [];
    const seenKeys = new Set<string>();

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

    // 1. SQL Injection (interpolated template literals & concatenated SQL strings)
    const sqliTitle = 'SQL Injection via string concatenation or template interpolation';
    const sqliExploit =
      "An attacker injects SQL syntax (e.g. ' OR 1=1 --) into the interpolated parameter to dump or modify the entire database.";
    const sqliFix = `// Use parameterized / prepared statements
const result = await db.query('SELECT id, title FROM orders WHERE id = $1 AND user_id = $2', [
  orderId,
  session.userId,
]);`;
    const sqliSummary =
      'Replace SQL string concatenation and template interpolation with parameterized queries.';

    for (const span of findTemplateLiteralSpans(cleaned)) {
      if (!span.hasInterpolation) continue;
      const literalText = cleaned.slice(span.start, span.end);
      if (TAILWIND_OR_HTML_CLASS_RE.test(literalText)) continue;
      if (!SQL_CLAUSE_PAIR_RE.test(literalText)) continue;
      addFinding(
        span.start,
        sqliTitle,
        'CRITICAL',
        RULE_META.owaspAsvs,
        sqliExploit,
        sqliFix,
        sqliSummary,
      );
    }

    const sqlConcatRe =
      /(['"])([^'"\n]*)\1\s*\+\s*(?!['"`\s])[\w$.]+/g;
    let match: RegExpExecArray | null;
    while ((match = sqlConcatRe.exec(cleaned)) !== null) {
      const snippet = match[0];
      if (TAILWIND_OR_HTML_CLASS_RE.test(snippet)) continue;
      if (!SQL_CLAUSE_PAIR_RE.test(match[2] ?? '')) continue;
      addFinding(
        match.index,
        sqliTitle,
        'CRITICAL',
        RULE_META.owaspAsvs,
        sqliExploit,
        sqliFix,
        sqliSummary,
      );
    }

    // 2. SSRF (unconditional on req.body/query/params; scoped to server handler context for bare url/targetUrl)
    const hasFileServerContext = SERVER_HANDLER_CONTEXT_RE.test(cleaned);
    const ssrfRe = new RegExp(SSRF_RE.source, SSRF_RE.flags);
    while ((match = ssrfRe.exec(cleaned)) !== null) {
      const arg = match[1] ?? '';
      const isDirectReqInput = arg.startsWith('req.');
      if (!isDirectReqInput) {
        if (!isCodeFile(file)) continue;
        const block = extractEnclosingBlock(cleaned, match.index);
        if (!hasFileServerContext && !SERVER_HANDLER_CONTEXT_RE.test(block)) {
          continue;
        }
      }
      addFinding(
        match.index,
        'Server-Side Request Forgery (SSRF) via unvalidated request URL',
        'CRITICAL',
        RULE_META.owaspAsvs,
        'An attacker supplies http://169.254.169.254/latest/meta-data/ or internal service URLs to read cloud IAM credentials or scan internal networks.',
        `// Enforce strict HTTPS + allowlisted hostname check before fetching
const parsed = new URL(inputUrl);
if (parsed.protocol !== 'https:' || !ALLOWED_HOSTS.has(parsed.hostname)) {
  throw new Error('Blocked disallowed outbound URL');
}`,
        'Validate outbound URLs against an explicit protocol and hostname allowlist and block private/link-local IP ranges.',
      );
    }

    // 3. OS Command Injection
    const cmdRe = new RegExp(COMMAND_INJECTION_RE.source, COMMAND_INJECTION_RE.flags);
    while ((match = cmdRe.exec(cleaned)) !== null) {
      addFinding(
        match.index,
        'OS Command Injection via unsanitized shell execution',
        'CRITICAL',
        'V5.3.8 OS Command Injection',
        'Interpolating request input into exec/execSync or spawn(..., { shell: true }) allows attackers to append shell metacharacters (; rm -rf / or && curl ...) and achieve remote code execution.',
        `// Use execFile/spawn without shell: true and pass an argument array
import { execFile } from 'node:child_process';
execFile('/usr/bin/convert', [safeInputPath, safeOutputPath]);`,
        'Avoid shell execution; use execFile/spawn with shell: false and strictly validated argument arrays.',
      );
    }

    // 4. XSS checks (React JSX + Vanilla JS / HTML inline <script>, exempting sanitizers & empty string clearing)
    const isReactContext =
      file.language === 'tsx' ||
      file.language === 'jsx' ||
      (isCodeFile(file) && /\bfrom\s+['"]react['"]|\bdangerouslySetInnerHTML\b/.test(cleaned));

    const xssTitle = 'Cross-Site Scripting (XSS) sink via unescaped HTML injection';
    const xssExploit =
      'An attacker stores or reflects a <script> or onerror= payload that executes in victims’ browsers, stealing session tokens and performing actions as the user.';
    const xssFix =
      file.language === 'html' || !isReactContext
        ? `// Render untrusted text safely via textContent or DOM construction
element.textContent = userInput;
// Or build nodes explicitly with document.createElement() / escape HTML entities.
// If rich HTML is required, sanitize first: element.innerHTML = DOMPurify.sanitize(userHtml);`
        : `// Render text safely via React JSX escaping or sanitize with DOMPurify allowlist
return <div className="bio" dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(userBio) }} />;`;
    const xssSummary =
      file.language === 'html' || !isReactContext
        ? 'Replace innerHTML/outerHTML/insertAdjacentHTML/document.write with element.textContent, document.createElement(), or HTML-entity escaping (or sanitize with DOMPurify.sanitize() if HTML is required).'
        : 'Avoid unsanitized dangerouslySetInnerHTML, innerHTML, and document.write; use framework text escaping or DOMPurify.sanitize().';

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
        `\\b${varName}\\b\\s*=\\s*\\{\\s*__html\\s*:\\s*(?:DOMPurify\\.sanitize|sanitizeHtml|xss)\\s*\\(`,
      );
      if (safeVarAssign.test(block)) continue;
      addFinding(match.index, xssTitle, 'HIGH', RULE_META.owaspAsvs, xssExploit, xssFix, xssSummary);
    }

    const innerHtmlRe = new RegExp(INNER_OR_OUTER_HTML_RE.source, INNER_OR_OUTER_HTML_RE.flags);
    while ((match = innerHtmlRe.exec(cleaned)) !== null) {
      const rhs = match[1] ?? '';
      if (EMPTY_STRING_LITERAL_RE.test(rhs) || SANITIZER_CALL_RE.test(rhs)) continue;
      addFinding(match.index, xssTitle, 'HIGH', RULE_META.owaspAsvs, xssExploit, xssFix, xssSummary);
    }

    const adjacentRe = new RegExp(INSERT_ADJACENT_HTML_RE.source, INSERT_ADJACENT_HTML_RE.flags);
    while ((match = adjacentRe.exec(cleaned)) !== null) {
      const openParenIdx = match.index + match[0].length - 1;
      const argsText = extractBalancedParenArgs(cleaned, openParenIdx);
      if (argsText) {
        const args = splitTopLevelCallArgs(argsText.slice(1, -1));
        const htmlArg = args[1] ?? '';
        if (EMPTY_STRING_LITERAL_RE.test(htmlArg) || SANITIZER_CALL_RE.test(htmlArg)) {
          continue;
        }
      }
      addFinding(match.index, xssTitle, 'HIGH', RULE_META.owaspAsvs, xssExploit, xssFix, xssSummary);
    }

    const docWriteRe = new RegExp(DOCUMENT_WRITE_RE.source, DOCUMENT_WRITE_RE.flags);
    while ((match = docWriteRe.exec(cleaned)) !== null) {
      const openParenIdx = match.index + match[0].length - 1;
      const argsText = extractBalancedParenArgs(cleaned, openParenIdx);
      if (argsText) {
        const inner = argsText.slice(1, -1);
        if (EMPTY_STRING_LITERAL_RE.test(inner) || SANITIZER_CALL_RE.test(inner)) {
          continue;
        }
      }
      addFinding(match.index, xssTitle, 'HIGH', RULE_META.owaspAsvs, xssExploit, xssFix, xssSummary);
    }

    // 5. Client-side Open Redirect (runs on BOTH JS/TS and HTML inline <script> blocks)
    const clientRedirectRe = new RegExp(CLIENT_REDIRECT_SINK_RE.source, CLIENT_REDIRECT_SINK_RE.flags);
    while ((match = clientRedirectRe.exec(cleaned)) !== null) {
      let rhs = (match[1] ?? '').trim();
      if (!rhs) {
        const openParenIdx = cleaned.indexOf('(', match.index);
        if (openParenIdx >= 0) {
          const argsText = extractBalancedParenArgs(cleaned, openParenIdx);
          if (argsText) {
            rhs = argsText.slice(1, -1).trim();
          }
        }
      }
      if (!rhs) continue;

      const block = extractEnclosingBlock(cleaned, match.index);
      const precedingScope = cleaned.slice(Math.max(0, match.index - 2500), match.index);
      const isTopLevelControlOrSingleStmt =
        block.length <= rhs.length + 45 ||
        /^\s*(?:if|else|try|for|while|switch)\b/.test(block);
      const scopeText = isTopLevelControlOrSingleStmt
        ? `${precedingScope}\n${block}`
        : block;

      if (CLIENT_REDIRECT_GUARD_RE.test(scopeText)) continue;
      if (!isExpressionRedirectTainted(rhs, scopeText)) continue;

      addFinding(
        match.index,
        'Client-side Open Redirect via unvalidated URL parameter',
        'MEDIUM',
        'V5.1.5 Redirect Validation',
        'Reading a redirect target from URLSearchParams, location.search, location.hash, or document.referrer and assigning it to location.href/assign/replace allows attackers to craft phishing links on your domain.',
        `const params = new URLSearchParams(window.location.search);
const rawNext = params.get('next') ?? '/';
const parsed = new URL(rawNext, window.location.origin);
const safeNext = parsed.origin === window.location.origin ? parsed.pathname + parsed.search : '/';
window.location.assign(safeNext);`,
        'Validate client-side redirect targets against same-origin checks (parsed.origin === window.location.origin) or an explicit allowlist of safe paths.',
      );
    }

    if (!isCodeFile(file)) {
      return findings;
    }

    // 6. Per-handler IDOR check with balanced call argument extraction (supports nested select/include)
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

    // 7. Path Traversal check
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

    // 8. Server Open Redirect check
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
