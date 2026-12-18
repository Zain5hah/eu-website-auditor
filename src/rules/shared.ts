import * as acorn from 'acorn';
import type {
  AuditFinding,
  EUStandard,
  RuleCategory,
  ScannedFile,
  Severity,
} from '../types/audit.ts';

export const CODE_LANGUAGES = new Set<ScannedFile['language']>([
  'ts',
  'tsx',
  'js',
  'jsx',
]);

export function isCodeFile(file: ScannedFile): boolean {
  return CODE_LANGUAGES.has(file.language);
}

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

function isIdentStart(ch: string): boolean {
  const code = ch.charCodeAt(0);
  return (
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122) ||
    code === 95 ||
    code === 36
  );
}

function isIdentPart(ch: string): boolean {
  const code = ch.charCodeAt(0);
  return (
    isIdentStart(ch) ||
    (code >= 48 && code <= 57)
  );
}

function isRegexFlagChar(ch: string): boolean {
  const code = ch.charCodeAt(0);
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

/**
 * Distinguishes JSX self-closing `/>` (including `/>//...` and `/>/*...`)
 * from a regex literal like `/>/` or `/>/i`.
 */
function isJsxSelfCloseAt(content: string, slashIndex: number): boolean {
  if (content[slashIndex] !== '/' || content[slashIndex + 1] !== '>') {
    return false;
  }
  const afterGt = content[slashIndex + 2];
  if (afterGt !== '/') {
    return true;
  }
  const afterSecondSlash = content[slashIndex + 3];
  return afterSecondSlash === '/' || afterSecondSlash === '*';
}

/**
 * Replaces JS/TS single-line and block comments with spaces while preserving
 * newline characters so character offsets map to exact 1-based line numbers.
 * Properly disambiguates regex literals (/.../) from division (a / b) and
 * tracks nested template literal ${...} expressions.
 */
export function stripCommentsPreserveLines(content: string): string {
  const out: string[] = [];
  let i = 0;
  const len = content.length;

  type Mode =
    | { kind: 'code'; braceDepth: number }
    | { kind: 'single' }
    | { kind: 'double' }
    | { kind: 'template' };

  const modeStack: Mode[] = [{ kind: 'code', braceDepth: 0 }];
  let canStartRegex = true;
  let prevNonWsChar = '';

  const currentMode = (): Mode => modeStack[modeStack.length - 1];

  while (i < len) {
    const mode = currentMode();
    const ch = content[i];
    const next = content[i + 1] ?? '';

    if (mode.kind === 'single') {
      out.push(ch);
      if (ch === '\\' && i + 1 < len) {
        out.push(content[i + 1]);
        i += 2;
        continue;
      }
      if (ch === "'" || ch === '\n') {
        modeStack.pop();
        canStartRegex = ch === '\n';
        if (ch === "'") prevNonWsChar = "'";
      }
      i++;
      continue;
    }

    if (mode.kind === 'double') {
      out.push(ch);
      if (ch === '\\' && i + 1 < len) {
        out.push(content[i + 1]);
        i += 2;
        continue;
      }
      if (ch === '"' || ch === '\n') {
        modeStack.pop();
        canStartRegex = ch === '\n';
        if (ch === '"') prevNonWsChar = '"';
      }
      i++;
      continue;
    }

    if (mode.kind === 'template') {
      if (ch === '\\' && i + 1 < len) {
        out.push(ch, content[i + 1]);
        i += 2;
        continue;
      }
      if (ch === '$' && next === '{') {
        out.push('${');
        i += 2;
        modeStack.push({ kind: 'code', braceDepth: 0 });
        canStartRegex = true;
        prevNonWsChar = '{';
        continue;
      }
      out.push(ch);
      if (ch === '`') {
        modeStack.pop();
        canStartRegex = false;
        prevNonWsChar = '`';
      }
      i++;
      continue;
    }

    // Code mode
    if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n') {
      out.push(ch);
      i++;
      continue;
    }

    if (ch === '/' && next === '/') {
      while (i < len && content[i] !== '\n') {
        out.push(' ');
        i++;
      }
      continue;
    }

    if (ch === '/' && next === '*') {
      out.push('  ');
      i += 2;
      while (i < len && !(content[i] === '*' && content[i + 1] === '/')) {
        out.push(content[i] === '\n' ? '\n' : ' ');
        i++;
      }
      if (i < len) {
        out.push('  ');
        i += 2;
      }
      continue;
    }

    // JSX self-closing `/>` (including when immediately followed by `//` or `/*`)
    if (isJsxSelfCloseAt(content, i)) {
      out.push('/>');
      canStartRegex = false;
      prevNonWsChar = '>';
      i += 2;
      continue;
    }

    // Regex literal vs division operator
    if (ch === '/' && canStartRegex) {
      out.push('/');
      i++;
      let inCharClass = false;
      while (i < len) {
        const rc = content[i];
        if (rc === '\n' || rc === '\r') {
          break;
        }
        if (rc === '\\' && i + 1 < len && content[i + 1] !== '\n' && content[i + 1] !== '\r') {
          out.push(rc, content[i + 1]);
          i += 2;
          continue;
        }
        out.push(rc);
        if (rc === '[' && !inCharClass) {
          inCharClass = true;
        } else if (rc === ']' && inCharClass) {
          inCharClass = false;
        } else if (rc === '/' && !inCharClass) {
          i++;
          while (i < len && isRegexFlagChar(content[i])) {
            out.push(content[i]);
            i++;
          }
          break;
        }
        i++;
      }
      canStartRegex = false;
      prevNonWsChar = '/';
      continue;
    }

    if (ch === "'") {
      out.push(ch);
      modeStack.push({ kind: 'single' });
      i++;
      continue;
    }

    if (ch === '"') {
      out.push(ch);
      modeStack.push({ kind: 'double' });
      i++;
      continue;
    }

    if (ch === '`') {
      out.push(ch);
      modeStack.push({ kind: 'template' });
      i++;
      continue;
    }

    // Identifiers and keywords
    if (isIdentStart(ch)) {
      const start = i;
      i++;
      while (i < len && isIdentPart(content[i])) {
        i++;
      }
      const word = content.slice(start, i);
      out.push(word);
      canStartRegex = prevNonWsChar !== '.' && REGEX_PREFIX_KEYWORDS.has(word);
      prevNonWsChar = word[word.length - 1];
      continue;
    }

    // Numbers
    if (ch >= '0' && ch <= '9') {
      const start = i;
      i++;
      while (i < len && (isIdentPart(content[i]) || content[i] === '.')) {
        i++;
      }
      const num = content.slice(start, i);
      out.push(num);
      canStartRegex = false;
      prevNonWsChar = num[num.length - 1];
      continue;
    }

    // Handle template ${ ... } closing brace
    if (ch === '{') {
      mode.braceDepth++;
      out.push(ch);
      canStartRegex = true;
      prevNonWsChar = ch;
      i++;
      continue;
    }

    if (ch === '}') {
      out.push(ch);
      if (mode.braceDepth > 0) {
        mode.braceDepth--;
        canStartRegex = true;
      } else if (modeStack.length > 1) {
        // Closing '}' of a template literal ${...} expression
        modeStack.pop();
        canStartRegex = false;
      } else {
        canStartRegex = true;
      }
      prevNonWsChar = ch;
      i++;
      continue;
    }

    // Arrow =>
    if (ch === '=' && next === '>') {
      out.push('=>');
      canStartRegex = true;
      prevNonWsChar = '>';
      i += 2;
      continue;
    }

    // JSX closing tag </tag> should not treat '/' as regex start
    if (ch === '<' && next === '/') {
      out.push('</');
      canStartRegex = false;
      prevNonWsChar = '/';
      i += 2;
      continue;
    }

    // Postfix/prefix ++ and --
    if ((ch === '+' && next === '+') || (ch === '-' && next === '-')) {
      out.push(ch, next);
      canStartRegex = false;
      prevNonWsChar = next;
      i += 2;
      continue;
    }

    out.push(ch);
    if (ch === '/') {
      // Division operator (since regex start was already handled above)
      canStartRegex = true;
    } else if (REGEX_PREFIX_CHARS.has(ch)) {
      canStartRegex = true;
    } else {
      canStartRegex = false;
    }
    prevNonWsChar = ch;
    i++;
  }

  return out.join('');
}

const EXECUTABLE_HTML_SCRIPT_TYPES = new Set([
  '',
  'text/javascript',
  'application/javascript',
  'module',
  'application/ecmascript',
  'text/ecmascript',
  'application/x-javascript',
]);

const HTML_SCRIPT_TAG_RE =
  /<script\b((?:[^>"']|"[^"]*"|'[^']*')*)>([\s\S]*?)<\/script\s*>/gi;

function isExecutableInlineHtmlScript(attrs: string): boolean {
  if (/(?:^|\s)src\s*=/i.test(attrs)) {
    return false;
  }
  const typeMatch =
    /(?:^|\s)type\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i.exec(attrs);
  if (!typeMatch) {
    return true;
  }
  const typeVal = (typeMatch[1] ?? typeMatch[2] ?? typeMatch[3] ?? '')
    .trim()
    .toLowerCase();
  return EXECUTABLE_HTML_SCRIPT_TYPES.has(typeVal);
}

/**
 * Strips HTML comments, masks everything outside executable inline `<script>`
 * bodies with spaces while preserving `\n` offsets, and strips JS comments
 * inside those `<script>` bodies so line/column offsets match the original HTML.
 */
export function maskHtmlToInlineScriptsPreserveLines(html: string): string {
  const noHtmlComments = stripHtmlCommentsPreserveLines(html);
  const chars: string[] = noHtmlComments
    .split('')
    .map((ch) => (ch === '\n' ? '\n' : ' '));

  const re = new RegExp(HTML_SCRIPT_TAG_RE.source, HTML_SCRIPT_TAG_RE.flags);
  let match: RegExpExecArray | null;
  while ((match = re.exec(noHtmlComments)) !== null) {
    const attrs = match[1] ?? '';
    const body = match[2] ?? '';
    if (!body || !isExecutableInlineHtmlScript(attrs)) {
      continue;
    }
    const bodyStart = match.index + 7 + attrs.length + 1;
    const strippedBody = stripCommentsPreserveLines(body);
    for (let k = 0; k < strippedBody.length && bodyStart + k < chars.length; k++) {
      chars[bodyStart + k] = strippedBody[k];
    }
  }

  return chars.join('');
}

/**
 * Strips HTML comments across the document and strips JS `//` / `/* ... *\/`
 * comments ONLY inside executable inline `<script>` bodies while retaining all
 * HTML tags and attributes intact.
 */
export function stripCommentsInsideHtmlScriptsPreserveLines(html: string): string {
  const noHtmlComments = stripHtmlCommentsPreserveLines(html);
  const chars = noHtmlComments.split('');

  const re = new RegExp(HTML_SCRIPT_TAG_RE.source, HTML_SCRIPT_TAG_RE.flags);
  let match: RegExpExecArray | null;
  while ((match = re.exec(noHtmlComments)) !== null) {
    const attrs = match[1] ?? '';
    const body = match[2] ?? '';
    if (!body || !isExecutableInlineHtmlScript(attrs)) {
      continue;
    }
    const bodyStart = match.index + 7 + attrs.length + 1;
    const strippedBody = stripCommentsPreserveLines(body);
    for (let k = 0; k < strippedBody.length && bodyStart + k < chars.length; k++) {
      chars[bodyStart + k] = strippedBody[k];
    }
  }

  return chars.join('');
}

export interface CspAnalysisIssue {
  directive: string;
  token: string;
  severity: Severity;
  title: string;
  exploitScenario: string;
  fixCode: string;
  remediationSummary: string;
}

export function parseCspDirectives(policy: string): Map<string, string[]> {
  const directives = new Map<string, string[]>();
  for (const rawPart of policy.split(';')) {
    const trimmed = rawPart.trim();
    if (!trimmed) continue;
    const tokens = trimmed.split(/\s+/).filter(Boolean);
    if (tokens.length === 0) continue;
    const directive = tokens[0].toLowerCase();
    if (!directives.has(directive)) {
      directives.set(directive, tokens.slice(1));
    }
  }
  return directives;
}

function readQuotedString(
  text: string,
  startIdx: number,
): { value: string; nextIdx: number } {
  const quote = text[startIdx];
  let i = startIdx + 1;
  let value = '';
  while (i < text.length) {
    const ch = text[i];
    if (ch === '\\' && i + 1 < text.length) {
      value += text[i + 1];
      i += 2;
      continue;
    }
    if (ch === quote) {
      return { value, nextIdx: i + 1 };
    }
    value += ch;
    i++;
  }
  return { value, nextIdx: i };
}

export function parseHelmetCspObject(directivesObjText: string): Map<string, string[]> {
  const directives = new Map<string, string[]>();
  let text = directivesObjText.trim();
  if (text.startsWith('{') && text.endsWith('}')) {
    text = text.slice(1, -1);
  }

  let i = 0;
  const len = text.length;

  while (i < len) {
    while (i < len && (text[i] === ' ' || text[i] === '\t' || text[i] === '\n' || text[i] === '\r' || text[i] === ',')) {
      i++;
    }
    if (i >= len) break;

    let rawKey = '';
    if (text[i] === "'" || text[i] === '"' || text[i] === '`') {
      const parsed = readQuotedString(text, i);
      rawKey = parsed.value;
      i = parsed.nextIdx;
    } else if (isIdentStart(text[i])) {
      const start = i;
      i++;
      while (i < len && (isIdentPart(text[i]) || text[i] === '-')) i++;
      rawKey = text.slice(start, i);
    } else {
      i++;
      continue;
    }

    while (i < len && /\s/.test(text[i])) i++;
    if (text[i] !== ':') {
      continue;
    }
    i++;
    while (i < len && /\s/.test(text[i])) i++;

    const directive = rawKey.includes('-')
      ? rawKey.toLowerCase()
      : rawKey.replace(/([A-Z])/g, '-$1').toLowerCase();
    const tokens: string[] = [];

    if (text[i] === '[') {
      let bracketDepth = 0;
      while (i < len) {
        const ch = text[i];
        if (ch === "'" || ch === '"' || ch === '`') {
          const parsed = readQuotedString(text, i);
          if (parsed.value.trim()) {
            tokens.push(parsed.value.trim());
          }
          i = parsed.nextIdx;
          continue;
        }
        if (ch === '[') bracketDepth++;
        else if (ch === ']') {
          bracketDepth--;
          i++;
          if (bracketDepth <= 0) break;
          continue;
        }
        i++;
      }
    } else if (text[i] === "'" || text[i] === '"' || text[i] === '`') {
      const parsed = readQuotedString(text, i);
      for (const tok of parsed.value.trim().split(/\s+/)) {
        if (tok) tokens.push(tok);
      }
      i = parsed.nextIdx;
    } else {
      let depth = 0;
      while (i < len) {
        const ch = text[i];
        if (ch === "'" || ch === '"' || ch === '`') {
          i = readQuotedString(text, i).nextIdx;
          continue;
        }
        if (ch === '(' || ch === '{' || ch === '[') depth++;
        else if (ch === ')' || ch === '}' || ch === ']') {
          if (depth === 0) break;
          depth--;
        } else if (ch === ',' && depth === 0) {
          break;
        }
        i++;
      }
    }

    if (directive && !directives.has(directive)) {
      directives.set(directive, tokens);
    }
  }

  return directives;
}

const CSP_UNSAFE_EVAL_RE = /^['"]?unsafe-eval['"]?$/i;
const CSP_UNSAFE_INLINE_RE = /^['"]?unsafe-inline['"]?$/i;
const CSP_NONCE_OR_HASH_RE = /^['"]?(?:nonce-|sha(?:256|384|512)-)/i;
const CSP_RESTRICTED_SELF_OR_NONE_RE = /^['"]?(?:self|none)['"]?$/i;

export function analyzeCspPolicy(directives: Map<string, string[]>): CspAnalysisIssue[] {
  const issues: CspAnalysisIssue[] = [];

  const hasUnsafeEval = (tokens: string[]) =>
    tokens.some((t) => CSP_UNSAFE_EVAL_RE.test(t));
  const hasUnsafeInline = (tokens: string[]) =>
    tokens.some((t) => CSP_UNSAFE_INLINE_RE.test(t));
  const hasNonceOrHash = (tokens: string[]) =>
    tokens.some((t) => CSP_NONCE_OR_HASH_RE.test(t));
  const hasWildcard = (tokens: string[]) => tokens.some((t) => t === '*');

  for (const dir of ['script-src', 'script-src-elem', 'script-src-attr', 'default-src']) {
    const tokens = directives.get(dir);
    if (tokens && hasUnsafeEval(tokens)) {
      issues.push({
        directive: dir,
        token: "'unsafe-eval'",
        severity: 'HIGH',
        title: "Unsafe Content-Security-Policy directive ('unsafe-eval')",
        exploitScenario:
          "Permitting 'unsafe-eval' enables eval(), new Function(), and string-based timer execution, undermining CSP script injection defenses.",
        fixCode: `Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'`,
        remediationSummary:
          "Remove 'unsafe-eval' from Content-Security-Policy and avoid dynamic code evaluation.",
      });
    }
  }

  const scriptInlineDirs = directives.has('script-src')
    ? ['script-src', 'script-src-elem', 'script-src-attr']
    : ['script-src-elem', 'script-src-attr', 'default-src'];

  for (const dir of scriptInlineDirs) {
    const tokens = directives.get(dir);
    if (!tokens || !hasUnsafeInline(tokens)) continue;

    if (hasNonceOrHash(tokens)) {
      issues.push({
        directive: dir,
        token: "'unsafe-inline'",
        severity: 'LOW',
        title: "Unsafe Content-Security-Policy directive ('unsafe-inline' fallback alongside nonce/hash)",
        exploitScenario:
          "Including 'unsafe-inline' alongside a CSP nonce or hash is ignored by modern browsers, but serves as a fallback in legacy user agents if not removed.",
        fixCode: `Content-Security-Policy: default-src 'self'; script-src 'self' 'nonce-<random>'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'`,
        remediationSummary:
          "Remove the legacy 'unsafe-inline' fallback once nonces/hashes are verified across target browsers.",
      });
    } else {
      issues.push({
        directive: dir,
        token: "'unsafe-inline'",
        severity: 'HIGH',
        title: "Unsafe Content-Security-Policy directive ('unsafe-inline' in script-src/default-src)",
        exploitScenario:
          "Permitting 'unsafe-inline' in script-src or default-src neutralizes CSP XSS protections, allowing injected inline scripts or event handlers to execute freely.",
        fixCode: `Content-Security-Policy: default-src 'self'; script-src 'self' 'nonce-<random>'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'`,
        remediationSummary:
          "Remove 'unsafe-inline' from script-src/default-src and use nonces or SHA-256 hashes for legitimate inline scripts.",
      });
    }
  }

  const scriptSrc = directives.get('script-src');
  const defaultSrc = directives.get('default-src');
  const isScriptRestricted = scriptSrc
    ? !hasUnsafeInline(scriptSrc) && !hasUnsafeEval(scriptSrc) && !hasWildcard(scriptSrc)
    : Boolean(
        defaultSrc &&
          defaultSrc.length > 0 &&
          defaultSrc.every((t) => CSP_RESTRICTED_SELF_OR_NONE_RE.test(t)),
      );

  for (const dir of ['style-src', 'style-src-elem', 'style-src-attr']) {
    const tokens = directives.get(dir);
    if (!tokens || !hasUnsafeInline(tokens)) continue;

    issues.push({
      directive: dir,
      token: "'unsafe-inline'",
      severity: isScriptRestricted ? 'LOW' : 'MEDIUM',
      title: "Unsafe Content-Security-Policy directive ('unsafe-inline' in style-src)",
      exploitScenario: isScriptRestricted
        ? "Script execution is restricted, but 'unsafe-inline' in style-src still permits CSS injection if untrusted styles are rendered."
        : "'unsafe-inline' in style-src permits inline style injection without a tightly restricted script-src policy.",
      fixCode: `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'`,
      remediationSummary:
        "Prefer external stylesheets or style nonces/hashes instead of 'unsafe-inline' in style-src.",
    });
  }

  return issues;
}

/**
 * Replaces HTML comments (<!-- ... -->) with spaces while preserving line numbers.
 */
export function stripHtmlCommentsPreserveLines(content: string): string {
  const out: string[] = [];
  let i = 0;
  const len = content.length;

  while (i < len) {
    if (
      content[i] === '<' &&
      content[i + 1] === '!' &&
      content[i + 2] === '-' &&
      content[i + 3] === '-'
    ) {
      out.push('    ');
      i += 4;
      while (
        i < len &&
        !(content[i] === '-' && content[i + 1] === '-' && content[i + 2] === '>')
      ) {
        out.push(content[i] === '\n' ? '\n' : ' ');
        i++;
      }
      if (i < len) {
        out.push('   ');
        i += 3;
      }
      continue;
    }
    out.push(content[i]);
    i++;
  }

  return out.join('');
}

/**
 * Replaces SQL line comments (-- ...) and block comments (/* ... *\/) with spaces
 * while preserving line numbers and quoted string/identifier literals.
 */
export function stripSqlCommentsPreserveLines(content: string): string {
  const out: string[] = [];
  let i = 0;
  const len = content.length;
  let inSingle = false;
  let inDouble = false;

  while (i < len) {
    const ch = content[i];
    const next = content[i + 1] ?? '';

    if (inSingle) {
      out.push(ch);
      if (ch === "'" && next === "'") {
        out.push(next);
        i += 2;
        continue;
      }
      if (ch === '\\' && i + 1 < len) {
        out.push(next);
        i += 2;
        continue;
      }
      if (ch === "'") inSingle = false;
      i++;
      continue;
    }

    if (inDouble) {
      out.push(ch);
      if (ch === '"' && next === '"') {
        out.push(next);
        i += 2;
        continue;
      }
      if (ch === '"') inDouble = false;
      i++;
      continue;
    }

    if (ch === '-' && next === '-') {
      while (i < len && content[i] !== '\n') {
        out.push(' ');
        i++;
      }
      continue;
    }

    if (ch === '/' && next === '*') {
      out.push('  ');
      i += 2;
      while (i < len && !(content[i] === '*' && content[i + 1] === '/')) {
        out.push(content[i] === '\n' ? '\n' : ' ');
        i++;
      }
      if (i < len) {
        out.push('  ');
        i += 2;
      }
      continue;
    }

    if (ch === "'") inSingle = true;
    else if (ch === '"') inDouble = true;

    out.push(ch);
    i++;
  }

  return out.join('');
}

/**
 * Returns true for template/example environment files whose placeholder values
 * should not trigger exposed-secret findings.
 */
export function isExampleEnvPath(path: string): boolean {
  const normalized = path.replace(/\\/g, '/').toLowerCase();
  const base = normalized.split('/').pop() ?? normalized;
  return (
    base === '.env.example' ||
    base === '.env.sample' ||
    base === '.env.template' ||
    base === '.env.dist' ||
    base.endsWith('.env.example') ||
    base.endsWith('.env.sample') ||
    base.endsWith('.env.template') ||
    base.endsWith('.env.dist')
  );
}

interface BraceSpan {
  start: number;
  end: number;
  isFunctionBody: boolean;
}

interface ParenSpan {
  start: number;
  end: number;
}

const CONTROL_BEFORE_PAREN = new Set([
  'if',
  'for',
  'while',
  'switch',
  'catch',
  'with',
]);

const CONTINUATION_TOKENS = new Set([
  '.',
  '?',
  ':',
  ';',
  ',',
  '=>',
  ')',
  ']',
  '}',
  '=',
  '+',
  '-',
  '*',
  '/',
  '%',
  '&',
  '&&',
  '|',
  '||',
  '??',
  '===',
  '!==',
  '==',
  '!=',
  '<',
  '>',
  '<=',
  '>=',
]);

interface LexToken {
  text: string;
  start: number;
  end: number;
  isWord: boolean;
}

function tokenizeForBlocks(content: string): {
  tokens: LexToken[];
  braceSpans: BraceSpan[];
  parenSpans: ParenSpan[];
} {
  const tokens: LexToken[] = [];
  const braceSpans: BraceSpan[] = [];
  const parenSpans: ParenSpan[] = [];

  type Mode =
    | { kind: 'code'; braceDepth: number }
    | { kind: 'single' }
    | { kind: 'double' }
    | { kind: 'template' };

  const modeStack: Mode[] = [{ kind: 'code', braceDepth: 0 }];
  const braceStack: number[] = [];
  const parenStack: number[] = [];
  const parenIndexByClose = new Map<number, number>();
  let canStartRegex = true;
  let prevNonWsChar = '';

  const len = content.length;
  let i = 0;

  while (i < len) {
    const mode = modeStack[modeStack.length - 1];
    const ch = content[i];
    const next = content[i + 1] ?? '';

    if (mode.kind === 'single') {
      if (ch === '\\' && i + 1 < len) {
        i += 2;
        continue;
      }
      if (ch === "'" || ch === '\n') {
        modeStack.pop();
        canStartRegex = ch === '\n';
        if (ch === "'") prevNonWsChar = "'";
      }
      i++;
      continue;
    }

    if (mode.kind === 'double') {
      if (ch === '\\' && i + 1 < len) {
        i += 2;
        continue;
      }
      if (ch === '"' || ch === '\n') {
        modeStack.pop();
        canStartRegex = ch === '\n';
        if (ch === '"') prevNonWsChar = '"';
      }
      i++;
      continue;
    }

    if (mode.kind === 'template') {
      if (ch === '\\' && i + 1 < len) {
        i += 2;
        continue;
      }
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

    if (ch === '/' && next === '/') {
      while (i < len && content[i] !== '\n') i++;
      continue;
    }

    if (ch === '/' && next === '*') {
      i += 2;
      while (i < len && !(content[i] === '*' && content[i + 1] === '/')) i++;
      if (i < len) i += 2;
      continue;
    }

    if (isJsxSelfCloseAt(content, i)) {
      tokens.push({ text: '/>', start: i, end: i + 2, isWord: false });
      canStartRegex = false;
      prevNonWsChar = '>';
      i += 2;
      continue;
    }

    if (ch === '/' && canStartRegex) {
      const start = i;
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
          while (i < len && isRegexFlagChar(content[i])) i++;
          break;
        }
        i++;
      }
      tokens.push({ text: content.slice(start, i), start, end: i, isWord: false });
      canStartRegex = false;
      prevNonWsChar = '/';
      continue;
    }

    if (ch === "'") {
      tokens.push({ text: "'", start: i, end: i + 1, isWord: false });
      modeStack.push({ kind: 'single' });
      i++;
      continue;
    }
    if (ch === '"') {
      tokens.push({ text: '"', start: i, end: i + 1, isWord: false });
      modeStack.push({ kind: 'double' });
      i++;
      continue;
    }
    if (ch === '`') {
      tokens.push({ text: '`', start: i, end: i + 1, isWord: false });
      modeStack.push({ kind: 'template' });
      i++;
      continue;
    }

    if (isIdentStart(ch)) {
      const start = i;
      i++;
      while (i < len && isIdentPart(content[i])) i++;
      const word = content.slice(start, i);
      tokens.push({ text: word, start, end: i, isWord: true });
      canStartRegex = prevNonWsChar !== '.' && REGEX_PREFIX_KEYWORDS.has(word);
      prevNonWsChar = word[word.length - 1];
      continue;
    }

    if (ch >= '0' && ch <= '9') {
      const start = i;
      i++;
      while (i < len && (isIdentPart(content[i]) || content[i] === '.')) i++;
      const num = content.slice(start, i);
      tokens.push({ text: num, start, end: i, isWord: false });
      canStartRegex = false;
      prevNonWsChar = num[num.length - 1];
      continue;
    }

    if (ch === '(') {
      parenStack.push(i);
      tokens.push({ text: '(', start: i, end: i + 1, isWord: false });
      canStartRegex = true;
      prevNonWsChar = '(';
      i++;
      continue;
    }

    if (ch === ')') {
      const openIdx = parenStack.pop();
      if (openIdx !== undefined) {
        const span = { start: openIdx, end: i };
        parenSpans.push(span);
        parenIndexByClose.set(i, parenSpans.length - 1);
      }
      tokens.push({ text: ')', start: i, end: i + 1, isWord: false });
      canStartRegex = false;
      prevNonWsChar = ')';
      i++;
      continue;
    }

    if (ch === '{') {
      mode.braceDepth++;
      if (modeStack.length === 1) {
        braceStack.push(i);
      }
      tokens.push({ text: '{', start: i, end: i + 1, isWord: false });
      canStartRegex = true;
      prevNonWsChar = '{';
      i++;
      continue;
    }

    if (ch === '}') {
      tokens.push({ text: '}', start: i, end: i + 1, isWord: false });
      if (mode.braceDepth > 0) {
        mode.braceDepth--;
        if (modeStack.length === 1) {
          const openIdx = braceStack.pop();
          if (openIdx !== undefined) {
            braceSpans.push({
              start: openIdx,
              end: i,
              isFunctionBody: detectFunctionBody(tokens, parenSpans, parenIndexByClose),
            });
          }
        }
        canStartRegex = true;
      } else if (modeStack.length > 1) {
        modeStack.pop();
        canStartRegex = false;
      } else {
        canStartRegex = true;
      }
      prevNonWsChar = '}';
      i++;
      continue;
    }

    if (ch === '=' && next === '>') {
      tokens.push({ text: '=>', start: i, end: i + 2, isWord: false });
      canStartRegex = true;
      prevNonWsChar = '>';
      i += 2;
      continue;
    }

    if (ch === '<' && next === '/') {
      tokens.push({ text: '</', start: i, end: i + 2, isWord: false });
      canStartRegex = false;
      prevNonWsChar = '/';
      i += 2;
      continue;
    }

    if ((ch === '+' && next === '+') || (ch === '-' && next === '-')) {
      tokens.push({ text: ch + next, start: i, end: i + 2, isWord: false });
      canStartRegex = false;
      prevNonWsChar = next;
      i += 2;
      continue;
    }

    tokens.push({ text: ch, start: i, end: i + 1, isWord: false });
    if (ch === '/' || REGEX_PREFIX_CHARS.has(ch)) {
      canStartRegex = true;
    } else {
      canStartRegex = false;
    }
    prevNonWsChar = ch;
    i++;
  }

  braceSpans.sort((a, b) => a.start - b.start);
  parenSpans.sort((a, b) => a.start - b.start);
  return { tokens, braceSpans, parenSpans };
}

function detectFunctionBody(
  tokens: LexToken[],
  parenSpans: ParenSpan[],
  parenIndexByClose: Map<number, number>,
): boolean {
  // Walk backwards from the matching '{' token (which is still in tokens before the current '}')
  // Find the last '{' corresponding to the just-popped open brace: instead, look up from the token stream
  // Actually, braceStack popped the openIdx, so find token with text === '{' and matching brace!
  // Wait: tokens has all tokens up to the closing '}'; find the matching '{' by depth!
  let depth = 1;
  let openTokenIdx = -1;
  for (let k = tokens.length - 2; k >= 0; k--) {
    if (tokens[k].text === '}') depth++;
    else if (tokens[k].text === '{') {
      depth--;
      if (depth === 0) {
        openTokenIdx = k;
        break;
      }
    }
  }
  if (openTokenIdx <= 0) return false;

  const prev = tokens[openTokenIdx - 1];
  if (prev.text === '=>') {
    return true;
  }

  // Find ')' immediately before '{' or separated by a TS return type annotation `: ReturnType`
  let parenCloseTokenIdx = -1;
  if (prev.text === ')') {
    parenCloseTokenIdx = openTokenIdx - 1;
  } else {
    // Check if there is `: <type>` between a `)` and `{` (no `;`, `{`, `}`, `=>`, `=`)
    let angleDepth = 0;
    let pDepth = 0;
    let bDepth = 0;
    for (let k = openTokenIdx - 1; k >= 0; k--) {
      const t = tokens[k].text;
      if (t === '>') angleDepth++;
      else if (t === '<') angleDepth = Math.max(0, angleDepth - 1);
      else if (t === ']') bDepth++;
      else if (t === '[') bDepth = Math.max(0, bDepth - 1);
      else if (t === ')') {
        if (angleDepth === 0 && bDepth === 0 && pDepth === 0) {
          // Verify there is a ':' between this ')' and '{'
          const hasColon = tokens
            .slice(k + 1, openTokenIdx)
            .some((tok) => tok.text === ':');
          if (hasColon) {
            parenCloseTokenIdx = k;
          }
          break;
        }
        pDepth++;
      } else if (t === '(') {
        pDepth = Math.max(0, pDepth - 1);
      } else if (t === ';' || t === '{' || t === '}' || t === '=>') {
        break;
      }
    }
  }

  if (parenCloseTokenIdx < 0) return false;

  const closeCharIdx = tokens[parenCloseTokenIdx].start;
  const spanIdx = parenIndexByClose.get(closeCharIdx);
  if (spanIdx === undefined) return false;
  const parenSpan = parenSpans[spanIdx];

  // Find token immediately before '('
  let beforeParenIdx = -1;
  for (let k = parenCloseTokenIdx - 1; k >= 0; k--) {
    if (tokens[k].start < parenSpan.start) {
      beforeParenIdx = k;
      break;
    }
  }

  if (beforeParenIdx < 0) return false;
  const beforeTok = tokens[beforeParenIdx];
  if (beforeTok.isWord && CONTROL_BEFORE_PAREN.has(beforeTok.text)) {
    return false;
  }

  return true;
}

function findEnclosingStatementSpanInRange(
  content: string,
  tokens: LexToken[],
  targetStart: number,
  targetEnd: number,
  rangeStart: number,
  rangeEnd: number,
): { start: number; end: number } {
  // Collect statement slices within [rangeStart, rangeEnd] at depth 0 relative to rangeStart
  const statements: Array<{ start: number; end: number }> = [];
  let braceDepth = 0;
  let parenDepth = 0;
  let bracketDepth = 0;

  let stmtStart = -1;
  let prevTok: LexToken | null = null;
  let prevClosedNonObjectBrace = false;

  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i];
    if (tok.start < rangeStart || tok.end > rangeEnd) continue;

    if (stmtStart === -1) {
      stmtStart = tok.start;
    }

    // Check ASI / post-block boundary at depth 0
    if (braceDepth === 0 && parenDepth === 0 && bracketDepth === 0 && prevTok) {
      const gap = content.slice(prevTok.end, tok.start);
      const hasNewline = gap.includes('\n');

      if (prevClosedNonObjectBrace) {
        const isContinuation =
          tok.text === 'else' ||
          tok.text === 'catch' ||
          tok.text === 'finally' ||
          tok.text === 'while' ||
          CONTINUATION_TOKENS.has(tok.text);
        if (!isContinuation) {
          statements.push({ start: stmtStart, end: prevTok.end });
          stmtStart = tok.start;
        }
        prevClosedNonObjectBrace = false;
      } else if (hasNewline) {
        const prevEndedExpr =
          prevTok.text === ')' ||
          prevTok.text === ']' ||
          prevTok.text === "'" ||
          prevTok.text === '"' ||
          prevTok.text === '`' ||
          prevTok.text.startsWith('/') ||
          prevTok.isWord ||
          (prevTok.text[0] >= '0' && prevTok.text[0] <= '9');
        const nextStartsStmt = !CONTINUATION_TOKENS.has(tok.text);
        if (prevEndedExpr && nextStartsStmt) {
          statements.push({ start: stmtStart, end: prevTok.end });
          stmtStart = tok.start;
        }
      }
    }

    if (tok.text === '{') {
      braceDepth++;
      prevClosedNonObjectBrace = false;
    } else if (tok.text === '}') {
      braceDepth = Math.max(0, braceDepth - 1);
      if (braceDepth === 0 && parenDepth === 0 && bracketDepth === 0) {
        prevClosedNonObjectBrace = true;
      }
    } else if (tok.text === '(') {
      parenDepth++;
      prevClosedNonObjectBrace = false;
    } else if (tok.text === ')') {
      parenDepth = Math.max(0, parenDepth - 1);
      prevClosedNonObjectBrace = false;
    } else if (tok.text === '[') {
      bracketDepth++;
      prevClosedNonObjectBrace = false;
    } else if (tok.text === ']') {
      bracketDepth = Math.max(0, bracketDepth - 1);
      prevClosedNonObjectBrace = false;
    } else if (tok.text === ';' && braceDepth === 0 && parenDepth === 0 && bracketDepth === 0) {
      statements.push({ start: stmtStart, end: tok.end });
      stmtStart = -1;
      prevClosedNonObjectBrace = false;
    } else {
      prevClosedNonObjectBrace = false;
    }

    prevTok = tok;
  }

  if (stmtStart !== -1 && prevTok) {
    statements.push({ start: stmtStart, end: prevTok.end });
  }

  const found =
    statements.find((s) => s.start <= targetStart && targetEnd <= s.end) ??
    statements.find((s) => s.start <= targetStart && targetStart <= s.end);

  return found ?? { start: rangeStart, end: rangeEnd };
}

const ROUTE_CALL_RE =
  /\b(?:app|router|server|fastify)\s*\.\s*(?:get|post|put|patch|delete|all|use|route)\s*\(/i;

/**
 * Extracts the enclosing function, route handler, or statement block around `matchIndex`
 * using TS/JSX-safe brace/paren balancing (respecting strings, templates, comments,
 * and regex literals) so per-handler checks do not leak across sibling functions/routes.
 */
export function extractEnclosingBlock(content: string, matchIndex: number): string {
  if (!content) return '';
  const safeIndex = Math.max(0, Math.min(matchIndex, content.length));
  const { tokens, braceSpans, parenSpans } = tokenizeForBlocks(content);

  // Find innermost enclosing function-like body { ... }
  const enclosingFns = braceSpans.filter(
    (b) => b.isFunctionBody && b.start < safeIndex && safeIndex <= b.end,
  );
  const innerFn = enclosingFns[enclosingFns.length - 1];

  if (!innerFn) {
    const span = findEnclosingStatementSpanInRange(
      content,
      tokens,
      safeIndex,
      safeIndex,
      0,
      content.length,
    );
    return content.slice(span.start, span.end);
  }

  // Check if the statement at safeIndex inside innerFn is itself a route call or
  // encloses a nested function body (e.g. `app.post('/webhook', async (req, res) => { ... })`
  // inside `registerRoutes(app) { ... }`).
  const innerStmtSpan = findEnclosingStatementSpanInRange(
    content,
    tokens,
    safeIndex,
    safeIndex,
    innerFn.start + 1,
    innerFn.end,
  );
  const innerStmtText = content.slice(innerStmtSpan.start, innerStmtSpan.end);
  const innerStmtHasNestedFn = braceSpans.some(
    (b) =>
      b.isFunctionBody &&
      b.start >= innerStmtSpan.start &&
      b.end <= innerStmtSpan.end,
  );
  if (innerStmtHasNestedFn || ROUTE_CALL_RE.test(innerStmtText)) {
    return innerStmtText;
  }

  // Check if innerFn is an inline callback inside a call expression like router.post(..., fn)
  const enclosingParens = parenSpans.filter(
    (p) => p.start < innerFn.start && innerFn.end < p.end,
  );
  const callParen = enclosingParens[enclosingParens.length - 1];

  const anchorStart = callParen ? callParen.start : innerFn.start;
  const anchorEnd = callParen ? callParen.end : innerFn.end;

  const parentFns = braceSpans.filter(
    (b) => b.isFunctionBody && b.start < anchorStart && anchorEnd < b.end,
  );
  const parentFn = parentFns[parentFns.length - 1];

  const rangeStart = parentFn ? parentFn.start + 1 : 0;
  const rangeEnd = parentFn ? parentFn.end : content.length;

  const span = findEnclosingStatementSpanInRange(
    content,
    tokens,
    anchorStart,
    anchorEnd,
    rangeStart,
    rangeEnd,
  );
  return content.slice(span.start, span.end);
}

export function getLineAndColumn(
  content: string,
  index: number,
): { line: number; column: number } {
  const safeIndex = Math.max(0, Math.min(index, content.length));
  const slice = content.slice(0, safeIndex);
  const lines = slice.split('\n');
  const line = lines.length;
  const column = lines[lines.length - 1].length + 1;
  return { line, column };
}

export function getLineSnippet(content: string, lineNumber: number): string {
  const lines = content.split(/\r?\n/);
  const idx = Math.max(0, Math.min(lineNumber - 1, lines.length - 1));
  return (lines[idx] ?? '').trim();
}

export function tryParseJavaScriptAst(content: string): acorn.Program | null {
  try {
    return acorn.parse(content, {
      ecmaVersion: 'latest',
      sourceType: 'module',
      locations: true,
    });
  } catch {
    try {
      return acorn.parse(content, {
        ecmaVersion: 'latest',
        sourceType: 'script',
        locations: true,
      });
    } catch {
      return null;
    }
  }
}

export interface CreateFindingInput {
  ruleId: string;
  unitName: string;
  title: string;
  severity: Severity;
  owaspAsvs: string;
  euStandard: EUStandard;
  category: RuleCategory;
  file: ScannedFile;
  line: number;
  column?: number;
  snippet?: string;
  exploitScenario: string;
  fixCode: string;
  remediationSummary: string;
  index?: number;
}

export function createFinding(input: CreateFindingInput): AuditFinding {
  const line = Math.max(1, input.line);
  const snippet = input.snippet ?? getLineSnippet(input.file.content, line);
  const suffix = input.index !== undefined ? `:${input.index}` : '';
  return {
    id: `${input.ruleId}:${input.file.path}:${line}${suffix}`,
    ruleId: input.ruleId,
    unitName: input.unitName,
    title: input.title,
    severity: input.severity,
    owaspAsvs: input.owaspAsvs,
    euStandard: input.euStandard,
    category: input.category,
    filePath: input.file.path,
    line,
    column: input.column,
    snippet,
    exploitScenario: input.exploitScenario,
    fixCode: input.fixCode,
    remediationSummary: input.remediationSummary,
  };
}

export interface PatternSpec {
  regex: RegExp;
  title: string;
  severity?: Severity;
  owaspAsvs?: string;
  euStandard?: EUStandard;
  exploitScenario: string;
  fixCode: string;
  remediationSummary: string;
}

export function scanPatterns(
  file: ScannedFile,
  cleanedContent: string,
  specs: PatternSpec[],
  meta: {
    ruleId: string;
    unitName: string;
    severity: Severity;
    owaspAsvs: string;
    euStandard: EUStandard;
    category: RuleCategory;
  },
): AuditFinding[] {
  const findings: AuditFinding[] = [];
  const seenLines = new Set<string>();

  for (const spec of specs) {
    const flags = spec.regex.flags.includes('g')
      ? spec.regex.flags
      : `${spec.regex.flags}g`;
    const re = new RegExp(spec.regex.source, flags);
    let match: RegExpExecArray | null;
    while ((match = re.exec(cleanedContent)) !== null) {
      if (match[0].length === 0) {
        re.lastIndex++;
        continue;
      }
      const { line, column } = getLineAndColumn(cleanedContent, match.index);
      const dedupeKey = `${spec.title}:${line}`;
      if (seenLines.has(dedupeKey)) continue;
      seenLines.add(dedupeKey);

      findings.push(
        createFinding({
          ruleId: meta.ruleId,
          unitName: meta.unitName,
          title: spec.title,
          severity: spec.severity ?? meta.severity,
          owaspAsvs: spec.owaspAsvs ?? meta.owaspAsvs,
          euStandard: spec.euStandard ?? meta.euStandard,
          category: meta.category,
          file,
          line,
          column,
          exploitScenario: spec.exploitScenario,
          fixCode: spec.fixCode,
          remediationSummary: spec.remediationSummary,
          index: findings.length,
        }),
      );
    }
  }

  return findings;
}
