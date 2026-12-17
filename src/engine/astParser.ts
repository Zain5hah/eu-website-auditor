import * as acorn from 'acorn';
import type { Node, Program } from 'acorn';

export interface LineColumn {
  line: number;
  column: number;
}

export interface RegexMatch {
  match: string;
  groups: string[];
  index: number;
  line: number;
  column: number;
  snippet: string;
}

export interface ParsedImport {
  source: string;
  line: number;
  column: number;
  snippet: string;
  kind: 'esm' | 'require' | 'dynamic';
}

/**
 * Computes 1-based line and 0-based column from a 0-based character offset.
 */
export function getLineAndColumn(content: string, index: number): LineColumn {
  const safeIndex = Math.max(0, Math.min(index, content.length));
  let line = 1;
  let lastNewline = -1;

  for (let i = 0; i < safeIndex; i++) {
    if (content.charCodeAt(i) === 10) {
      line++;
      lastNewline = i;
    }
  }

  return {
    line,
    column: safeIndex - lastNewline - 1,
  };
}

/**
 * Returns the 1-based line number for a 0-based character offset.
 */
export function getLineNumber(content: string, index: number): number {
  return getLineAndColumn(content, index).line;
}

/**
 * Extracts a trimmed single-line or bounded code snippet around a 1-based line number.
 */
export function getSnippet(content: string, line: number, maxLength = 160): string {
  const lines = content.split(/\r?\n/);
  const target = lines[line - 1] ?? '';
  const trimmed = target.trim();
  if (trimmed.length <= maxLength) {
    return trimmed;
  }
  return `${trimmed.slice(0, maxLength - 3)}...`;
}

/**
 * Finds all matches of a regex in content along with 1-based line, column, and snippet.
 */
export function findRegexMatches(content: string, pattern: RegExp): RegexMatch[] {
  const flags = pattern.flags.includes('g') ? pattern.flags : `${pattern.flags}g`;
  const regex = new RegExp(pattern.source, flags);
  const results: RegexMatch[] = [];

  let execResult: RegExpExecArray | null;
  while ((execResult = regex.exec(content)) !== null) {
    if (execResult[0].length === 0) {
      regex.lastIndex++;
      continue;
    }
    const { line, column } = getLineAndColumn(content, execResult.index);
    results.push({
      match: execResult[0],
      groups: execResult.slice(1),
      index: execResult.index,
      line,
      column,
      snippet: getSnippet(content, line),
    });
  }

  return results;
}

/**
 * Parses JavaScript/ESM/CJS source into an Acorn AST (zero network calls).
 * Returns null if the source uses syntax Acorn cannot parse directly (e.g. TS/JSX).
 */
export function parseAst(code: string): Program | null {
  try {
    return acorn.parse(code, {
      ecmaVersion: 'latest',
      sourceType: 'module',
      locations: true,
      allowHashBang: true,
      allowReturnOutsideFunction: true,
    });
  } catch {
    try {
      return acorn.parse(code, {
        ecmaVersion: 'latest',
        sourceType: 'script',
        locations: true,
        allowHashBang: true,
        allowReturnOutsideFunction: true,
      });
    } catch {
      return null;
    }
  }
}

/**
 * Recursively walks an Acorn AST node and invokes visitor on every node.
 */
export function walkAst(node: Node | null | undefined, visitor: (n: Node) => void): void {
  if (!node || typeof node !== 'object') {
    return;
  }

  visitor(node);

  const record = node as unknown as Record<string, unknown>;
  for (const key of Object.keys(record)) {
    if (key === 'loc' || key === 'start' || key === 'end' || key === 'type') {
      continue;
    }
    const value = record[key];
    if (Array.isArray(value)) {
      for (const item of value) {
        if (item && typeof item === 'object' && 'type' in item) {
          walkAst(item as Node, visitor);
        }
      }
    } else if (value && typeof value === 'object' && 'type' in value) {
      walkAst(value as Node, visitor);
    }
  }
}

/**
 * Extracts static import, require(), and dynamic import() specifiers from JS/TS code.
 * Uses Acorn AST when parseable and falls back to deterministic regex for TS/JSX.
 */
export function extractImports(code: string): ParsedImport[] {
  const imports: ParsedImport[] = [];
  const seen = new Set<string>();

  const addImport = (source: string, line: number, column: number, kind: ParsedImport['kind']) => {
    const key = `${kind}:${line}:${source}`;
    if (seen.has(key)) return;
    seen.add(key);
    imports.push({
      source,
      line,
      column,
      snippet: getSnippet(code, line),
      kind,
    });
  };

  const ast = parseAst(code);
  if (ast) {
    walkAst(ast, (node) => {
      const rec = node as unknown as Record<string, unknown>;
      if (node.type === 'ImportDeclaration') {
        const sourceNode = rec.source as { value?: unknown } | undefined;
        if (typeof sourceNode?.value === 'string' && node.loc) {
          addImport(sourceNode.value, node.loc.start.line, node.loc.start.column, 'esm');
        }
      } else if (node.type === 'ImportExpression') {
        const sourceNode = rec.source as { type?: string; value?: unknown } | undefined;
        if (sourceNode?.type === 'Literal' && typeof sourceNode.value === 'string' && node.loc) {
          addImport(sourceNode.value, node.loc.start.line, node.loc.start.column, 'dynamic');
        }
      } else if (node.type === 'CallExpression') {
        const callee = rec.callee as { type?: string; name?: string } | undefined;
        const args = rec.arguments as Array<{ type?: string; value?: unknown }> | undefined;
        if (
          callee?.type === 'Identifier' &&
          callee.name === 'require' &&
          args?.[0]?.type === 'Literal' &&
          typeof args[0].value === 'string' &&
          node.loc
        ) {
          addImport(args[0].value, node.loc.start.line, node.loc.start.column, 'require');
        }
      }
    });
    return imports;
  }

  // Fallback for TS/TSX/JSX syntax
  const esmRegex = /(?:^|\n)\s*(?:import|export)\s+(?:[^'"\n;]*?\s+from\s+)?['"]([^'"]+)['"]/g;
  for (const m of findRegexMatches(code, esmRegex)) {
    if (m.groups[0]) {
      addImport(m.groups[0], m.line, m.column, 'esm');
    }
  }

  const requireRegex = /\brequire\s*\(\s*['"]([^'"]+)['"]\s*\)/g;
  for (const m of findRegexMatches(code, requireRegex)) {
    if (m.groups[0]) {
      addImport(m.groups[0], m.line, m.column, 'require');
    }
  }

  const dynamicImportRegex = /\bimport\s*\(\s*['"]([^'"]+)['"]\s*\)/g;
  for (const m of findRegexMatches(code, dynamicImportRegex)) {
    if (m.groups[0]) {
      addImport(m.groups[0], m.line, m.column, 'dynamic');
    }
  }

  return imports;
}

export interface ExtractedHtmlLink {
  tagName: string;
  attrName: 'href' | 'src' | 'action';
  url: string;
  rel?: string;
  target?: string;
  line: number;
  column: number;
  snippet: string;
}

export interface ExtractedHtmlAsset {
  kind: 'script' | 'stylesheet' | 'manifest';
  url: string;
  line: number;
  column: number;
  snippet: string;
}

function maskHtmlCommentsPreserveLines(html: string): string {
  return html.replace(/<!--[\s\S]*?-->/g, (comment) =>
    comment.replace(/[^\n]/g, ' '),
  );
}

/**
 * Extracts a named HTML attribute value (double-quoted, single-quoted, or unquoted)
 * from a tag's raw attribute string.
 */
export function extractHtmlAttribute(attrs: string, name: string): string | null {
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const re = new RegExp(
    `(?:^|\\s)${escaped}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s"'=<>` + '`]+))',
    'i',
  );
  const match = re.exec(attrs);
  if (!match) return null;
  const val = match[1] ?? match[2] ?? match[3] ?? '';
  return val.trim();
}

/**
 * Deterministically extracts `<a href>`, `<script src>`, `<link href>`, `<img src>`,
 * `<iframe src>`, and `<form action>` references with exact 1-based line numbers.
 */
export function extractHtmlLinks(html: string): ExtractedHtmlLink[] {
  const masked = maskHtmlCommentsPreserveLines(html);
  const results: ExtractedHtmlLink[] = [];
  const tagRegex = /<(a|script|link|img|iframe|form|embed|object)\b([^>]*)>/gi;

  for (const m of findRegexMatches(masked, tagRegex)) {
    const tagName = (m.groups[0] ?? '').toLowerCase();
    const attrs = m.groups[1] ?? '';

    const attrName: 'href' | 'src' | 'action' =
      tagName === 'form'
        ? 'action'
        : tagName === 'a' || tagName === 'link'
          ? 'href'
          : 'src';

    const url = extractHtmlAttribute(attrs, attrName);
    if (!url) continue;

    const rel = extractHtmlAttribute(attrs, 'rel') ?? undefined;
    const target = extractHtmlAttribute(attrs, 'target') ?? undefined;

    results.push({
      tagName,
      attrName,
      url,
      rel,
      target,
      line: m.line,
      column: m.column,
      snippet: getSnippet(html, m.line),
    });
  }

  return results;
}

/**
 * Extracts linked `<script src>`, `<link rel="stylesheet" href>`, and
 * `<link rel="manifest" href>` asset URLs from an HTML document.
 */
export function extractHtmlAssetUrls(html: string): ExtractedHtmlAsset[] {
  const links = extractHtmlLinks(html);
  const assets: ExtractedHtmlAsset[] = [];

  for (const link of links) {
    if (link.tagName === 'script' && link.attrName === 'src') {
      assets.push({
        kind: 'script',
        url: link.url,
        line: link.line,
        column: link.column,
        snippet: link.snippet,
      });
    } else if (link.tagName === 'link' && link.attrName === 'href') {
      const relTokens = (link.rel ?? '')
        .toLowerCase()
        .split(/\s+/)
        .filter(Boolean);
      if (relTokens.includes('stylesheet')) {
        assets.push({
          kind: 'stylesheet',
          url: link.url,
          line: link.line,
          column: link.column,
          snippet: link.snippet,
        });
      } else if (relTokens.includes('manifest')) {
        assets.push({
          kind: 'manifest',
          url: link.url,
          line: link.line,
          column: link.column,
          snippet: link.snippet,
        });
      }
    }
  }

  return assets;
}

/**
 * Extracts the `content` directive string of `<meta http-equiv="Content-Security-Policy" ...>`
 * if declared in the HTML document.
 */
export function extractHtmlMetaCsp(html: string): string | null {
  const masked = maskHtmlCommentsPreserveLines(html);
  const metaRegex = /<meta\b([^>]*)>/gi;

  for (const m of findRegexMatches(masked, metaRegex)) {
    const attrs = m.groups[0] ?? '';
    const httpEquiv = extractHtmlAttribute(attrs, 'http-equiv');
    if (httpEquiv && httpEquiv.toLowerCase() === 'content-security-policy') {
      const content = extractHtmlAttribute(attrs, 'content');
      if (content !== null) {
        return content;
      }
    }
  }

  return null;
}
