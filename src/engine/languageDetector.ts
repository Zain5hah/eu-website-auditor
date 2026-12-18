import type { ScannedFile } from '../types/audit';

export interface ScriptDetectionResult {
  primaryLanguage: ScannedFile['language'];
  displayLabel: string;
  embeddedLanguages: Array<'js' | 'css'>;
  isMixed: boolean;
  suggestedFilename: string;
  confidence: 'high' | 'medium' | 'low';
}

const NON_JS_SCRIPT_TYPE_RE =
  /\btype\s*=\s*["'](?:application\/(?:ld\+)?json|text\/template|importmap|text\/html|text\/plain)["']/i;

function detectEmbeddedHtmlLanguages(html: string): Array<'js' | 'css'> {
  const embedded: Array<'js' | 'css'> = [];

  const scriptRe = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  let scriptMatch: RegExpExecArray | null;
  while ((scriptMatch = scriptRe.exec(html)) !== null) {
    const attrs = scriptMatch[1] ?? '';
    const body = scriptMatch[2] ?? '';
    if (NON_JS_SCRIPT_TYPE_RE.test(attrs)) continue;
    if (body.trim().length > 0) {
      embedded.push('js');
      break;
    }
  }

  const styleRe = /<style\b[^>]*>([\s\S]*?)<\/style>/gi;
  let styleMatch: RegExpExecArray | null;
  while ((styleMatch = styleRe.exec(html)) !== null) {
    if ((styleMatch[1] ?? '').trim().length > 0) {
      embedded.push('css');
      break;
    }
  }

  return embedded;
}

function formatHtmlLabel(embedded: Array<'js' | 'css'>): string {
  if (embedded.includes('js') && embedded.includes('css')) {
    return 'HTML + Embedded JS/CSS (.html)';
  }
  if (embedded.includes('js')) {
    return 'HTML + Embedded JS (.html)';
  }
  if (embedded.includes('css')) {
    return 'HTML + Embedded CSS (.html)';
  }
  return 'HTML (.html)';
}

/**
 * Deterministically classifies pasted or unlabeled source snippets into their primary
 * language and any embedded languages (zero AI, zero network calls).
 */
export function detectScriptLanguage(content: string): ScriptDetectionResult {
  const trimmed = content.trim();

  // 1. Empty / whitespace defaults to TypeScript
  if (!trimmed) {
    return {
      primaryLanguage: 'ts',
      displayLabel: 'TypeScript (.ts)',
      embeddedLanguages: [],
      isMixed: false,
      suggestedFilename: 'src/handler.ts',
      confidence: 'low',
    };
  }

  // 2. HTML & Mixed HTML+JS/CSS
  const outsideScriptAndStyle = trimmed
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, ' ');

  const hasTopLevelJsTsOutsideScripts =
    /(?:^|\n)\s*(?:import\s+(?:[\w*{'"`]|type\s)|export\s+(?:default\s+|const\s+|let\s+|var\s+|function\s+|class\s+|interface\s+|type\s+|async\s+)|(?:const|let|var)\s+[A-Za-z_$][\w$]*\s*(?::[^=]+)?=|(?:async\s+)?function\s+[A-Za-z_$]|interface\s+[A-Za-z_$]|type\s+[A-Za-z_$][\w$]*\s*=)/.test(
      outsideScriptAndStyle,
    ) || /=>\s*[{(]/.test(outsideScriptAndStyle);

  const hasJsxReactMarkers =
    /\bimport\s+React\b|\bclassName\s*=|\bdangerouslySetInnerHTML\s*=/.test(
      outsideScriptAndStyle,
    );

  const hasHtmlDocMarker =
    !hasTopLevelJsTsOutsideScripts &&
    !hasJsxReactMarkers &&
    /<!doctype\s+html\b|<html\b|<head\b|<body\b/i.test(trimmed);

  const hasStandaloneHtmlBlock =
    /<script\b[^>]*>[\s\S]*?<\/script>/i.test(trimmed) ||
    /<style\b[^>]*>[\s\S]*?<\/style>/i.test(trimmed) ||
    /<form\b[^>]*>[\s\S]*?<\/form>/i.test(trimmed);

  const structuralHtmlTags =
    outsideScriptAndStyle.match(
      /<(?:meta|link|div|input|img|button|table|form|p|span|h[1-6]|section|header|footer|nav|main|ul|ol|li|label|select|textarea|iframe|a)\b/gi,
    ) ?? [];

  if (
    hasHtmlDocMarker ||
    (!hasTopLevelJsTsOutsideScripts &&
      !hasJsxReactMarkers &&
      (hasStandaloneHtmlBlock || structuralHtmlTags.length >= 2))
  ) {
    const embeddedLanguages = detectEmbeddedHtmlLanguages(trimmed);
    return {
      primaryLanguage: 'html',
      displayLabel: formatHtmlLabel(embeddedLanguages),
      embeddedLanguages,
      isMixed: embeddedLanguages.length > 0,
      suggestedFilename: 'index.html',
      confidence: hasHtmlDocMarker || hasStandaloneHtmlBlock ? 'high' : 'medium',
    };
  }

  // 3. JSON / package.json
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      if (parsed !== null && typeof parsed === 'object') {
        const record = !Array.isArray(parsed) ? (parsed as Record<string, unknown>) : null;
        const isPackageJson =
          record !== null &&
          ('dependencies' in record || 'devDependencies' in record || 'scripts' in record);
        return {
          primaryLanguage: 'json',
          displayLabel: isPackageJson ? 'package.json (.json)' : 'JSON (.json)',
          embeddedLanguages: [],
          isMixed: false,
          suggestedFilename: isPackageJson ? 'package.json' : 'data.json',
          confidence: 'high',
        };
      }
    } catch {
      // Not valid JSON
    }
  }

  const hasJsTsKeywords =
    /(?:^|[^\w@])\b(?:const|let|function|interface|class)\b|(?:^|[^\w@])\bvar\s+[A-Za-z_$]|(?:^|[^\w@])\b(?:import|export)\b|=>/.test(
      trimmed,
    );

  // 4. Environment (.env)
  const nonEmptyEnvLines = trimmed
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.startsWith('#'));

  const isEnvFormat =
    !hasJsTsKeywords &&
    nonEmptyEnvLines.length > 0 &&
    nonEmptyEnvLines.some((line) => /^[A-Z][A-Z0-9_]{1,}=/.test(line)) &&
    nonEmptyEnvLines.every((line) => /^[A-Za-z_][A-Za-z0-9_.]*\s*=(?!=)/.test(line));

  if (isEnvFormat) {
    return {
      primaryLanguage: 'env',
      displayLabel: 'Environment (.env)',
      embeddedLanguages: [],
      isMixed: false,
      suggestedFilename: '.env',
      confidence: 'high',
    };
  }

  // 5. SQL
  if (
    !hasJsTsKeywords &&
    /(?:^|\n|;)\s*(?:CREATE\s+(?:OR\s+REPLACE\s+)?TABLE|ALTER\s+TABLE|DROP\s+TABLE|INSERT\s+INTO|DELETE\s+FROM|UPDATE\s+[A-Za-z_"`[\]]+\s+SET\b|SELECT\s+[\s\S]+?\s+FROM\b)/i.test(
      trimmed,
    )
  ) {
    return {
      primaryLanguage: 'sql',
      displayLabel: 'SQL (.sql)',
      embeddedLanguages: [],
      isMixed: false,
      suggestedFilename: 'schema.sql',
      confidence: 'high',
    };
  }

  // 6. CSS
  const hasHtmlTags = /<\/?[a-z][a-z0-9-]*(?:\s|>|\/>)/i.test(trimmed);
  if (
    !hasHtmlTags &&
    !hasJsTsKeywords &&
    !trimmed.startsWith('<?php') &&
    /(?:@(?:media|import|keyframes|font-face|layer|supports)\b|:root\s*\{|(?:^|\n|\})\s*[.#a-zA-Z*:[\]][^{}\n;]*\{\s*[a-z-]+\s*:[^;{}]+;)/m.test(
      trimmed,
    )
  ) {
    return {
      primaryLanguage: 'css',
      displayLabel: 'CSS (.css)',
      embeddedLanguages: [],
      isMixed: false,
      suggestedFilename: 'styles.css',
      confidence: 'high',
    };
  }

  // 7. TSX / JSX
  const withoutStrings = trimmed
    .replace(/`(?:\\[\s\S]|[^`\\])*`/g, '""')
    .replace(/'(?:\\[\s\S]|[^'\\])*'/g, '""')
    .replace(/"(?:\\[\s\S]|[^"\\])*"/g, '""');

  const hasJsxSyntax =
    /<[A-Z][A-Za-z0-9]*(?:\s|>|\/>)/.test(withoutStrings) ||
    /(?:=>|return)\s*\(?\s*<[a-zA-Z][\w-]*(?:\s|>|\/>)/.test(withoutStrings) ||
    /<\/[a-z][a-z0-9-]*>/.test(withoutStrings) ||
    /\bclassName\s*=/.test(trimmed) ||
    /\bdangerouslySetInnerHTML\s*=/.test(trimmed) ||
    /<>\s*[\s\S]*<\/>/.test(withoutStrings);

  const hasTsAnnotations =
    /(?:^|\n)\s*(?:interface\s+[A-Za-z_$]\w*|type\s+[A-Za-z_$]\w*\s*=|enum\s+[A-Za-z_$]\w*|import\s+type\s+|export\s+type\s+)/.test(
      trimmed,
    ) ||
    /:\s*(?:string|number|boolean|unknown|any|void|never|object|React\.[A-Z]\w*|Record<|Promise<|Partial<|Readonly<|Array<|[A-Z]\w*\[\])(?:\s*[=;),{\]}|&]|$)/.test(
      trimmed,
    ) ||
    /\bas\s+(?:string|number|boolean|unknown|any|const|[A-Z]\w*)\b/.test(trimmed);

  if (hasJsxSyntax) {
    if (hasTsAnnotations) {
      return {
        primaryLanguage: 'tsx',
        displayLabel: 'React TSX (.tsx)',
        embeddedLanguages: [],
        isMixed: false,
        suggestedFilename: 'src/Component.tsx',
        confidence: 'high',
      };
    }
    return {
      primaryLanguage: 'jsx',
      displayLabel: 'React JSX (.jsx)',
      embeddedLanguages: [],
      isMixed: false,
      suggestedFilename: 'src/Component.jsx',
      confidence: 'high',
    };
  }

  // 8. Other (PHP / Python) — checked before generic JS keyword matching so Python `import mod` + `def` isn't misclassified as JS
  if (/<\?php\b/i.test(trimmed)) {
    return {
      primaryLanguage: 'other',
      displayLabel: 'PHP (.php)',
      embeddedLanguages: [],
      isMixed: false,
      suggestedFilename: 'script.php',
      confidence: 'high',
    };
  }

  const hasExplicitJsSyntax =
    /(?:^|\n)\s*(?:const|let|var\s+[A-Za-z_$]|function\b|export\b|import\s+(?:[\w*{]+\s+from\s+['"]|['"]))/.test(
      trimmed,
    ) || /=>/.test(trimmed);

  if (
    !hasExplicitJsSyntax &&
    (/(?:^|\n)\s*def\s+[a-zA-Z_]\w*\s*\([^)]*\)\s*(?:->\s*[^:\n]+)?\s*:/m.test(trimmed) ||
      (!trimmed.includes('{') &&
        /(?:^|\n)\s*(?:from\s+[a-z_][\w.]*\s+import\s+|import\s+[a-z_][\w.]*(?:\s+as\s+\w+)?\s*$)/m.test(
          trimmed,
        )))
  ) {
    return {
      primaryLanguage: 'other',
      displayLabel: 'Python (.py)',
      embeddedLanguages: [],
      isMixed: false,
      suggestedFilename: 'script.py',
      confidence: 'medium',
    };
  }

  // 9. TypeScript vs JavaScript
  if (hasTsAnnotations) {
    return {
      primaryLanguage: 'ts',
      displayLabel: 'TypeScript (.ts)',
      embeddedLanguages: [],
      isMixed: false,
      suggestedFilename: 'src/handler.ts',
      confidence: 'high',
    };
  }

  if (
    /\b(?:const|let|function|import|export|require|document|window|localStorage|sessionStorage|fetch|app|router)\b|\bvar\s+[A-Za-z_$]|=>|console\.(?:log|warn|error)/.test(
      trimmed,
    )
  ) {
    return {
      primaryLanguage: 'js',
      displayLabel: 'JavaScript (.js)',
      embeddedLanguages: [],
      isMixed: false,
      suggestedFilename: 'src/handler.js',
      confidence: 'high',
    };
  }

  return {
    primaryLanguage: 'ts',
    displayLabel: 'TypeScript (.ts)',
    embeddedLanguages: [],
    isMixed: false,
    suggestedFilename: 'src/handler.ts',
    confidence: 'low',
  };
}
