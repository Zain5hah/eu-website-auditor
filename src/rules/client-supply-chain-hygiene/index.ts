import type { AuditFinding, AuditRule, ScannedFile } from '../../types/audit.ts';
import {
  createFinding,
  getLineAndColumn,
  stripHtmlCommentsPreserveLines,
} from '../shared.ts';

const RULE_META = {
  ruleId: 'client-supply-chain-hygiene',
  unitName: 'client-supply-chain-hygiene',
  severity: 'MEDIUM' as const,
  owaspAsvs: 'V14.2.3 Subresource Integrity',
  euStandard: 'EU Cyber Resilience Act' as const,
  category: 'gdpr-cra-hygiene' as const,
};

const SCRIPT_TAG_RE = /<script\b((?:[^>"']|"[^"]*"|'[^']*')*)>/gi;
const LINK_TAG_RE = /<link\b((?:[^>"']|"[^"]*"|'[^']*')*)>/gi;
const ANY_OPEN_TAG_RE = /<([a-zA-Z][a-zA-Z0-9:-]*)\b((?:[^>"']|"[^"]*"|'[^']*')*)>/g;

const TAILWIND_CDN_RE = /^(?:https?:)?\/\/cdn\.tailwindcss\.com(?:\/|\?|#|$)/i;
const EXTERNAL_HTTPS_OR_PROTO_REL_RE = /^(?:https:\/\/|\/\/)/i;
const VALID_SRI_HASH_RE =
  /^(?:sha256|sha384|sha512)-[A-Za-z0-9+/=]{16,}(?:\s+(?:sha256|sha384|sha512)-[A-Za-z0-9+/=]{16,})*$/;
const CROSSORIGIN_ATTR_RE =
  /(?:^|\s)crossorigin(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+))?(?=\s|\/|$)/i;
const INLINE_EVENT_HANDLER_RE =
  /(?:^|\s)(on(?:click|submit|change|input|load|error|mouseover|mouseout|mouseenter|mouseleave|focus|blur|keydown|keyup|keypress))\s*=/i;

function getAttrValue(attrs: string, attrName: string): string | null {
  const re = new RegExp(
    `(?:^|\\s)${attrName}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`,
    'i',
  );
  const m = re.exec(attrs);
  if (!m) return null;
  return (m[1] ?? m[2] ?? m[3] ?? '').trim();
}

function maskScriptAndStyleBodiesPreserveLines(cleanedHtml: string): string {
  const chars = cleanedHtml.split('');
  const maskBody = (reSource: string, tagPrefixLen: number) => {
    const re = new RegExp(reSource, 'gi');
    let m: RegExpExecArray | null;
    while ((m = re.exec(cleanedHtml)) !== null) {
      const attrs = m[1] ?? '';
      const body = m[2] ?? '';
      if (!body) continue;
      const bodyStart = m.index + tagPrefixLen + attrs.length + 1;
      for (let i = bodyStart; i < bodyStart + body.length && i < chars.length; i++) {
        if (chars[i] !== '\n') chars[i] = ' ';
      }
    }
  };

  maskBody('<script\\b((?:[^>"\']|"[^"]*"|\'[^\']*\')*)>([\\s\\S]*?)<\\/script\\s*>', 7);
  maskBody('<style\\b((?:[^>"\']|"[^"]*"|\'[^\']*\')*)>([\\s\\S]*?)<\\/style\\s*>', 6);
  return chars.join('');
}

export const clientSupplyChainHygieneRule: AuditRule = {
  id: RULE_META.ruleId,
  unitName: RULE_META.unitName,
  name: 'Client Supply-Chain, SRI & Strict CSP Hygiene',
  description:
    'Detects cdn.tailwindcss.com production runtime scripts, external scripts/stylesheets missing Subresource Integrity (integrity + crossorigin), and inline DOM event handlers blocking strict CSP.',
  category: RULE_META.category,
  severity: RULE_META.severity,
  owaspAsvs: RULE_META.owaspAsvs,
  euStandard: RULE_META.euStandard,
  supportedExtensions: ['.html', '.htm'],
  scan(file: ScannedFile): AuditFinding[] {
    if (file.language !== 'html') {
      return [];
    }

    const cleanedHtml = stripHtmlCommentsPreserveLines(file.content);
    const maskedHtml = maskScriptAndStyleBodiesPreserveLines(cleanedHtml);
    const findings: AuditFinding[] = [];
    const seenKeys = new Set<string>();
    const tailwindFlaggedOffsets = new Set<number>();

    const addFinding = (
      index: number,
      title: string,
      severity: AuditFinding['severity'],
      owaspAsvs: string,
      exploitScenario: string,
      fixCode: string,
      remediationSummary: string,
    ) => {
      const { line, column } = getLineAndColumn(maskedHtml, index);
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

    // Check 1 & 2a: <script src="..."> — cdn.tailwindcss.com + missing SRI/crossorigin
    const scriptRe = new RegExp(SCRIPT_TAG_RE.source, SCRIPT_TAG_RE.flags);
    let m: RegExpExecArray | null;
    while ((m = scriptRe.exec(maskedHtml)) !== null) {
      const attrs = m[1] ?? '';
      const src = getAttrValue(attrs, 'src');
      if (!src) continue;

      if (TAILWIND_CDN_RE.test(src)) {
        tailwindFlaggedOffsets.add(m.index);
        addFinding(
          m.index,
          'Tailwind Play CDN (cdn.tailwindcss.com) used as production runtime script',
          'MEDIUM',
          'V14.2.1 Runtime CDN Hygiene',
          'The Tailwind Play CDN script compiles CSS at runtime in the browser without Subresource Integrity, increases supply-chain exposure, and often requires unsafe CSP relaxation.',
          `<!-- Build and minify Tailwind CSS at build time and serve locally -->
<link rel="stylesheet" href="/assets/styles.css" />`,
          'Compile Tailwind CSS during the build step and serve static CSS instead of loading cdn.tailwindcss.com at runtime.',
        );
        continue;
      }

      if (tailwindFlaggedOffsets.has(m.index)) continue;
      if (!EXTERNAL_HTTPS_OR_PROTO_REL_RE.test(src)) continue;

      const integrity = getAttrValue(attrs, 'integrity') ?? '';
      const hasValidIntegrity = VALID_SRI_HASH_RE.test(integrity);
      const hasCrossorigin = CROSSORIGIN_ATTR_RE.test(attrs);
      if (!hasValidIntegrity || !hasCrossorigin) {
        addFinding(
          m.index,
          'External <script> missing Subresource Integrity (integrity) or crossorigin attribute',
          'MEDIUM',
          'V14.2.3 Subresource Integrity',
          'Loading third-party JavaScript without a cryptographic integrity="sha384-..." hash and crossorigin attribute allows a compromised CDN to execute arbitrary malicious code in visitors’ browsers.',
          `<script src="${src}" integrity="sha384-<base64-hash>" crossorigin="anonymous"></script>`,
          'Add a valid integrity="sha256|sha384|sha512-..." hash and crossorigin="anonymous" on all external <script> tags, or bundle assets locally.',
        );
      }
    }

    // Check 2b: <link rel="stylesheet" href="..."> — missing SRI/crossorigin
    const linkRe = new RegExp(LINK_TAG_RE.source, LINK_TAG_RE.flags);
    while ((m = linkRe.exec(maskedHtml)) !== null) {
      const attrs = m[1] ?? '';
      const rel = getAttrValue(attrs, 'rel') ?? '';
      if (!/\bstylesheet\b/i.test(rel)) continue;
      const href = getAttrValue(attrs, 'href');
      if (!href || !EXTERNAL_HTTPS_OR_PROTO_REL_RE.test(href)) continue;

      const integrity = getAttrValue(attrs, 'integrity') ?? '';
      const hasValidIntegrity = VALID_SRI_HASH_RE.test(integrity);
      const hasCrossorigin = CROSSORIGIN_ATTR_RE.test(attrs);
      if (!hasValidIntegrity || !hasCrossorigin) {
        addFinding(
          m.index,
          'External stylesheet <link> missing Subresource Integrity (integrity) or crossorigin attribute',
          'MEDIUM',
          'V14.2.3 Subresource Integrity',
          'Loading external CSS without Subresource Integrity (integrity + crossorigin) lets a compromised CDN inject malicious CSS keyloggers or UI-redressing rules.',
          `<link rel="stylesheet" href="${href}" integrity="sha384-<base64-hash>" crossorigin="anonymous" />`,
          'Add a cryptographic integrity="sha384-..." hash and crossorigin="anonymous" on external stylesheets, or self-host CSS locally.',
        );
      }
    }

    // Check 3: Inline DOM event handlers (onclick=, onsubmit=, etc.) blocking strict CSP
    const tagRe = new RegExp(ANY_OPEN_TAG_RE.source, ANY_OPEN_TAG_RE.flags);
    while ((m = tagRe.exec(maskedHtml)) !== null) {
      const attrs = m[2] ?? '';
      if (!attrs) continue;
      const handlerMatch = INLINE_EVENT_HANDLER_RE.exec(attrs);
      if (!handlerMatch) continue;
      const attrName = handlerMatch[1].toLowerCase();

      addFinding(
        m.index,
        `Inline HTML event handler (${attrName}=) blocks strict Content-Security-Policy`,
        'LOW',
        'V14.4.3 Strict CSP Hygiene',
        `Inline ${attrName}="..." attributes require script-src 'unsafe-inline' (or 'unsafe-hashes'), weakening Content-Security-Policy XSS protections.`,
        `<!-- Attach event listeners from an external script instead of inline attributes -->
<button type="button" id="action-btn">Continue</button>
<script src="/assets/app.js" defer></script>`,
        `Remove inline ${attrName}="..." attributes and attach listeners via element.addEventListener() in external JS.`,
      );
    }

    return findings;
  },
};
