import type { AuditFinding, AuditRule, ScannedFile } from '../../types/audit.ts';
import {
  createFinding,
  getLineAndColumn,
  stripHtmlCommentsPreserveLines,
} from '../shared.ts';

const RULE_META = {
  ruleId: 'eu-hardening-accessibility',
  unitName: 'eu-hardening-accessibility',
  severity: 'LOW' as const,
  owaspAsvs: 'V14.4.3 HTTP & Browser Hardening',
  euStandard: 'NIS2' as const,
  category: 'gdpr-cra-hygiene' as const,
};

const META_TAG_RE = /<meta\b((?:[^>"']|"[^"]*"|'[^']*')*)>/gi;
const IMG_TAG_RE = /<img\b((?:[^>"']|"[^"]*"|'[^']*')*)>/gi;
const LABEL_TAG_RE = /<label\b((?:[^>"']|"[^"]*"|'[^']*')*)>([\s\S]*?)<\/label\s*>/gi;
const INPUT_TAG_RE = /<input\b((?:[^>"']|"[^"]*"|'[^']*')*)>/gi;

const WEAK_REFERRER_POLICY_RE = /^(?:unsafe-url|no-referrer-when-downgrade|origin)$/i;
const EXEMPT_INPUT_TYPES_RE = /^(?:hidden|submit|button|reset|image)$/i;

function getAttrValue(attrs: string, attrName: string): string | null {
  const re = new RegExp(
    `(?:^|\\s)${attrName}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`,
    'i',
  );
  const m = re.exec(attrs);
  if (!m) return null;
  return (m[1] ?? m[2] ?? m[3] ?? '').trim();
}

function hasAttr(attrs: string, attrName: string): boolean {
  const re = new RegExp(
    `(?:^|\\s)${attrName}(?:\\s*=\\s*(?:"[^"]*"|'[^']*'|[^\\s>]+))?(?=\\s|\\/|$)`,
    'i',
  );
  return re.test(attrs);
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

export const euHardeningAccessibilityRule: AuditRule = {
  id: RULE_META.ruleId,
  unitName: RULE_META.unitName,
  name: 'Browser Hardening, Fingerprinting & EAA/WCAG Accessibility',
  description:
    'Detects missing or weak <meta name="referrer">, <meta name="generator"> stack disclosure, <img> missing alt attributes, and form <input> controls missing accessible labels (EAA / WCAG 2.1).',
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

    const addFinding = (
      index: number,
      title: string,
      owaspAsvs: string,
      euStandard: AuditFinding['euStandard'],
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
          severity: 'LOW',
          owaspAsvs,
          euStandard,
          title,
          exploitScenario,
          fixCode,
          remediationSummary,
          index: findings.length,
        }),
      );
    };

    // Inspect <meta> tags for referrer policy and generator fingerprint disclosure
    let hasMetaReferrer = false;
    const metaRe = new RegExp(META_TAG_RE.source, META_TAG_RE.flags);
    let m: RegExpExecArray | null;
    while ((m = metaRe.exec(maskedHtml)) !== null) {
      const attrs = m[1] ?? '';
      const nameVal = (getAttrValue(attrs, 'name') ?? '').toLowerCase();
      if (!nameVal) continue;

      if (nameVal === 'referrer') {
        hasMetaReferrer = true;
        const policy = getAttrValue(attrs, 'content') ?? '';
        if (!policy || WEAK_REFERRER_POLICY_RE.test(policy)) {
          addFinding(
            m.index,
            'Weak <meta name="referrer"> policy risks leaking URL paths and query parameters',
            'V14.4.3 HTTP & Browser Hardening',
            'NIS2',
            'Permissive referrer policies (unsafe-url, no-referrer-when-downgrade, or origin) leak route paths or query parameters to third-party origins in Referer headers.',
            `<meta name="referrer" content="strict-origin-when-cross-origin" />`,
            'Set <meta name="referrer" content="strict-origin-when-cross-origin" /> (or no-referrer) and enforce the Referrer-Policy HTTP header.',
          );
        }
      } else if (nameVal === 'generator') {
        const contentVal = getAttrValue(attrs, 'content') ?? '';
        if (contentVal.length > 0) {
          addFinding(
            m.index,
            'Version/stack fingerprint disclosed via <meta name="generator">',
            'V14.3.3 Fingerprint Minimization',
            'NIS2',
            'Advertising CMS, framework, or build tool versions via <meta name="generator"> helps attackers match known CVEs against your deployment.',
            `<!-- Remove <meta name="generator" ...> from production HTML output -->`,
            'Remove <meta name="generator"> tags from production HTML templates.',
          );
        }
      }
    }

    // Check 1: Missing <meta name="referrer"> when <head> exists
    const headIdx = maskedHtml.search(/<head\b/i);
    if (headIdx >= 0 && !hasMetaReferrer) {
      addFinding(
        headIdx,
        'Missing <meta name="referrer"> policy weakens referrer privacy',
        'V14.4.3 HTTP & Browser Hardening',
        'NIS2',
        'Without <meta name="referrer"> or a strict Referrer-Policy HTTP header, cross-origin navigations and subresource requests can leak origin or URL context.',
        `<meta name="referrer" content="strict-origin-when-cross-origin" />`,
        'Add <meta name="referrer" content="strict-origin-when-cross-origin" /> inside <head> (and configure the Referrer-Policy HTTP header).',
      );
    }

    // Check 3: EAA / WCAG 2.1 SC 1.1.1 — <img> missing alt
    const imgRe = new RegExp(IMG_TAG_RE.source, IMG_TAG_RE.flags);
    while ((m = imgRe.exec(maskedHtml)) !== null) {
      const attrs = m[1] ?? '';
      const hasAlt = hasAttr(attrs, 'alt');
      const ariaHidden = (getAttrValue(attrs, 'aria-hidden') ?? '').toLowerCase() === 'true';
      const roleVal = (getAttrValue(attrs, 'role') ?? '').toLowerCase();
      const isDecorativeRole = roleVal === 'presentation' || roleVal === 'none';

      if (hasAlt || ariaHidden || isDecorativeRole) continue;

      addFinding(
        m.index,
        'Image element (<img>) missing alt attribute (EAA / WCAG 2.1 SC 1.1.1)',
        'EAA / WCAG 2.1 SC 1.1.1 Non-text Content',
        'EU Cyber Resilience Act',
        'Images without an alt attribute prevent screen-reader users from understanding visual content, violating European Accessibility Act (EAA) and WCAG 2.1 SC 1.1.1 requirements.',
        `<!-- Provide descriptive alt text, or alt="" for purely decorative images -->
<img src="/assets/logo.svg" alt="Company Name" />`,
        'Add a descriptive alt="..." attribute to informative <img> elements, or alt="" / aria-hidden="true" for decorative images.',
      );
    }

    // Check 4: EAA / WCAG 2.1 SC 1.3.1 — form/checkout <input> missing accessible label
    const labelForIds = new Set<string>();
    const labelSpans: Array<{ start: number; end: number }> = [];
    const labelRe = new RegExp(LABEL_TAG_RE.source, LABEL_TAG_RE.flags);
    while ((m = labelRe.exec(maskedHtml)) !== null) {
      const lAttrs = m[1] ?? '';
      const forId = getAttrValue(lAttrs, 'for');
      if (forId) {
        labelForIds.add(forId);
      }
      labelSpans.push({ start: m.index, end: m.index + m[0].length });
    }

    const inputRe = new RegExp(INPUT_TAG_RE.source, INPUT_TAG_RE.flags);
    while ((m = inputRe.exec(maskedHtml)) !== null) {
      const attrs = m[1] ?? '';
      const inputType = (getAttrValue(attrs, 'type') ?? 'text').toLowerCase();
      if (EXEMPT_INPUT_TYPES_RE.test(inputType)) continue;
      if ((getAttrValue(attrs, 'aria-hidden') ?? '').toLowerCase() === 'true') continue;

      const inputId = getAttrValue(attrs, 'id');
      const hasMatchingForLabel = Boolean(inputId && labelForIds.has(inputId));
      const isEnclosedInLabel = labelSpans.some(
        (span) => m!.index > span.start && m!.index < span.end,
      );
      const hasAriaLabel = Boolean(getAttrValue(attrs, 'aria-label'));
      const hasAriaLabelledBy = Boolean(getAttrValue(attrs, 'aria-labelledby'));
      const hasTitle = Boolean(getAttrValue(attrs, 'title'));

      if (
        hasMatchingForLabel ||
        isEnclosedInLabel ||
        hasAriaLabel ||
        hasAriaLabelledBy ||
        hasTitle
      ) {
        continue;
      }

      addFinding(
        m.index,
        'Form <input> missing associated <label>, aria-label, or aria-labelledby (EAA / WCAG 2.1 SC 1.3.1)',
        'EAA / WCAG 2.1 SC 1.3.1 Info & Relationships',
        'EU Cyber Resilience Act',
        'Form and checkout inputs without an associated <label for="...">, enclosing <label>, aria-label, or aria-labelledby are inaccessible to screen readers under the European Accessibility Act (EAA).',
        `<label for="customer-email">Email address</label>
<input id="customer-email" type="email" name="email" autocomplete="email" />`,
        'Associate every interactive <input> with a <label for="...">, an enclosing <label>, or an explicit aria-label/aria-labelledby.',
      );
    }

    return findings;
  },
};
