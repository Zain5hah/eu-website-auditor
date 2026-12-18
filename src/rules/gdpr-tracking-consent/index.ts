import type { AuditFinding, AuditRule, ScannedFile } from '../../types/audit.ts';
import {
  createFinding,
  extractEnclosingBlock,
  getLineAndColumn,
  isCodeFile,
  maskHtmlToInlineScriptsPreserveLines,
  stripCommentsPreserveLines,
  stripHtmlCommentsPreserveLines,
} from '../shared.ts';

const RULE_META = {
  ruleId: 'gdpr-tracking-consent',
  unitName: 'gdpr-tracking-consent',
  severity: 'MEDIUM' as const,
  owaspAsvs: 'V8.3 / V14.4 Pre-Consent Tracking',
  euStandard: 'GDPR Art. 25/32' as const,
  category: 'gdpr-cra-hygiene' as const,
};

const TRACKER_SCRIPT_SRC_RE =
  /(?:googletagmanager\.com\/(?:gtag\/js|gtm\.js)|google-analytics\.com\/(?:analytics\.js|ga\.js)|connect\.facebook\.net\/[^'"\s]*fbevents\.js|analytics\.tiktok\.com|snap\.licdn\.com|(?:static|script)\.hotjar\.com|bat\.bing\.com|analytics\.twitter\.com|static\.ads-twitter\.com|mc\.yandex\.ru|cdn\.segment\.com\/analytics\.js|plausible\.io\/js\/|cdn\.mxpnl\.com|cdn\.amplitude\.com)/i;

const TRACKER_JS_URL_RE =
  /['"`](?:https?:)?\/\/(?:[^'"`\s]*?(?:googletagmanager\.com\/(?:gtag\/js|gtm\.js)|google-analytics\.com\/(?:analytics\.js|ga\.js)|connect\.facebook\.net\/[^'"`\s]*fbevents\.js|analytics\.tiktok\.com|snap\.licdn\.com|(?:static|script)\.hotjar\.com|bat\.bing\.com|mc\.yandex\.ru|cdn\.segment\.com\/analytics\.js))[^'"`\s]*['"`]/gi;

const TRACKER_JS_CALL_RE =
  /\b(?:gtag\s*\(\s*['"`](?:config|event)['"`]|fbq\s*\(\s*['"`](?:init|track|trackCustom)['"`]|ttq\s*\.\s*load\s*\(|hj\s*\(\s*['"`](?:init|stateChange)['"`])/g;

const FONT_CDN_HOST_RE =
  /(?:fonts\.googleapis\.com|fonts\.gstatic\.com|use\.typekit\.net|cdn\.jsdelivr\.net|cdnjs\.cloudflare\.com|unpkg\.com)/i;

const FONT_CDN_JS_URL_RE =
  /['"`](?:https?:)?\/\/(?:fonts\.googleapis\.com|fonts\.gstatic\.com|use\.typekit\.net|cdn\.jsdelivr\.net|cdnjs\.cloudflare\.com|unpkg\.com)(?:\/[^'"`\s]*)?['"`]/gi;

const CMP_CONSENT_GUARD_RE =
  /\b(?:OneTrust|OptanonActiveGroups|OptanonWrapper|Cookiebot|Usercentrics|__tcfapi|hasConsent|consentGranted|cookieConsent|onConsent|grantConsent)\b|consent\s*\.\s*granted\b/i;

const STRICTLY_NECESSARY_CONSENT_COOKIE_RE =
  /['"`]\s*(?:cookie_consent|cookieconsent|consent_status|consent_preferences|eu_consent|cookie_preferences)\s*=/i;

const COOKIE_WRITE_RE = /\bdocument\.cookie\s*=(?!=)/g;

const SCRIPT_TAG_RE = /<script\b((?:[^>"']|"[^"]*"|'[^']*')*)>/gi;
const LINK_TAG_RE = /<link\b((?:[^>"']|"[^"]*"|'[^']*')*)>/gi;
const STYLE_BLOCK_RE = /<style\b((?:[^>"']|"[^"]*"|'[^']*')*)>([\s\S]*?)<\/style\s*>/gi;
const CSS_IMPORT_RE =
  /@import\s+(?:url\s*\(\s*)?(?:"([^"]*)"|'([^']*)'|([^\s);]+))/gi;

const BANNER_CONTAINER_OPEN_RE =
  /<(div|section|aside|dialog|form|footer|nav)\b((?:[^>"']|"[^"]*"|'[^']*')*)>/gi;
const BANNER_ATTR_MARKER_RE =
  /\b(?:id|class|role|aria-label|data-[\w-]+)\s*=\s*(?:"[^"]*\b(?:cookie|consent|gdpr|cmp|privacy[-_]?banner|cookie[-_]?banner|cookie[-_]?notice|cookie[-_]?modal)\b[^"]*"|'[^']*\b(?:cookie|consent|gdpr|cmp|privacy[-_]?banner|cookie[-_]?banner|cookie[-_]?notice|cookie[-_]?modal)\b[^']*')/i;

const NON_ESSENTIAL_CHECKBOX_RE =
  /\b(?:ads|advertising|analytics|marketing|tracking|personalised|personalized|cross[-_\s]?site|targeting|profiling|statistics|performance)\b/i;

const ACCEPT_ALL_LABEL_RE =
  /\b(?:accept\s+all|allow\s+all|agree\s+all|accept\s+all\s+cookies|alle\s+akzeptieren|alles\s+akzeptieren|alle\s+zulassen|tout\s+accepter|accepter\s+tout)\b/i;

const REJECT_ALL_LABEL_RE =
  /\b(?:reject\s+all|decline(?:\s+all)?|refuse\s+all|only\s+necessary|necessary\s+only|essential\s+only|only\s+essential|reject\s+non-essential|alle\s+ablehnen|alles\s+ablehnen|nur\s+notwendige|nur\s+erforderliche|tout\s+refuser|refuser\s+tout|uniquement\s+les\s+essentiels|continuer\s+sans\s+accepter)\b/i;

function getAttrValue(attrs: string, attrName: string): string | null {
  const re = new RegExp(
    `(?:^|\\s)${attrName}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`,
    'i',
  );
  const m = re.exec(attrs);
  if (!m) return null;
  return (m[1] ?? m[2] ?? m[3] ?? '').trim();
}

function hasTagLevelConsentGating(attrs: string): boolean {
  const typeVal = getAttrValue(attrs, 'type');
  if (!typeVal || typeVal.toLowerCase() !== 'text/plain') {
    return false;
  }
  return (
    /(?:^|\s)data-(?:cookieconsent|category|consent|ot-ignore)\s*=/i.test(attrs) ||
    /\boptanon-category-[\w-]+/i.test(attrs)
  );
}

function maskRangePreserveNewlines(chars: string[], start: number, end: number): void {
  for (let i = start; i < end && i < chars.length; i++) {
    if (chars[i] !== '\n') {
      chars[i] = ' ';
    }
  }
}

/**
 * Masks <meta ...>, <script>...</script> bodies, and <style>...</style> bodies
 * while preserving opening tags (<script ...>, <link ...>) and newlines so line numbers
 * remain identical to the original HTML file.
 */
function prepareHtmlForTagScan(cleanedHtml: string): string {
  const chars = cleanedHtml.split('');

  const metaRe = /<meta\b((?:[^>"']|"[^"]*"|'[^']*')*)>/gi;
  let m: RegExpExecArray | null;
  while ((m = metaRe.exec(cleanedHtml)) !== null) {
    maskRangePreserveNewlines(chars, m.index, m.index + m[0].length);
  }

  const scriptFullRe = /<script\b((?:[^>"']|"[^"]*"|'[^']*')*)>([\s\S]*?)<\/script\s*>/gi;
  while ((m = scriptFullRe.exec(cleanedHtml)) !== null) {
    const body = m[2] ?? '';
    if (body) {
      const bodyStart = m.index + 7 + (m[1] ?? '').length + 1;
      maskRangePreserveNewlines(chars, bodyStart, bodyStart + body.length);
    }
  }

  const styleFullRe = /<style\b((?:[^>"']|"[^"]*"|'[^']*')*)>([\s\S]*?)<\/style\s*>/gi;
  while ((m = styleFullRe.exec(cleanedHtml)) !== null) {
    const body = m[2] ?? '';
    if (body) {
      const bodyStart = m.index + 6 + (m[1] ?? '').length + 1;
      maskRangePreserveNewlines(chars, bodyStart, bodyStart + body.length);
    }
  }

  return chars.join('');
}

function stripCssCommentsPreserveLines(css: string): string {
  return css.replace(/\/\*[\s\S]*?\*\//g, (block) => block.replace(/[^\n]/g, ' '));
}

function findEnclosingConsentGuard(code: string, matchIndex: number): boolean {
  const enclosingBlock = extractEnclosingBlock(code, matchIndex);

  // Check if the match is directly inside a CMP callback or dedicated consent function
  // (e.g. window.__tcfapi(..., () => { ... }), OneTrust.OnConsentChanged(...), function OptanonWrapper() { ... })
  if (/^\s*(?:function\s+(?:OptanonWrapper|onConsent|loadAfterConsent)\b|(?:window\.)?(?:__tcfapi|OneTrust|Cookiebot|Usercentrics)\b|(?:window|document)\.addEventListener\s*\(\s*['"`](?:OneTrustGroupsUpdated|CookiebotOnAccept|ucEvent))/i.test(enclosingBlock)) {
    return true;
  }

  // Walk innermost enclosing `{ ... }` blocks around matchIndex to inspect their `if (...)` conditions
  // and early-return guards without leaking sibling `if (hasConsent)` blocks in the same function.
  const openBraces: number[] = [];
  let inSingle = false;
  let inDouble = false;
  let inTemplate = false;

  for (let i = 0; i < matchIndex && i < code.length; i++) {
    const ch = code[i];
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

    if (ch === '{') {
      openBraces.push(i);
    } else if (ch === '}') {
      openBraces.pop();
    }
  }

  for (let b = openBraces.length - 1; b >= 0; b--) {
    const braceIdx = openBraces[b];
    const headerSlice = code.slice(Math.max(0, braceIdx - 240), braceIdx);
    // Check `if (...)` or callback header right before `{`
    if (CMP_CONSENT_GUARD_RE.test(headerSlice)) {
      return true;
    }
    // Check early-return guard at top of this block before matchIndex
    const blockPrefix = code.slice(braceIdx + 1, matchIndex);
    if (/if\s*\([^)]*(?:!|===\s*false)[^)]*(?:hasConsent|consent\.granted|Cookiebot|OneTrust|Usercentrics|__tcfapi|OptanonActiveGroups)[^)]*\)\s*(?:\{\s*)?return\b/i.test(blockPrefix)) {
      return true;
    }
  }

  return false;
}

function readCookieWriteStatement(code: string, startIdx: number): string {
  let inSingle = false;
  let inDouble = false;
  let inTemplate = false;
  let i = startIdx;
  const limit = Math.min(code.length, startIdx + 600);

  while (i < limit) {
    const ch = code[i];
    if (inSingle) {
      if (ch === '\\') { i += 2; continue; }
      if (ch === "'" || ch === '\n') inSingle = false;
      i++;
      continue;
    }
    if (inDouble) {
      if (ch === '\\') { i += 2; continue; }
      if (ch === '"' || ch === '\n') inDouble = false;
      i++;
      continue;
    }
    if (inTemplate) {
      if (ch === '\\') { i += 2; continue; }
      if (ch === '`') inTemplate = false;
      i++;
      continue;
    }
    if (ch === "'") { inSingle = true; i++; continue; }
    if (ch === '"') { inDouble = true; i++; continue; }
    if (ch === '`') { inTemplate = true; i++; continue; }
    if (ch === ';') {
      return code.slice(startIdx, i + 1);
    }
    i++;
  }
  return code.slice(startIdx, limit);
}

function extractBalancedHtmlContainerEnd(
  html: string,
  tagName: string,
  openTagEnd: number,
): number {
  const tagRe = new RegExp(`<(\\/)?${tagName}\\b[^>]*>`, 'gi');
  tagRe.lastIndex = openTagEnd;
  let depth = 1;
  let m: RegExpExecArray | null;
  while ((m = tagRe.exec(html)) !== null) {
    const isClose = Boolean(m[1]);
    const isSelfClosing = !isClose && m[0].endsWith('/>');
    if (isSelfClosing) continue;
    depth += isClose ? -1 : 1;
    if (depth === 0) {
      return m.index + m[0].length;
    }
  }
  return html.length;
}

function stripTagsAndNormalize(htmlFragment: string): string {
  return htmlFragment
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/gi, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

export const gdprTrackingConsentRule: AuditRule = {
  id: RULE_META.ruleId,
  unitName: RULE_META.unitName,
  name: 'GDPR Pre-Consent Tracking, Third-Party Fonts/CDNs, Cookies & Dark Patterns',
  description:
    'Detects unconditional pre-consent third-party trackers, unconsented third-party fonts/CDNs, unguarded document.cookie writes, and EDPB dark-pattern cookie banners.',
  category: RULE_META.category,
  severity: RULE_META.severity,
  owaspAsvs: RULE_META.owaspAsvs,
  euStandard: RULE_META.euStandard,
  supportedExtensions: [
    '.html',
    '.htm',
    '.js',
    '.ts',
    '.jsx',
    '.tsx',
    '.mts',
    '.cts',
    '.mjs',
    '.cjs',
  ],
  scan(file: ScannedFile): AuditFinding[] {
    if (!isCodeFile(file) && file.language !== 'html') {
      return [];
    }

    const findings: AuditFinding[] = [];
    const seenKeys = new Set<string>();

    const addFinding = (
      index: number,
      sourceText: string,
      title: string,
      owaspAsvs: string,
      exploitScenario: string,
      fixCode: string,
      remediationSummary: string,
    ) => {
      const { line, column } = getLineAndColumn(sourceText, index);
      const key = `${title}:${line}`;
      if (seenKeys.has(key)) return;
      seenKeys.add(key);
      findings.push(
        createFinding({
          ...RULE_META,
          file,
          line,
          column,
          severity: 'MEDIUM',
          owaspAsvs,
          title,
          exploitScenario,
          fixCode,
          remediationSummary,
          index: findings.length,
        }),
      );
    };

    if (file.language === 'html') {
      const cleanedHtml = stripHtmlCommentsPreserveLines(file.content);
      const tagScanHtml = prepareHtmlForTagScan(cleanedHtml);

      // Check 1 & 2 on HTML <script src="..."> tags
      const scriptRe = new RegExp(SCRIPT_TAG_RE.source, SCRIPT_TAG_RE.flags);
      let m: RegExpExecArray | null;
      while ((m = scriptRe.exec(tagScanHtml)) !== null) {
        const attrs = m[1] ?? '';
        const src = getAttrValue(attrs, 'src');
        if (!src) continue;
        if (hasTagLevelConsentGating(attrs)) continue;

        if (TRACKER_SCRIPT_SRC_RE.test(src)) {
          addFinding(
            m.index,
            tagScanHtml,
            'Unconditional pre-consent third-party tracker loaded before user consent',
            'V8.3 / V14.4 Pre-Consent Tracking',
            'Loading Google Tag Manager, Meta Pixel, TikTok, LinkedIn, or Hotjar scripts unconditionally transmits visitor IP addresses, user-agent fingerprints, and cookies to third parties before GDPR Art. 6(1) consent.',
            `<!-- Defer tracker loading until explicit CMP consent -->
<script type="text/plain" data-cookieconsent="statistics" src="${src}"></script>`,
            'Gate third-party analytics and advertising scripts behind explicit CMP consent (e.g. type="text/plain" with CMP category gating or a consent callback).',
          );
          continue;
        }

        if (FONT_CDN_HOST_RE.test(src)) {
          addFinding(
            m.index,
            tagScanHtml,
            'Unconsented third-party CDN/font resource loaded before GDPR consent',
            'V8.3 / GDPR Art. 6(1) & Art. 44',
            'Requesting third-party CDNs or hosted fonts unconditionally on page load transmits visitor IP addresses to external US/third-party servers without prior consent (LG München GDPR ruling).',
            `<!-- Self-host libraries/fonts locally under /assets/ or gate behind CMP consent -->
<script src="/assets/vendor.bundle.js" defer></script>`,
            'Self-host third-party fonts and CDN libraries locally or gate loading behind user consent.',
          );
        }
      }

      // Check 2 on HTML <link href="..."> tags (fonts/CDNs)
      const linkRe = new RegExp(LINK_TAG_RE.source, LINK_TAG_RE.flags);
      while ((m = linkRe.exec(tagScanHtml)) !== null) {
        const attrs = m[1] ?? '';
        const href = getAttrValue(attrs, 'href');
        if (!href) continue;
        if (hasTagLevelConsentGating(attrs)) continue;
        if (!FONT_CDN_HOST_RE.test(href)) continue;

        addFinding(
          m.index,
          tagScanHtml,
          'Unconsented third-party font or CDN stylesheet loaded before GDPR consent',
          'V8.3 / GDPR Art. 6(1) & Art. 44',
          'Loading fonts.googleapis.com, fonts.gstatic.com, use.typekit.net, or external CDNs on initial load exposes visitor IP addresses to third parties prior to consent under GDPR Art. 6(1) & Art. 44.',
          `<!-- Self-host WOFF2 fonts and stylesheets under your own origin -->
<link rel="stylesheet" href="/assets/fonts/inter.css" />`,
          'Self-host web fonts and stylesheets locally instead of loading third-party font/CDN hosts pre-consent.',
        );
      }

      // Check 2 on CSS @import url(...) inside <style>...</style>
      const styleRe = new RegExp(STYLE_BLOCK_RE.source, STYLE_BLOCK_RE.flags);
      while ((m = styleRe.exec(cleanedHtml)) !== null) {
        const attrs = m[1] ?? '';
        const cssBody = m[2] ?? '';
        if (!cssBody || !FONT_CDN_HOST_RE.test(cssBody)) continue;
        const bodyStart = m.index + 6 + attrs.length + 1;
        const strippedCss = stripCssCommentsPreserveLines(cssBody);
        const importRe = new RegExp(CSS_IMPORT_RE.source, CSS_IMPORT_RE.flags);
        let im: RegExpExecArray | null;
        while ((im = importRe.exec(strippedCss)) !== null) {
          const url = im[1] ?? im[2] ?? im[3] ?? '';
          if (!FONT_CDN_HOST_RE.test(url)) continue;
          addFinding(
            bodyStart + im.index,
            cleanedHtml,
            'CSS @import loads third-party font/CDN before GDPR consent',
            'V8.3 / GDPR Art. 6(1) & Art. 44',
            'Using CSS @import for external Google Fonts or CDN stylesheets forces browsers to transmit visitor IP addresses before consent is granted.',
            `/* Self-host @font-face WOFF2 files under /assets/fonts/ */
@font-face {
  font-family: 'Inter';
  src: url('/assets/fonts/inter-var.woff2') format('woff2');
  font-display: swap;
}`,
            'Replace external CSS @import font/CDN URLs with self-hosted @font-face assets.',
          );
        }
      }

      // Check 4: EDPB dark-pattern cookie banners
      const bannerOpenRe = new RegExp(
        BANNER_CONTAINER_OPEN_RE.source,
        BANNER_CONTAINER_OPEN_RE.flags,
      );
      let bm: RegExpExecArray | null;
      while ((bm = bannerOpenRe.exec(tagScanHtml)) !== null) {
        const tagName = bm[1];
        const attrs = bm[2] ?? '';
        if (!BANNER_ATTR_MARKER_RE.test(attrs)) continue;

        const openTagEnd = bm.index + bm[0].length;
        const bannerEnd = extractBalancedHtmlContainerEnd(tagScanHtml, tagName, openTagEnd);
        const bannerHtml = tagScanHtml.slice(bm.index, bannerEnd);

        // (a) Pre-checked non-essential checkbox inside cookie/consent banner
        const labelForTextMap = new Map<string, string>();
        const labelRe = /<label\b((?:[^>"']|"[^"]*"|'[^']*')*)>([\s\S]*?)<\/label\s*>/gi;
        let lm: RegExpExecArray | null;
        while ((lm = labelRe.exec(bannerHtml)) !== null) {
          const lAttrs = lm[1] ?? '';
          const forId = getAttrValue(lAttrs, 'for');
          if (forId) {
            labelForTextMap.set(forId, stripTagsAndNormalize(lm[2] ?? ''));
          }
        }

        const checkboxRe = /<input\b((?:[^>"']|"[^"]*"|'[^']*')*)>/gi;
        let cm: RegExpExecArray | null;
        while ((cm = checkboxRe.exec(bannerHtml)) !== null) {
          const cAttrs = cm[1] ?? '';
          const cType = getAttrValue(cAttrs, 'type');
          if (!cType || cType.toLowerCase() !== 'checkbox') continue;
          if (!/(?:^|\s)checked(?:\s*=|\s|$)/i.test(cAttrs)) continue;

          const cId = getAttrValue(cAttrs, 'id') ?? '';
          const linkedLabel = cId ? labelForTextMap.get(cId) ?? '' : '';

          // Check enclosing <label> if any
          const beforeCheckbox = bannerHtml.slice(0, cm.index);
          const lastLabelOpen = beforeCheckbox.lastIndexOf('<label');
          const lastLabelClose = beforeCheckbox.lastIndexOf('</label');
          let enclosingLabelText = '';
          if (lastLabelOpen > lastLabelClose) {
            const closeAfter = bannerHtml.indexOf('</label', cm.index);
            if (closeAfter > cm.index) {
              enclosingLabelText = stripTagsAndNormalize(
                bannerHtml.slice(lastLabelOpen, closeAfter),
              );
            }
          }

          // Also include rest of the same line for adjacent label/span text
          const lineStart = bannerHtml.lastIndexOf('\n', cm.index) + 1;
          const lineEndIdx = bannerHtml.indexOf('\n', cm.index);
          const sameLineText = stripTagsAndNormalize(
            bannerHtml.slice(lineStart, lineEndIdx === -1 ? bannerHtml.length : lineEndIdx),
          );

          const contextText = `${cAttrs} ${linkedLabel} ${enclosingLabelText} ${sameLineText}`;
          if (NON_ESSENTIAL_CHECKBOX_RE.test(contextText)) {
            addFinding(
              bm.index + cm.index,
              tagScanHtml,
              'EDPB dark pattern: pre-checked non-essential consent checkbox',
              'V8.3 / EDPB Dark Patterns',
              'Pre-ticked checkboxes for personalised ads, analytics, or cross-site tracking violate GDPR Art. 7 and EDPB Cookie Banner Taskforce guidelines requiring freely given, affirmative opt-in.',
              `<!-- All non-essential tracking checkboxes must default to unchecked -->
<label><input type="checkbox" name="analytics" /> Analytics</label>
<label><input type="checkbox" name="marketing" /> Personalised Ads</label>`,
              'Ensure all non-essential consent checkboxes (analytics, ads, marketing) are unchecked by default.',
            );
          }
        }

        // (b) Prominent Accept All without equivalent first-layer Reject All / Only Necessary button
        const buttonTexts: Array<{ text: string; offset: number }> = [];
        const btnRe = /<(button|a)\b((?:[^>"']|"[^"]*"|'[^']*')*)>([\s\S]*?)<\/\1\s*>/gi;
        let btnMatch: RegExpExecArray | null;
        while ((btnMatch = btnRe.exec(bannerHtml)) !== null) {
          const text = stripTagsAndNormalize(btnMatch[3] ?? '');
          if (text) {
            buttonTexts.push({ text, offset: btnMatch.index });
          }
        }
        const inputBtnRe = /<input\b((?:[^>"']|"[^"]*"|'[^']*')*)>/gi;
        while ((btnMatch = inputBtnRe.exec(bannerHtml)) !== null) {
          const bAttrs = btnMatch[1] ?? '';
          const bType = getAttrValue(bAttrs, 'type')?.toLowerCase();
          if (bType === 'button' || bType === 'submit') {
            const val = getAttrValue(bAttrs, 'value');
            if (val) {
              buttonTexts.push({ text: val, offset: btnMatch.index });
            }
          }
        }

        const acceptBtn = buttonTexts.find((b) => ACCEPT_ALL_LABEL_RE.test(b.text));
        const hasRejectBtn = buttonTexts.some((b) => REJECT_ALL_LABEL_RE.test(b.text));
        if (acceptBtn && !hasRejectBtn) {
          addFinding(
            bm.index + acceptBtn.offset,
            tagScanHtml,
            'EDPB dark pattern: Accept All button lacks equivalent first-layer Reject All option',
            'V8.3 / EDPB Dark Patterns',
            'Presenting a prominent "Accept All" button without an equally accessible first-layer "Reject All" or "Only Necessary" action violates EDPB dark-pattern guidance and invalidates consent.',
            `<div class="consent-actions">
  <button type="button" id="reject-all">Reject All</button>
  <button type="button" id="accept-all">Accept All</button>
</div>`,
            'Provide an equally prominent first-layer "Reject All" or "Only Necessary" button alongside "Accept All".',
          );
        }

        // Advance past this banner container to avoid duplicate reporting on nested wrappers
        bannerOpenRe.lastIndex = bannerEnd;
      }
    }

    // JS / TS and HTML inline <script> scanning for Checks 1, 2, and 3
    const jsCode = isCodeFile(file)
      ? stripCommentsPreserveLines(file.content)
      : maskHtmlToInlineScriptsPreserveLines(file.content);

    // Check 1 (JS / inline script): unconditional gtag/fbq/ttq/hj calls & dynamic tracker injection
    const trackerCallRe = new RegExp(TRACKER_JS_CALL_RE.source, TRACKER_JS_CALL_RE.flags);
    let jm: RegExpExecArray | null;
    while ((jm = trackerCallRe.exec(jsCode)) !== null) {
      if (findEnclosingConsentGuard(jsCode, jm.index)) continue;
      addFinding(
        jm.index,
        jsCode,
        'Unconditional pre-consent tracker call executed without CMP consent guard',
        'V8.3 / V14.4 Pre-Consent Tracking',
        'Executing gtag("config"), fbq("init"), or pixel tracking calls unconditionally on page load initiates tracking before valid GDPR consent.',
        `if (window.Cookiebot?.consent?.statistics || hasConsent('analytics')) {
  gtag('config', 'G-XXXXXXXXXX');
}`,
        'Wrap analytics/pixel initialization calls inside an explicit CMP consent callback or consent verification guard.',
      );
    }

    const trackerUrlRe = new RegExp(TRACKER_JS_URL_RE.source, TRACKER_JS_URL_RE.flags);
    while ((jm = trackerUrlRe.exec(jsCode)) !== null) {
      if (findEnclosingConsentGuard(jsCode, jm.index)) continue;
      addFinding(
        jm.index,
        jsCode,
        'Dynamic third-party tracker loaded without CMP consent verification',
        'V8.3 / V14.4 Pre-Consent Tracking',
        'Dynamically injecting third-party analytics/tracking script URLs outside a CMP consent callback transmits user identifiers prior to consent.',
        `window.__tcfapi?.('addEventListener', 2, (tcData, ok) => {
  if (ok && tcData.purpose?.consents?.[1]) loadTrackerScript();
});`,
        'Load third-party tracker URLs exclusively inside verified CMP consent callbacks.',
      );
    }

    // Check 2 (JS / inline script): dynamic font/CDN URL injection without consent
    const fontUrlRe = new RegExp(FONT_CDN_JS_URL_RE.source, FONT_CDN_JS_URL_RE.flags);
    while ((jm = fontUrlRe.exec(jsCode)) !== null) {
      const lineStart = jsCode.lastIndexOf('\n', jm.index) + 1;
      const lineEnd = jsCode.indexOf('\n', jm.index);
      const stmtLine = jsCode.slice(lineStart, lineEnd === -1 ? jsCode.length : lineEnd);
      // Only flag active resource loading / DOM injection, not CSP config allowlists
      if (!/(?:\.src\s*=|\.href\s*=|createElement|insertAdjacentHTML|fetch\s*\(|import\s*\()/i.test(stmtLine)) {
        continue;
      }
      if (findEnclosingConsentGuard(jsCode, jm.index)) continue;
      addFinding(
        jm.index,
        jsCode,
        'Dynamic third-party font/CDN loaded without GDPR consent',
        'V8.3 / GDPR Art. 6(1) & Art. 44',
        'Dynamically injecting external Google Fonts, Typekit, or CDN assets before consent exposes visitor IP addresses to third parties.',
        `// Self-host fonts and vendor scripts under /assets/ or load only after consent
const link = document.createElement('link');
link.rel = 'stylesheet';
link.href = '/assets/fonts/inter.css';`,
        'Self-host third-party fonts/CDNs locally or gate dynamic loading behind CMP consent.',
      );
    }

    // Check 3: document.cookie writes on load without consent or missing Secure/SameSite
    const cookieWriteRe = new RegExp(COOKIE_WRITE_RE.source, COOKIE_WRITE_RE.flags);
    while ((jm = cookieWriteRe.exec(jsCode)) !== null) {
      const stmt = readCookieWriteStatement(jsCode, jm.index);
      const isConsentPrefCookie = STRICTLY_NECESSARY_CONSENT_COOKIE_RE.test(stmt);
      const hasSecure = /\bSecure\b/i.test(stmt);
      const hasSameSite = /\bSameSite\s*=\s*(?:Strict|Lax|None)\b/i.test(stmt);

      if (isConsentPrefCookie && hasSecure && hasSameSite) {
        continue;
      }
      if (findEnclosingConsentGuard(jsCode, jm.index)) {
        continue;
      }

      addFinding(
        jm.index,
        jsCode,
        'Unguarded document.cookie write without consent or missing Secure/SameSite attributes',
        'V3.4 / V8.3 Cookie Consent & Flags',
        'Writing cookies via document.cookie without prior consent or without Secure and SameSite flags violates GDPR/ePrivacy consent requirements and exposes cookies to interception or CSRF.',
        `// Gate non-essential cookies behind consent, and set Secure + SameSite on strictly-necessary preference cookies
if (hasConsent('preferences')) {
  document.cookie = 'ui_pref=compact; Path=/; Secure; SameSite=Lax; Max-Age=2592000';
}`,
        'Guard non-essential document.cookie writes behind CMP consent and include both Secure and SameSite attributes.',
      );
    }

    return findings;
  },
};
