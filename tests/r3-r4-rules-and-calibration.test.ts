/// <reference types="vite/client" />
import { describe, expect, it } from 'vitest';
import { checkLinkGraph, runAudit } from '../src/engine/index.ts';
import {
  ALL_RULES,
  authSessionSecurityRule,
  clientSupplyChainHygieneRule,
  corsCspHeadersRule,
  enterpriseBreachControlsRule,
  euHardeningAccessibilityRule,
  gdprTrackingConsentRule,
  injectionIdorSsrfRule,
} from '../src/rules/index.ts';
import type { LiveAuditMetadata, ScannedFile } from '../src/types/audit.ts';
import indexHtmlRaw from '../index.html?raw';

function makeFile(
  path: string,
  content: string,
  language: ScannedFile['language'],
): ScannedFile {
  return { path, content, language };
}

function makeHtmlPage(headInner: string, bodyInner: string): ScannedFile {
  return makeFile(
    'index.html',
    [
      '<!doctype html>',
      '<html lang="en">',
      '  <head>',
      '    <meta charset="UTF-8" />',
      `    ${headInner}`,
      '    <title>Test Page</title>',
      '  </head>',
      '  <body>',
      `    ${bodyInner}`,
      '  </body>',
      '</html>',
    ].join('\n'),
    'html',
  );
}

describe('R3 Calibration, Clean HTML Baseline & Self-Audit', () => {
  it('scores a clean semantic HTML5 baseline at 100/100 Grade A with 0 findings', () => {
    const cleanHtml = makeFile(
      'index.html',
      [
        '<!doctype html>',
        '<html lang="en">',
        '  <head>',
        '    <meta charset="UTF-8" />',
        '    <meta http-equiv="Content-Security-Policy" content="default-src \'self\'; script-src \'self\'; style-src \'self\'; object-src \'none\'; base-uri \'self\'" />',
        '    <meta name="referrer" content="strict-origin-when-cross-origin" />',
        '    <title>Clean EU Baseline</title>',
        '    <link rel="stylesheet" href="/assets/app.css" />',
        '    <link rel="stylesheet" href="https://cdn.example.eu/ui.css" integrity="sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8w" crossorigin="anonymous" />',
        '  </head>',
        '  <body>',
        '    <main>',
        '      <img src="/assets/hero.png" alt="EU compliance badge" />',
        '      <img src="/assets/divider.svg" alt="" />',
        '      <form action="/subscribe" method="POST">',
        '        <label for="email-input">Email</label>',
        '        <input id="email-input" type="email" name="email" />',
        '        <input type="hidden" name="csrf" value="token" />',
        '        <button type="submit">Subscribe</button>',
        '      </form>',
        '    </main>',
        '    <script src="/assets/app.js" defer></script>',
        '  </body>',
        '</html>',
      ].join('\n'),
      'html',
    );

    const localAssets: ScannedFile[] = [
      cleanHtml,
      makeFile('assets/app.css', 'body { margin: 0; }', 'css'),
      makeFile('assets/app.js', 'export const ok = true;', 'js'),
      makeFile('assets/hero.png', 'png-placeholder', 'other'),
      makeFile('assets/divider.svg', '<svg></svg>', 'other'),
    ];

    const report = runAudit(localAssets, ALL_RULES, 'baseline:clean-html');
    expect(report.findings).toEqual([]);
    expect(report.score).toBe(100);
    expect(report.grade).toBe('A');
  });

  it('self-audits eu-website-auditor index.html with zero SQLi false positives and detects actual missing CSP/referrer', () => {
    const selfIndex = makeFile('index.html', indexHtmlRaw, 'html');
    const ruleFindings = ALL_RULES.flatMap((r) => r.scan(selfIndex, [selfIndex]));

    // Must never trigger SQLi or XSS false positives on clean repo index.html
    expect(
      ruleFindings.some(
        (f) => f.ruleId === 'injection-idor-ssrf' && /sql injection/i.test(f.title),
      ),
    ).toBe(false);
    expect(
      ruleFindings.some((f) => f.ruleId === 'injection-idor-ssrf' && /xss/i.test(f.title)),
    ).toBe(false);

    // Must accurately detect missing CSP and missing <meta name="referrer">
    expect(
      ruleFindings.some(
        (f) => f.ruleId === 'cors-csp-headers' && /missing Content-Security-Policy/i.test(f.title),
      ),
    ).toBe(true);
    expect(
      ruleFindings.some(
        (f) => f.ruleId === 'eu-hardening-accessibility' && /referrer/i.test(f.title),
      ),
    ).toBe(true);
  });

  it('provides Vanilla JS remediation for innerHTML XSS and nonce/CDN guidance for missing CSP in HTML templates', () => {
    const htmlWithTailwindAndXss = makeFile(
      'app.html',
      [
        '<!doctype html>',
        '<html>',
        '  <head>',
        '    <title>Vanilla Portal</title>',
        '    <script src="https://cdn.example.eu/sdk.js"></script>',
        '  </head>',
        '  <body>',
        '    <div class="select-none font-bold">Title</div>',
        '    <button type="button" onclick="openModal()">Open</button>',
        '    <div id="out"></div>',
        '    <script>',
        '      const card = `<span class="select-none text-sm">Badge</span>`;',
        '      document.getElementById("out").innerHTML = userInput;',
        '    </script>',
        '  </body>',
        '</html>',
      ].join('\n'),
      'html',
    );

    const findings = ALL_RULES.flatMap((r) => r.scan(htmlWithTailwindAndXss, [htmlWithTailwindAndXss]));

    // Zero SQLi false positives from Tailwind select-none or class="..."
    expect(
      findings.some((f) => f.ruleId === 'injection-idor-ssrf' && /sql injection/i.test(f.title)),
    ).toBe(false);

    // innerHTML XSS detected with Vanilla JS remediation (textContent / createElement)
    const xssFinding = findings.find(
      (f) => f.ruleId === 'injection-idor-ssrf' && /cross-site scripting/i.test(f.title),
    );
    expect(xssFinding).toBeDefined();
    expect(xssFinding?.severity).toBe('HIGH');
    expect(xssFinding?.fixCode).toContain('textContent');
    expect(xssFinding?.remediationSummary).toMatch(/textContent|createElement/i);
    expect(xssFinding?.fixCode).not.toContain('dangerouslySetInnerHTML');

    // Missing CSP includes nonce/hash AND CDN origin allowlist guidance
    const cspFinding = findings.find(
      (f) => f.ruleId === 'cors-csp-headers' && /missing Content-Security-Policy/i.test(f.title),
    );
    expect(cspFinding).toBeDefined();
    expect(cspFinding?.fixCode).toContain("'nonce-");
    expect(cspFinding?.fixCode).toContain('https://cdn.example.eu');
    expect(cspFinding?.remediationSummary).toMatch(/nonce|sha256/i);
    expect(cspFinding?.remediationSummary).toContain('https://cdn.example.eu');
  });

  it('calibrates SQLi and SSRF context accurately (no false positives on select-none or frontend fetch)', () => {
    const safeFrontend = makeFile(
      'src/ui.ts',
      [
        'export function renderCard(label: string) {',
        '  return `<button class="select-none cursor-pointer">${label}</button>`;',
        '}',
        'export async function loadItems(url: string) {',
        '  const res = await fetch(url);',
        '  return res.json();',
        '}',
      ].join('\n'),
      'ts',
    );
    expect(injectionIdorSsrfRule.scan(safeFrontend, [safeFrontend])).toEqual([]);

    const realSqliAndSsrf = makeFile(
      'src/server.ts',
      [
        'app.get("/orders", async (req, res) => {',
        '  const sql = `SELECT id, total FROM orders WHERE id = ${req.query.id}`;',
        '  const data = await db.query(sql);',
        '  const remote = await fetch(req.body.url);',
        '  res.json({ data, ok: remote.ok });',
        '});',
      ].join('\n'),
      'ts',
    );
    const vulnFindings = injectionIdorSsrfRule.scan(realSqliAndSsrf, [realSqliAndSsrf]);
    expect(vulnFindings.some((f) => /sql injection/i.test(f.title) && f.severity === 'CRITICAL')).toBe(
      true,
    );
    expect(vulnFindings.some((f) => /ssrf/i.test(f.title) && f.severity === 'CRITICAL')).toBe(true);
  });

  it('calibrates CSP directive severities by directive and accepts secure helmet directives', () => {
    const scriptUnsafeInline = makeFile(
      'src/script-csp.ts',
      `app.use((_req, res, next) => { res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'"); next(); });`,
      'ts',
    );
    const scriptFindings = corsCspHeadersRule.scan(scriptUnsafeInline, [scriptUnsafeInline]);
    expect(
      scriptFindings.some(
        (f) => /Unsafe Content-Security-Policy/i.test(f.title) && f.severity === 'HIGH',
      ),
    ).toBe(true);

    const styleOnlyUnsafeInline = makeFile(
      'src/style-csp.ts',
      `app.use((_req, res, next) => { res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'"); next(); });`,
      'ts',
    );
    const styleFindings = corsCspHeadersRule.scan(styleOnlyUnsafeInline, [styleOnlyUnsafeInline]);
    expect(styleFindings).toHaveLength(1);
    expect(styleFindings[0].title).toMatch(/Unsafe Content-Security-Policy/i);
    expect(styleFindings[0].severity).toBe('LOW');

    const unsafeEval = makeFile(
      'src/eval-csp.ts',
      `app.use((_req, res, next) => { res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-eval'; frame-ancestors 'none'"); next(); });`,
      'ts',
    );
    const evalFindings = corsCspHeadersRule.scan(unsafeEval, [unsafeEval]);
    expect(
      evalFindings.some(
        (f) => /Unsafe Content-Security-Policy/i.test(f.title) && f.severity === 'HIGH',
      ),
    ).toBe(true);

    const secureHelmet = makeFile(
      'src/helmet-secure.ts',
      [
        "import helmet from 'helmet';",
        'app.use(helmet({',
        '  contentSecurityPolicy: {',
        '    directives: {',
        "      defaultSrc: [\"'self'\"],",
        "      scriptSrc: [\"'self'\"],",
        "      frameAncestors: [\"'none'\"],",
        '    },',
        '  },',
        '}));',
      ].join('\n'),
      'ts',
    );
    expect(corsCspHeadersRule.scan(secureHelmet, [secureHelmet])).toEqual([]);
  });
});

describe('R4 — All 14 Benchmark Flaw Categories (Positive + Negative Counterparts)', () => {
  // 1. eval(), new Function(), string setTimeout/setInterval
  it('Cat 1: detects eval(), new Function(), and string setTimeout/setInterval across JS and inline <script>, with clean negative cases', () => {
    const vulnJs = makeFile(
      'src/eval.js',
      [
        'const x = eval(userInput);',
        'const fn = new Function("a", "return a + 1");',
        'setTimeout("alert(1)", 500);',
        'setInterval(`console.log(${id})`, 1000);',
      ].join('\n'),
      'js',
    );
    const jsFindings = enterpriseBreachControlsRule.scan(vulnJs, [vulnJs]);
    expect(jsFindings.filter((f) => f.severity === 'CRITICAL').length).toBeGreaterThanOrEqual(4);

    const vulnHtml = makeHtmlPage(
      '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'" />',
      '<script>\n  eval(location.hash.slice(1));\n  setTimeout("doWork()", 100);\n</script>',
    );
    const htmlFindings = enterpriseBreachControlsRule.scan(vulnHtml, [vulnHtml]);
    expect(htmlFindings.filter((f) => f.severity === 'CRITICAL').length).toBe(2);

    const safeJs = makeFile(
      'src/safe-timer.js',
      [
        'const data = JSON.parse(raw);',
        'setTimeout(() => console.log(data), 500);',
        'setInterval(refreshStatus, 1000);',
      ].join('\n'),
      'js',
    );
    expect(enterpriseBreachControlsRule.scan(safeJs, [safeJs])).toEqual([]);
  });

  // 2. localStorage.setItem secret/token/password
  it('Cat 2: detects localStorage.setItem credential/token/password storage across JS and inline <script>, exempting UI preferences', () => {
    const vulnHtml = makeHtmlPage(
      '',
      '<script>\n  localStorage.setItem("auth_token", jwtValue);\n  sessionStorage.setItem("user_password", pw);\n</script>',
    );
    const findings = authSessionSecurityRule.scan(vulnHtml, [vulnHtml]);
    expect(findings.filter((f) => f.severity === 'HIGH').length).toBe(2);

    const safeJs = makeFile(
      'src/prefs.js',
      `localStorage.setItem('ui_theme', 'dark');\nlocalStorage.setItem('sidebar_collapsed', 'true');`,
      'js',
    );
    expect(authSessionSecurityRule.scan(safeJs, [safeJs])).toEqual([]);
  });

  // 3. Cleartext http:// API endpoints in JS/TS & inline <script>
  it('Cat 3: detects cleartext http:// API endpoints as LINK-002 HIGH while exempting protocol checks and localhost', () => {
    const vulnJs = makeFile(
      'src/api.ts',
      [
        'const API_BASE = "http://api.eu-shop.example/v1/orders";',
        'fetch(`http://billing.eu-shop.example/pay?id=${id}`);',
        'axios.post("http://auth.eu-shop.example/login", creds);',
      ].join('\n'),
      'ts',
    );
    const jsCheck = checkLinkGraph([vulnJs]);
    expect(jsCheck.findings.filter((f) => f.ruleId === 'LINK-002' && f.severity === 'HIGH')).toHaveLength(
      3,
    );

    const vulnHtml = makeHtmlPage(
      '',
      '<script>\n  const endpoint = "http://legacy-api.example.eu/users";\n</script>',
    );
    const htmlCheck = checkLinkGraph([vulnHtml]);
    expect(htmlCheck.findings.some((f) => f.ruleId === 'LINK-002' && f.severity === 'HIGH')).toBe(
      true,
    );

    const safeJs = makeFile(
      'src/safe-api.ts',
      [
        'if (url.startsWith("http://")) throw new Error("HTTPS required");',
        'const localDev = "http://localhost:3000/api";',
        'const prodApi = "https://api.eu-shop.example/v1/orders";',
      ].join('\n'),
      'ts',
    );
    expect(checkLinkGraph([safeJs]).findings).toEqual([]);
  });

  // 4. Unconditional third-party trackers (gtag, fbevents)
  it('Cat 4: detects unconditional gtag/fbevents trackers and exempts tag-gated / CMP-callback trackers', () => {
    const vuln = makeHtmlPage(
      '<script async src="https://www.googletagmanager.com/gtag/js?id=G-12345"></script>',
      `<script>gtag('config', 'G-12345'); fbq('init', '999');</script>`,
    );
    const findings = gdprTrackingConsentRule.scan(vuln, [vuln]);
    expect(findings.length).toBeGreaterThanOrEqual(2);
    expect(findings.every((f) => f.severity === 'MEDIUM')).toBe(true);

    const safe = makeHtmlPage(
      '<script type="text/plain" data-cookieconsent="statistics" src="https://www.googletagmanager.com/gtag/js?id=G-12345"></script>',
      `<script>window.__tcfapi('addEventListener', 2, (tc, ok) => { if (ok) gtag('config', 'G-12345'); });</script>`,
    );
    expect(gdprTrackingConsentRule.scan(safe, [safe])).toEqual([]);
  });

  // 5. Unconsented third-party fonts/CDNs
  it('Cat 5: detects unconsented third-party fonts/CDNs and exempts self-hosted fonts/assets', () => {
    const vuln = makeHtmlPage(
      [
        '<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter" />',
        '<link rel="stylesheet" href="https://use.typekit.net/abc.css" />',
        '<script src="https://cdn.jsdelivr.net/npm/chart.js"></script>',
      ].join('\n'),
      '<p>Hello</p>',
    );
    const findings = gdprTrackingConsentRule.scan(vuln, [vuln]);
    expect(findings.length).toBe(3);

    const safe = makeHtmlPage(
      '<link rel="stylesheet" href="/assets/fonts/inter.css" />',
      '<script src="/assets/chart.js"></script>',
    );
    expect(gdprTrackingConsentRule.scan(safe, [safe])).toEqual([]);
  });

  // 6. document.cookie writes without consent or Secure/SameSite
  it('Cat 6: detects unguarded document.cookie writes while exempting reads and Secure/SameSite consent preference cookies', () => {
    const vuln = makeFile(
      'src/track.js',
      `document.cookie = "visitor_id=abc123; path=/";`,
      'js',
    );
    expect(gdprTrackingConsentRule.scan(vuln, [vuln])).toHaveLength(1);

    const safe = makeFile(
      'src/safe-cookie.js',
      [
        'const hasTheme = document.cookie.includes("theme=dark");',
        'document.cookie = "cookie_consent=essential_only; Path=/; Secure; SameSite=Lax";',
        'if (hasConsent("analytics")) {',
        '  document.cookie = "analytics_id=1; Path=/; Secure; SameSite=Lax";',
        '}',
      ].join('\n'),
      'js',
    );
    expect(gdprTrackingConsentRule.scan(safe, [safe])).toEqual([]);
  });

  // 7. EDPB dark-pattern cookie banners (pre-checked boxes & Accept All without Reject All across EN/DE/FR)
  it('Cat 7: detects EDPB dark-pattern cookie banners across EN/DE/FR and accepts symmetric unchecked banners', () => {
    const preCheckedBanner = makeHtmlPage(
      '',
      [
        '<div id="cookie-banner">',
        '  <label><input type="checkbox" checked name="ads" /> Personalised Ads</label>',
        '  <button type="button">Reject All</button>',
        '  <button type="button">Accept All</button>',
        '</div>',
      ].join('\n'),
    );
    expect(
      gdprTrackingConsentRule
        .scan(preCheckedBanner, [preCheckedBanner])
        .some((f) => /pre-checked/i.test(f.title)),
    ).toBe(true);

    for (const acceptText of ['Accept All', 'Alle akzeptieren', 'Tout accepter']) {
      const asymmetricBanner = makeHtmlPage(
        '',
        `<div class="consent-modal"><button>${acceptText}</button><button>Settings</button></div>`,
      );
      expect(
        gdprTrackingConsentRule
          .scan(asymmetricBanner, [asymmetricBanner])
          .some((f) => /Accept All button lacks/i.test(f.title)),
      ).toBe(true);
    }

    for (const [acceptText, rejectText] of [
      ['Accept All', 'Reject All'],
      ['Alle akzeptieren', 'Alle ablehnen'],
      ['Tout accepter', 'Tout refuser'],
    ]) {
      const symmetricBanner = makeHtmlPage(
        '',
        `<div id="gdpr-banner"><label><input type="checkbox" name="analytics" /> Analytics</label><button>${rejectText}</button><button>${acceptText}</button></div>`,
      );
      expect(gdprTrackingConsentRule.scan(symmetricBanner, [symmetricBanner])).toEqual([]);
    }
  });

  // 8. Missing SRI (integrity + crossorigin) on third-party scripts & stylesheets
  it('Cat 8: detects missing SRI/crossorigin on third-party script & stylesheet tags, allowing valid SRI and local assets', () => {
    const vuln = makeHtmlPage(
      [
        '<script src="https://cdn.example.eu/app.js"></script>',
        '<link rel="stylesheet" href="https://cdn.example.eu/app.css" integrity="sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8w" />',
      ].join('\n'),
      '<p>Hi</p>',
    );
    const findings = clientSupplyChainHygieneRule.scan(vuln, [vuln]);
    expect(findings).toHaveLength(2);
    expect(findings.every((f) => f.severity === 'MEDIUM')).toBe(true);

    const safe = makeHtmlPage(
      [
        '<script src="https://cdn.example.eu/app.js" integrity="sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8w" crossorigin="anonymous"></script>',
        '<link rel="stylesheet" href="https://cdn.example.eu/a.css" integrity="sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8w" crossorigin/>',
        '<link rel="stylesheet" href="/assets/local.css" />',
      ].join('\n'),
      '<script src="/assets/local.js"></script>',
    );
    expect(clientSupplyChainHygieneRule.scan(safe, [safe])).toEqual([]);
  });

  // 9. cdn.tailwindcss.com production runtime script risk (without duplicate SRI finding)
  it('Cat 9: detects cdn.tailwindcss.com runtime script without emitting duplicate missing-SRI on the same tag', () => {
    const vuln = makeHtmlPage('<script src="https://cdn.tailwindcss.com"></script>', '<p>Hi</p>');
    const findings = clientSupplyChainHygieneRule.scan(vuln, [vuln]);
    expect(findings).toHaveLength(1);
    expect(findings[0].title).toContain('cdn.tailwindcss.com');
    expect(findings[0].severity).toBe('MEDIUM');

    const safe = makeHtmlPage('<link rel="stylesheet" href="/assets/tailwind.css" />', '<p>Hi</p>');
    expect(clientSupplyChainHygieneRule.scan(safe, [safe])).toEqual([]);
  });

  // 10. Inline HTML event handlers (onclick="...") vs JSX onClick={...}
  it('Cat 10: detects inline HTML event handlers (onclick=) while ignoring JSX onClick={...}', () => {
    const vulnHtml = makeHtmlPage('', '<button type="button" onclick="submitOrder()">Pay</button>');
    const findings = clientSupplyChainHygieneRule.scan(vulnHtml, [vulnHtml]);
    expect(findings).toHaveLength(1);
    expect(findings[0].severity).toBe('LOW');
    expect(findings[0].title).toContain('onclick=');

    const safeJsx = makeFile(
      'src/Button.tsx',
      'export const Btn = () => <button type="button" onClick={() => console.log("ok")}>Pay</button>;',
      'tsx',
    );
    expect(clientSupplyChainHygieneRule.scan(safeJsx, [safeJsx])).toEqual([]);
  });

  // 11. Client-side open redirect (single-line and multi-line, JS + inline <script>)
  it('Cat 11: detects single-line and multi-line client-side open redirects and exempts same-origin validated redirects', () => {
    const vulnSingle = makeFile(
      'src/redirect.js',
      `window.location.href = new URLSearchParams(window.location.search).get('next');`,
      'js',
    );
    expect(
      injectionIdorSsrfRule
        .scan(vulnSingle, [vulnSingle])
        .some((f) => /Client-side Open Redirect/i.test(f.title) && f.severity === 'MEDIUM'),
    ).toBe(true);

    const vulnMultiHtml = makeHtmlPage(
      '',
      [
        '<script>',
        '  const params = new URLSearchParams(location.search);',
        '  const nextUrl = params.get("redirect");',
        '  location.assign(nextUrl);',
        '</script>',
      ].join('\n'),
    );
    expect(
      injectionIdorSsrfRule
        .scan(vulnMultiHtml, [vulnMultiHtml])
        .some((f) => /Client-side Open Redirect/i.test(f.title) && f.severity === 'MEDIUM'),
    ).toBe(true);

    const vulnBracketDestructure = makeFile(
      'src/redirect-bracket.js',
      [
        'const { next } = Object.fromEntries(new URLSearchParams(location.search));',
        "location['replace'](next);",
      ].join('\n'),
      'js',
    );
    expect(
      injectionIdorSsrfRule
        .scan(vulnBracketDestructure, [vulnBracketDestructure])
        .some((f) => /Client-side Open Redirect/i.test(f.title) && f.severity === 'MEDIUM'),
    ).toBe(true);

    const safeRedirect = makeFile(
      'src/safe-redirect.js',
      [
        'const rawNext = new URLSearchParams(window.location.search).get("next") ?? "/";',
        'const parsed = new URL(rawNext, window.location.origin);',
        'if (parsed.origin === window.location.origin) {',
        '  window.location.replace(parsed.pathname);',
        '}',
      ].join('\n'),
      'js',
    );
    expect(injectionIdorSsrfRule.scan(safeRedirect, [safeRedirect])).toEqual([]);
  });

  // 12. Missing clickjacking (live HTTP / server middleware) & missing/weak <meta name="referrer">
  it('Cat 12: detects missing clickjacking on server middleware & live headers, and missing/weak <meta name="referrer">', () => {
    const serverNoClickjack = makeFile(
      'src/server.ts',
      `app.use((_req, res, next) => { res.setHeader('Content-Security-Policy', "default-src 'self'"); next(); });`,
      'ts',
    );
    expect(
      corsCspHeadersRule
        .scan(serverNoClickjack, [serverNoClickjack])
        .some((f) => /clickjacking/i.test(f.title)),
    ).toBe(true);

    const htmlMissingAndWeakReferrer = makeHtmlPage(
      '<meta name="referrer" content="unsafe-url" />',
      '<p>Hi</p>',
    );
    expect(
      euHardeningAccessibilityRule
        .scan(htmlMissingAndWeakReferrer, [htmlMissingAndWeakReferrer])
        .some((f) => /Weak <meta name="referrer">/i.test(f.title) && f.severity === 'LOW'),
    ).toBe(true);

    const htmlNoReferrer = makeHtmlPage('', '<p>Hi</p>');
    expect(
      euHardeningAccessibilityRule
        .scan(htmlNoReferrer, [htmlNoReferrer])
        .some((f) => /Missing <meta name="referrer">/i.test(f.title) && f.severity === 'LOW'),
    ).toBe(true);

    // Live-proxy missing clickjacking detection
    const liveAudit: LiveAuditMetadata = {
      targetUrl: 'https://example.eu/',
      finalUrl: 'https://example.eu/',
      corsStatus: 'accessible',
      corsBlocked: false,
      fetchStrategy: 'local-proxy',
      summaryMessage: 'ok',
      accessibleHeaders: [
        { name: 'Content-Security-Policy', value: "default-src 'self'", status: 'present' },
        { name: 'Referrer-Policy', value: 'strict-origin-when-cross-origin', status: 'present' },
      ],
      corsRestrictedHeaders: [],
      blockedAssets: [],
      probedLinks: 0,
      probedBrokenLinks: 0,
      corsBlockedLinks: 0,
    };
    const liveReport = runAudit(
      [makeHtmlPage('<meta name="referrer" content="strict-origin-when-cross-origin" />', '<p>Ok</p>')],
      ALL_RULES,
      'url:https://example.eu/',
      { liveAudit },
    );
    expect(liveReport.findings.some((f) => /clickjacking/i.test(f.title) && f.severity === 'LOW')).toBe(
      true,
    );
  });

  // 13. <meta name="generator" content="..."> version/stack disclosure
  it('Cat 13: detects <meta name="generator"> version/stack disclosure', () => {
    const vuln = makeHtmlPage(
      '<meta name="referrer" content="strict-origin-when-cross-origin" />\n<meta name="generator" content="WordPress 6.4.2" />',
      '<p>Blog</p>',
    );
    const findings = euHardeningAccessibilityRule.scan(vuln, [vuln]);
    expect(findings).toHaveLength(1);
    expect(findings[0].title).toContain('generator');
    expect(findings[0].severity).toBe('LOW');
    expect(findings[0].euStandard).toBe('NIS2');
  });

  // 14. EAA/WCAG <img> missing alt & <input> missing <label>/aria-label (with decorative alt="" & type="hidden" exemptions)
  it('Cat 14: detects EAA/WCAG missing alt and unlabeled inputs while exempting alt="", aria-hidden, and type="hidden"', () => {
    const vuln = makeHtmlPage(
      '<meta name="referrer" content="strict-origin-when-cross-origin" />',
      [
        '<img src="/photo.jpg" />',
        '<form><input type="email" name="email" /></form>',
      ].join('\n'),
    );
    const findings = euHardeningAccessibilityRule.scan(vuln, [vuln]);
    expect(findings.some((f) => /missing alt/i.test(f.title) && f.severity === 'LOW')).toBe(true);
    expect(
      findings.some((f) => /missing associated <label>/i.test(f.title) && f.severity === 'LOW'),
    ).toBe(true);

    const safe = makeHtmlPage(
      '<meta name="referrer" content="strict-origin-when-cross-origin" />',
      [
        '<img src="/hero.jpg" alt="Product photo" />',
        '<img src="/ornament.svg" alt="" />',
        '<img src="/a.png" alt=""/>',
        '<img src="/icon.svg" aria-hidden="true" />',
        '<form>',
        '  <input type="hidden" name="csrf" value="123" />',
        '  <label for="mail">Email</label>',
        '  <input id="mail" type="email" name="email" />',
        '  <label>Name <input type="text" name="name" /></label>',
        '  <input type="search" aria-label="Search" />',
        '</form>',
      ].join('\n'),
    );
    expect(euHardeningAccessibilityRule.scan(safe, [safe])).toEqual([]);
  });
});
