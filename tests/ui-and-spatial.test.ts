// @vitest-environment jsdom
/// <reference types="vite/client" />
import React, { act } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../src/App';
import { AuthorWatermark } from '../src/components/AuthorWatermark';
import { MoodReactionBadge } from '../src/components/MoodReactionBadge';
import { SafetyProgressBar } from '../src/components/SafetyProgressBar';
import { SECURE_DEMO_FILES, VULNERABLE_DEMO_FILES } from '../src/components/SamplePresets';
import { ScoreGauge } from '../src/components/ScoreGauge';
import { Spatial3DStage } from '../src/components/Spatial3DStage';
import { VulnerabilityInspector } from '../src/components/VulnerabilityInspector';
import {
  loadSpatial3DConfig,
  SPATIAL_3D_CONFIG,
  validateSpatial3DConfig,
  type SceneId,
} from '../src/config/spatial3dTypes';
import { runAudit } from '../src/engine';
import { ALL_RULES } from '../src/rules';
import type { AuditFinding, AuditReport } from '../src/types/audit';
import { getAuditMood } from '../src/utils/auditMood';
import { getPlainExplanation } from '../src/utils/plainExplanations';
import {
  installWatermarkGuard,
  WATERMARK_ATTR,
  WATERMARK_TEXT,
} from '../src/utils/watermarkGuard';
import indexHtmlRaw from '../index.html?raw';

(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

function makeReport(overrides: Partial<AuditReport> = {}): AuditReport {
  return {
    timestamp: '2026-12-18T00:00:00.000Z',
    sourceLabel: 'test:sample',
    filesScanned: 2,
    totalLinesScanned: 48,
    score: 96,
    grade: 'A',
    findings: [],
    severityCounts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 },
    complianceBreakdown: [
      { euStandard: 'GDPR Art. 25/32', total: 0, critical: 0, high: 0, medium: 0, low: 0 },
      { euStandard: 'EU Cyber Resilience Act', total: 0, critical: 0, high: 0, medium: 0, low: 0 },
      { euStandard: 'NIS2', total: 0, critical: 0, high: 0, medium: 0, low: 0 },
      { euStandard: 'PSD2', total: 0, critical: 0, high: 0, medium: 0, low: 0 },
    ],
    linkGraph: {
      totalLinksChecked: 0,
      brokenInternalLinks: 0,
      mixedContentLinks: 0,
      insecureExternalLinks: 0,
    },
    packageAudit: {
      packagesChecked: 0,
      suspiciousPackages: 0,
      typosquattedPackages: 0,
      unpinnedVersions: 0,
    },
    durationMs: 4,
    ...overrides,
  };
}

function makeFinding(overrides: Partial<AuditFinding> = {}): AuditFinding {
  return {
    id: 'finding-1',
    ruleId: 'exposed-secrets',
    unitName: 'ExposedSecretsUnit',
    title: 'Hardcoded Stripe Secret Key',
    severity: 'CRITICAL',
    owaspAsvs: 'ASVS 2.10.4',
    euStandard: 'EU Cyber Resilience Act',
    category: 'gdpr-cra-hygiene',
    filePath: 'src/config.ts',
    line: 12,
    column: 7,
    snippet: 'const stripeKey = "sk_live_demo12345";',
    exploitScenario: 'Anyone reading client bundle can replay API charges.',
    fixCode: 'const stripeKey = process.env.STRIPE_SECRET_KEY;',
    remediationSummary: 'Move secrets into server environment variables.',
    ...overrides,
  };
}

function mountComponent(element: React.ReactElement): {
  container: HTMLDivElement;
  unmount: () => void;
} {
  const container = document.createElement('div');
  container.id = 'test-root';
  document.body.appendChild(container);
  const root: Root = createRoot(container);
  act(() => {
    root.render(element);
  });
  return {
    container,
    unmount: () => {
      act(() => {
        root.unmount();
      });
      container.remove();
    },
  };
}

describe('1. JSON 3D Integration Config (spatial3d.json + spatial3dTypes.ts)', () => {
  it('loads and validates all 4 scenes, camera, lighting, dark/light backdrops, and mood profiles', () => {
    const cfg = loadSpatial3DConfig();
    expect(cfg).toBe(SPATIAL_3D_CONFIG);
    expect(cfg.version).toBe('1.0.0');
    expect(cfg.defaultSceneId).toBe('01');

    expect(cfg.camera.fov).toBeGreaterThan(0);
    expect(cfg.camera.position).toHaveLength(3);
    expect(cfg.lighting.rimLights.length).toBeGreaterThanOrEqual(2);

    const sceneIds: SceneId[] = ['01', '02', '03', '04'];
    for (const id of sceneIds) {
      expect(cfg.scenes[id].id).toBe(id);
      expect(cfg.scenes[id].shaderName.length).toBeGreaterThan(0);
      expect(cfg.ambientBackdrops[id].dark.length).toBeGreaterThan(10);
      expect(cfg.ambientBackdrops[id].light.length).toBeGreaterThan(10);
      expect(cfg.ambientBackdrops[id].dark).not.toBe(cfg.ambientBackdrops[id].light);
    }

    expect(cfg.scenes['01'].ribbonParams?.mainRibbon.clearcoat).toBe(1.0);
    expect(cfg.scenes['02'].fluidParams?.waveSpeed).toBeGreaterThan(0);
    expect(cfg.scenes['03'].pendulumParams?.cordLength).toBeGreaterThan(0);
    expect(cfg.scenes['04'].bokehParams?.particleCount).toBeGreaterThan(0);

    for (const moodKey of ['idle', 'good', 'middle', 'bad'] as const) {
      const mood = cfg.moods[moodKey];
      expect(mood.primaryHex).toMatch(/^#[0-9a-fA-F]{6}$/);
      expect(mood.accentHex).toMatch(/^#[0-9a-fA-F]{6}$/);
      expect(mood.progressGradient).toContain('linear-gradient');
      expect(mood.pendulumAmplitude).toBeGreaterThan(0);
    }
  });

  it('rejects malformed configs cleanly', () => {
    expect(() => validateSpatial3DConfig(null)).toThrow(/root object/i);
    expect(() => validateSpatial3DConfig('bad')).toThrow(/root object/i);

    const clone = () => JSON.parse(JSON.stringify(SPATIAL_3D_CONFIG)) as Record<string, unknown>;

    const missingVersion = clone();
    missingVersion.version = '   ';
    expect(() => validateSpatial3DConfig(missingVersion)).toThrow(/version/i);

    const badDefaultScene = clone();
    badDefaultScene.defaultSceneId = '99';
    expect(() => validateSpatial3DConfig(badDefaultScene)).toThrow(/defaultSceneId/i);

    const missingCamera = clone();
    missingCamera.camera = undefined;
    expect(() => validateSpatial3DConfig(missingCamera)).toThrow(/camera/i);

    const missingLighting = clone();
    missingLighting.lighting = { ambientIntensity: 1 };
    expect(() => validateSpatial3DConfig(missingLighting)).toThrow(/lighting/i);

    const missingScene = clone();
    delete (missingScene.scenes as Record<string, unknown>)['03'];
    expect(() => validateSpatial3DConfig(missingScene)).toThrow(/scene "03"/i);

    const missingBackdrop = clone();
    delete (missingBackdrop.ambientBackdrops as Record<string, Record<string, unknown>>)['02'].light;
    expect(() => validateSpatial3DConfig(missingBackdrop)).toThrow(/backdrop.*02/i);

    const missingMood = clone();
    delete (missingMood.moods as Record<string, unknown>).good;
    expect(() => validateSpatial3DConfig(missingMood)).toThrow(/mood "good"/i);
  });
});

describe('2. Plain-Language Newbie Explanations (plainExplanations.ts)', () => {
  const cases: Array<{ ruleId: string; title: string; expectedSubstring: string }> = [
    { ruleId: 'single-admin-rbac', title: 'Privilege Escalation', expectedSubstring: 'admin powers' },
    { ruleId: 'customer-identity-collision', title: 'Identity Collision', expectedSubstring: 'private accounts' },
    { ruleId: 'client-price-tampering', title: 'Client Price Tampering', expectedSubstring: 'price or quantity' },
    { ruleId: 'payment-webhook-idempotency', title: 'Unverified Webhook', expectedSubstring: 'payment succeeded' },
    { ruleId: 'exposed-secrets', title: 'Exposed API Key', expectedSubstring: 'password or API key' },
    { ruleId: 'pii-leakage', title: 'PII Logged to Console', expectedSubstring: 'Personal user details' },
    // injection-idor-ssrf sub-cases + default
    { ruleId: 'injection-idor-ssrf', title: 'SQL Injection via Template String', expectedSubstring: 'database' },
    { ruleId: 'injection-idor-ssrf', title: 'Server-Side Request Forgery (SSRF)', expectedSubstring: 'internal network' },
    { ruleId: 'injection-idor-ssrf', title: 'OS Command Injection in child_process', expectedSubstring: 'system shell' },
    { ruleId: 'injection-idor-ssrf', title: 'Cross-Site Scripting (XSS) via innerHTML', expectedSubstring: 'sneaky scripts' },
    { ruleId: 'injection-idor-ssrf', title: 'IDOR Missing Ownership Check', expectedSubstring: 'change an ID' },
    { ruleId: 'injection-idor-ssrf', title: 'Path Traversal in fs.readFile', expectedSubstring: '../' },
    { ruleId: 'injection-idor-ssrf', title: 'Open Redirect via Query Parameter', expectedSubstring: 'phishing' },
    { ruleId: 'injection-idor-ssrf', title: 'Untrusted Input Sink', expectedSubstring: 'Untrusted user input' },
    // cors-csp-headers sub-cases + default
    { ruleId: 'cors-csp-headers', title: 'Wildcard Access-Control-Allow-Origin', expectedSubstring: 'any random website' },
    { ruleId: 'cors-csp-headers', title: 'Missing Content-Security-Policy frame-ancestors', expectedSubstring: 'browser rules' },
    { ruleId: 'cors-csp-headers', title: 'Weak Security Headers', expectedSubstring: 'Weak browser security headers' },
    // remaining core rules
    { ruleId: 'missing-rate-limit', title: 'Missing Rate Limit on /login', expectedSubstring: 'speed limit' },
    { ruleId: 'auth-session-security', title: 'JWT Verification Disabled', expectedSubstring: 'Login tokens' },
    // enterprise-breach-controls sub-cases + default
    { ruleId: 'enterprise-breach-controls', title: 'Dynamic Code Execution via eval()', expectedSubstring: 'raw text as code' },
    { ruleId: 'enterprise-breach-controls', title: 'Error Stack Trace Disclosure', expectedSubstring: 'crash messages' },
    { ruleId: 'enterprise-breach-controls', title: 'State-Changing HTTP GET Endpoint', expectedSubstring: 'simple link' },
    { ruleId: 'enterprise-breach-controls', title: 'Prototype Pollution via Dynamic Property Merge', expectedSubstring: 'object keys' },
    { ruleId: 'enterprise-breach-controls', title: 'Silent Empty Catch Block Swallows Auth Error', expectedSubstring: 'silently ignored' },
    { ruleId: 'enterprise-breach-controls', title: 'Dangerous Server Construct', expectedSubstring: 'Dangerous functions' },
    // LINK-001..005
    { ruleId: 'LINK-001', title: 'Broken Internal Link', expectedSubstring: 'broken dead end' },
    { ruleId: 'LINK-002', title: 'Insecure HTTP Script/Form', expectedSubstring: 'public Wi-Fi' },
    { ruleId: 'LINK-003', title: 'Missing noopener noreferrer', expectedSubstring: 'original tab' },
    { ruleId: 'LINK-004', title: 'Mixed Content Asset', expectedSubstring: 'insecure HTTP' },
    { ruleId: 'LINK-005', title: 'javascript: URI Link', expectedSubstring: 'raw JavaScript code' },
    // PKG-001..005
    { ruleId: 'PKG-001', title: 'Typosquatted Package', expectedSubstring: 'common typo' },
    { ruleId: 'PKG-002', title: 'Hallucinated Dependency', expectedSubstring: 'made-up or suspicious' },
    { ruleId: 'PKG-003', title: 'Unpinned Package Version', expectedSubstring: "isn't locked down" },
    { ruleId: 'PKG-004', title: 'Undeclared Import', expectedSubstring: 'package.json' },
    { ruleId: 'PKG-005', title: 'Risky Lifecycle Script', expectedSubstring: 'install' },
    // fallback
    { ruleId: 'CUSTOM-UNKNOWN-999', title: 'Some Edge Rule', expectedSubstring: 'security gap' },
  ];

  it('covers all 11 rule IDs in ALL_RULES', () => {
    for (const rule of ALL_RULES) {
      const text = getPlainExplanation({
        ruleId: rule.id,
        title: rule.name,
        severity: rule.severity,
        unitName: rule.unitName,
      });
      expect(text.trim().length).toBeGreaterThan(20);
      expect(text).not.toMatch(/\b(ASVS|CWE-\d+|OWASP)\b/);
    }
  });

  it.each(cases)(
    'returns concise plain-language explanation for $ruleId ($title)',
    ({ ruleId, title, expectedSubstring }) => {
      const text = getPlainExplanation({
        ruleId,
        title,
        severity: 'HIGH',
        unitName: 'TestUnit',
      });
      expect(text.trim().length).toBeGreaterThan(20);
      expect(text.length).toBeLessThan(200);
      expect(text.toLowerCase()).toContain(expectedSubstring.toLowerCase());
      expect(text).not.toMatch(/\b(ASVS|CWE-\d+|OWASP|RBAC|SSRF|IDOR)\b/);
    },
  );
});

describe('3. Audit Mood Classification (auditMood.ts)', () => {
  it('handles null report as ready/good state', () => {
    const info = getAuditMood(null);
    expect(info.mood).toBe('good');
    expect(info.isUnverified).toBe(false);
    expect(info.label).toBe('Ready to Audit');
    expect(info.safetyPercent).toBe(100);
  });

  it('classifies score >= 80 with 0 criticals as good (95+ Safe & Sovereign, 80-94 Good & Safe)', () => {
    const sovereign = getAuditMood(makeReport({ score: 98, grade: 'A' }));
    expect(sovereign).toMatchObject({
      mood: 'good',
      isUnverified: false,
      label: 'Safe & Sovereign',
      safetyPercent: 98,
    });

    const goodSafe = getAuditMood(makeReport({ score: 85, grade: 'B' }));
    expect(goodSafe).toMatchObject({
      mood: 'good',
      isUnverified: false,
      label: 'Good & Safe',
      safetyPercent: 85,
    });
  });

  it('downgrades score >= 80 with CRITICAL findings to middle (Needs Review)', () => {
    const info = getAuditMood(
      makeReport({
        score: 84,
        grade: 'B',
        severityCounts: { CRITICAL: 1, HIGH: 0, MEDIUM: 0, LOW: 0 },
      }),
    );
    expect(info.mood).toBe('middle');
    expect(info.isUnverified).toBe(false);
    expect(info.label).toBe('Needs Review');
  });

  it('classifies score 50-79 as middle and < 50 as bad', () => {
    const mid = getAuditMood(makeReport({ score: 62, grade: 'C' }));
    expect(mid).toMatchObject({
      mood: 'middle',
      isUnverified: false,
      label: 'Needs Review',
      safetyPercent: 62,
    });

    const bad = getAuditMood(makeReport({ score: 28, grade: 'F' }));
    expect(bad).toMatchObject({
      mood: 'bad',
      isUnverified: false,
      label: 'Critical Risk',
      safetyPercent: 28,
    });
  });

  it('marks CORS-blocked and network-error live scans with 0 files as unverified', () => {
    const corsBlocked = getAuditMood(
      makeReport({
        filesScanned: 0,
        score: 0,
        grade: 'F',
        liveAudit: {
          targetUrl: 'https://blocked.example',
          finalUrl: 'https://blocked.example',
          corsStatus: 'cors-blocked',
          corsBlocked: true,
          summaryMessage: 'Blocked by CORS',
          accessibleHeaders: [],
          corsRestrictedHeaders: [],
          blockedAssets: [],
          probedLinks: 0,
          probedBrokenLinks: 0,
          corsBlockedLinks: 0,
        },
      }),
    );
    expect(corsBlocked).toMatchObject({
      mood: 'bad',
      isUnverified: true,
      label: 'CORS Blocked — Unverified',
      safetyPercent: 0,
    });

    const networkErr = getAuditMood(
      makeReport({
        filesScanned: 0,
        score: 0,
        grade: 'F',
        liveAudit: {
          targetUrl: 'https://down.example',
          finalUrl: 'https://down.example',
          corsStatus: 'network-error',
          corsBlocked: true,
          summaryMessage: 'Network failure',
          accessibleHeaders: [],
          corsRestrictedHeaders: [],
          blockedAssets: [],
          probedLinks: 0,
          probedBrokenLinks: 0,
          corsBlockedLinks: 0,
        },
      }),
    );
    expect(networkErr).toMatchObject({
      mood: 'bad',
      isUnverified: true,
      label: 'Unreachable — Unverified',
      safetyPercent: 0,
    });
  });
});

describe('4. Unremovable Watermark DOM Guard (watermarkGuard.ts & AuthorWatermark.tsx)', () => {
  afterEach(() => {
    document
      .querySelectorAll(`[${WATERMARK_ATTR}="author"]`)
      .forEach((node) => node.remove());
  });

  it('mounts watermark onto document.body and restores removal, text mutation, and hiding', async () => {
    const handle = installWatermarkGuard({ theme: 'dark', intervalMs: 5000 });
    try {
      const findWatermark = () =>
        document.body.querySelector(`[${WATERMARK_ATTR}="author"]`) as HTMLElement | null;

      let el = findWatermark();
      expect(el).not.toBeNull();
      expect(el?.parentElement).toBe(document.body);
      expect(el?.textContent).toBe(WATERMARK_TEXT);
      expect(el?.textContent).toBe('Made by Syed M.Zain Kazmi');
      expect(el?.style.pointerEvents).toBe('none');

      // 1. Removing from document.body restores it
      el!.remove();
      await Promise.resolve();
      el = findWatermark();
      expect(el).not.toBeNull();
      expect(el?.parentElement).toBe(document.body);
      expect(el?.textContent).toBe(WATERMARK_TEXT);

      // 2. Mutating text restores canonical text
      el!.textContent = 'Tampered';
      await Promise.resolve();
      el = findWatermark();
      expect(el?.textContent).toBe(WATERMARK_TEXT);

      // 3. Hiding via display:none or opacity:0 restores visibility
      el!.style.display = 'none';
      el!.style.opacity = '0';
      await Promise.resolve();
      el = findWatermark();
      expect(el?.style.display).not.toBe('none');
      expect(parseFloat(el!.style.opacity)).toBeGreaterThanOrEqual(0.4);

      // 4. Theme update keeps watermark intact
      handle.updateTheme('light');
      el = findWatermark();
      expect(el?.textContent).toBe(WATERMARK_TEXT);
    } finally {
      handle.dispose();
    }

    // 5. After dispose(), element is removed and no longer restored
    expect(document.body.querySelector(`[${WATERMARK_ATTR}="author"]`)).toBeNull();
  });

  it('AuthorWatermark mounts onto document.body (outside #root) and cleans up on unmount', () => {
    const { container, unmount } = mountComponent(
      React.createElement(AuthorWatermark, { theme: 'dark' }),
    );
    expect(container.innerHTML).toBe('');
    const el = document.body.querySelector(`[${WATERMARK_ATTR}="author"]`);
    expect(el).not.toBeNull();
    expect(el?.textContent).toBe(WATERMARK_TEXT);

    unmount();
    expect(document.body.querySelector(`[${WATERMARK_ATTR}="author"]`)).toBeNull();
  });
});

describe('5. UI Component Rendering & Integration', () => {
  let consoleErrorSpy: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    consoleErrorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
  });

  afterEach(() => {
    consoleErrorSpy.mockRestore();
    document
      .querySelectorAll(`[${WATERMARK_ATTR}="author"]`)
      .forEach((node) => node.remove());
  });

  it('renders <App /> in jsdom with graceful WebGL fallback, zero errors, and no promotional copy', () => {
    const { container, unmount } = mountComponent(React.createElement(App));

    expect(consoleErrorSpy).not.toHaveBeenCalled();

    // WebGL is unavailable in jsdom, so fallback backdrop renders cleanly
    const stage = container.querySelector('[aria-label="Interactive 3D Spatial Audit Stage"]');
    expect(stage).not.toBeNull();
    expect(stage?.getAttribute('data-webgl-active')).toBe('false');
    expect(container.querySelector('[data-testid="spatial-fallback-backdrop"]')).not.toBeNull();

    // Promotional strings absent from DOM and index.html
    const forbiddenStrings = [
      'ZERO API KEYS',
      '100% LOCAL',
      'EU-Standard Zero-API Website Auditor',
      'Extracted 100% locally',
      'Best Free EU Audit Engine Prototype',
      'Transform EU audits into amazing 3D clarity',
    ];
    const domText = container.textContent ?? '';
    for (const phrase of forbiddenStrings) {
      expect(domText).not.toContain(phrase);
      expect(indexHtmlRaw).not.toContain(phrase);
    }

    // Watermark installed on document.body
    const wm = document.body.querySelector(`[${WATERMARK_ATTR}="author"]`);
    expect(wm?.textContent).toBe('Made by Syed M.Zain Kazmi');

    unmount();
  });

  it('renders MoodReactionBadge with smiling face + thumbs-up for good mood, distinct middle/bad, and UNVERIFIED', () => {
    const goodInfo = getAuditMood(makeReport({ score: 97, grade: 'A' }));
    const goodMount = mountComponent(
      React.createElement(MoodReactionBadge, { moodInfo: goodInfo, grade: 'A' }),
    );
    expect(goodMount.container.querySelector('[data-mood-state="good"]')).not.toBeNull();
    expect(goodMount.container.querySelector('[aria-label="Smiling face"]')).not.toBeNull();
    expect(goodMount.container.querySelector('[aria-label="Thumbs up"]')).not.toBeNull();
    expect(goodMount.container.textContent).toContain('Safe & Sovereign');
    goodMount.unmount();

    const midInfo = getAuditMood(makeReport({ score: 65, grade: 'C' }));
    const midMount = mountComponent(
      React.createElement(MoodReactionBadge, { moodInfo: midInfo, grade: 'C' }),
    );
    expect(midMount.container.querySelector('[data-mood-state="middle"]')).not.toBeNull();
    expect(midMount.container.querySelector('[aria-label="Caution thinking face"]')).not.toBeNull();
    expect(midMount.container.querySelector('[aria-label="Smiling face"]')).toBeNull();
    midMount.unmount();

    const badInfo = getAuditMood(makeReport({ score: 25, grade: 'F' }));
    const badMount = mountComponent(
      React.createElement(MoodReactionBadge, { moodInfo: badInfo, grade: 'F' }),
    );
    expect(badMount.container.querySelector('[data-mood-state="bad"]')).not.toBeNull();
    expect(badMount.container.querySelector('[aria-label="Critical alert face"]')).not.toBeNull();
    badMount.unmount();

    const unverifiedInfo = getAuditMood(
      makeReport({
        filesScanned: 0,
        score: 0,
        grade: 'F',
        liveAudit: {
          targetUrl: 'https://cors.example',
          finalUrl: 'https://cors.example',
          corsStatus: 'cors-blocked',
          corsBlocked: true,
          summaryMessage: 'Blocked',
          accessibleHeaders: [],
          corsRestrictedHeaders: [],
          blockedAssets: [],
          probedLinks: 0,
          probedBrokenLinks: 0,
          corsBlockedLinks: 0,
        },
      }),
    );
    const unvMount = mountComponent(
      React.createElement(MoodReactionBadge, { moodInfo: unverifiedInfo, grade: 'F' }),
    );
    expect(unvMount.container.querySelector('[data-mood-state="unverified"]')).not.toBeNull();
    expect(unvMount.container.textContent).toContain('UNVERIFIED');
    expect(unvMount.container.textContent).not.toContain('Critical Risk');
    unvMount.unmount();
  });

  it('renders SafetyProgressBar with role="progressbar", accurate aria-valuenow, and UNVERIFIED when blocked', () => {
    const goodInfo = getAuditMood(makeReport({ score: 88, grade: 'B' }));
    const barMount = mountComponent(
      React.createElement(SafetyProgressBar, { moodInfo: goodInfo }),
    );
    const progressEl = barMount.container.querySelector('[role="progressbar"]');
    expect(progressEl).not.toBeNull();
    expect(progressEl?.getAttribute('aria-valuenow')).toBe('88');
    expect(barMount.container.textContent).toContain('Website Safety: 88%');
    barMount.unmount();

    const unverifiedInfo = getAuditMood(
      makeReport({
        filesScanned: 0,
        score: 0,
        grade: 'F',
        liveAudit: {
          targetUrl: 'https://cors.example',
          finalUrl: 'https://cors.example',
          corsStatus: 'cors-blocked',
          corsBlocked: true,
          summaryMessage: 'Blocked',
          accessibleHeaders: [],
          corsRestrictedHeaders: [],
          blockedAssets: [],
          probedLinks: 0,
          probedBrokenLinks: 0,
          corsBlockedLinks: 0,
        },
      }),
    );
    const unvBar = mountComponent(
      React.createElement(SafetyProgressBar, { moodInfo: unverifiedInfo }),
    );
    const unvProgress = unvBar.container.querySelector('[role="progressbar"]');
    expect(unvProgress?.getAttribute('aria-valuenow')).toBe('0');
    expect(unvBar.container.textContent).toContain('Safety: UNVERIFIED (CORS Blocked)');
    expect(unvBar.container.textContent).not.toContain('Website Safety: 0%');
    expect(unvBar.container.textContent).not.toContain('0% Safe');
    unvBar.unmount();
  });

  it('renders VulnerabilityInspector with plain-language callout first and Technical Details collapsed by default', () => {
    const finding = makeFinding();
    const { container, unmount } = mountComponent(
      React.createElement(VulnerabilityInspector, {
        findings: [finding],
        severityFilter: 'ALL',
        standardFilter: 'ALL',
        onSeverityChange: () => {},
        onStandardChange: () => {},
      }),
    );

    const card = container.querySelector('.finding-card');
    expect(card).not.toBeNull();

    const plainCallout = card?.querySelector('.plain-callout-text');
    expect(plainCallout?.textContent).toBe(getPlainExplanation(finding));

    const toggleBtn = card?.querySelector('button.tech-toggle-btn') as HTMLButtonElement | null;
    expect(toggleBtn).not.toBeNull();
    expect(toggleBtn?.getAttribute('aria-expanded')).toBe('false');
    expect(card?.querySelector('.tech-details-panel')).toBeNull();

    // Expanding reveals technical details & copy-paste fix
    act(() => {
      toggleBtn!.click();
    });
    expect(toggleBtn?.getAttribute('aria-expanded')).toBe('true');
    const detailsPanel = card?.querySelector('.tech-details-panel');
    expect(detailsPanel).not.toBeNull();
    expect(detailsPanel?.textContent).toContain(finding.owaspAsvs);
    expect(detailsPanel?.textContent).toContain(finding.fixCode);

    unmount();
  });

  it('renders ScoreGauge integrating MoodReactionBadge and SafetyProgressBar', () => {
    const secureReport = runAudit(SECURE_DEMO_FILES, ALL_RULES, 'demo:secure');
    const { container, unmount } = mountComponent(
      React.createElement(ScoreGauge, {
        report: secureReport,
        activeSeverity: 'ALL',
        onSelectSeverity: () => {},
      }),
    );

    expect(container.querySelector('.mood-reaction-badge')).not.toBeNull();
    expect(container.querySelector('[role="progressbar"]')).not.toBeNull();
    expect(container.querySelector('[aria-label="Smiling face"]')).not.toBeNull();
    expect(container.querySelector('[aria-label="Thumbs up"]')).not.toBeNull();

    unmount();
  });

  it('supports switching scenes 01-04, toggling dark/light theme, and switching demo presets in <App />', () => {
    const { container, unmount } = mountComponent(React.createElement(App));

    // Switch through scenes 01 -> 02 -> 03 -> 04 via navbar pills
    const stage = container.querySelector('[aria-label="Interactive 3D Spatial Audit Stage"]');
    expect(stage?.getAttribute('data-scene-id')).toBe('01');

    const sceneButtons = Array.from(
      container.querySelectorAll('.nav-scene-pill'),
    ) as HTMLButtonElement[];
    expect(sceneButtons).toHaveLength(4);

    act(() => {
      sceneButtons[1].click();
    });
    expect(stage?.getAttribute('data-scene-id')).toBe('02');
    expect(stage?.textContent).toContain('GLSL-Simplex-Iridescent');

    act(() => {
      sceneButtons[2].click();
    });
    expect(stage?.getAttribute('data-scene-id')).toBe('03');
    expect(stage?.textContent).toContain('Matte-PBR-Pendulum-Rig');

    act(() => {
      sceneButtons[3].click();
    });
    expect(stage?.getAttribute('data-scene-id')).toBe('04');
    expect(stage?.textContent).toContain('Spatial Audit Telemetry');

    // Also verify Spatial3DStage step buttons cycle back to 01
    const nextBtn = container.querySelector(
      'button[aria-label="Next 3D scene"]',
    ) as HTMLButtonElement;
    act(() => {
      nextBtn.click();
    });
    expect(stage?.getAttribute('data-scene-id')).toBe('01');

    // Toggle theme dark <-> light
    expect(document.documentElement.getAttribute('data-theme')).toBe('dark');
    const themeBtn = container.querySelector(
      'button[aria-label="Switch to light theme"]',
    ) as HTMLButtonElement;
    act(() => {
      themeBtn.click();
    });
    expect(document.documentElement.getAttribute('data-theme')).toBe('light');

    const backToDarkBtn = container.querySelector(
      'button[aria-label="Switch to dark theme"]',
    ) as HTMLButtonElement;
    act(() => {
      backToDarkBtn.click();
    });
    expect(document.documentElement.getAttribute('data-theme')).toBe('dark');

    // Switch demo presets: initial is Vulnerable -> click Sample: Secure -> click Sample: Vulnerable
    expect(container.querySelector('[data-mood-state="good"]')).toBeNull();

    const buttons = Array.from(container.querySelectorAll('button')) as HTMLButtonElement[];
    const secureBtn = buttons.find((b) => b.textContent?.includes('Sample: Secure'));
    const vulnBtn = buttons.find((b) => b.textContent?.includes('Sample: Vulnerable'));
    expect(secureBtn).toBeDefined();
    expect(vulnBtn).toBeDefined();

    act(() => {
      secureBtn!.click();
    });
    expect(container.querySelector('[data-mood-state="good"]')).not.toBeNull();
    expect(container.querySelector('[aria-label="Smiling face"]')).not.toBeNull();
    expect(container.querySelector('[aria-label="Thumbs up"]')).not.toBeNull();
    expect(container.textContent).toContain('Zero Vulnerabilities Detected');

    act(() => {
      vulnBtn!.click();
    });
    expect(container.querySelectorAll('.finding-card').length).toBeGreaterThan(0);

    // Direct Spatial3DStage scene 03 check with vulnerable report verifies non-crash
    const vulnReport = runAudit(VULNERABLE_DEMO_FILES, ALL_RULES, 'demo:vulnerable');
    const stageMount = mountComponent(
      React.createElement(Spatial3DStage, {
        activeSceneId: '03',
        onSelectScene: () => {},
        report: vulnReport,
        theme: 'light',
      }),
    );
    expect(stageMount.container.textContent).toContain('Pendulum swing');
    stageMount.unmount();

    expect(consoleErrorSpy).not.toHaveBeenCalled();
    unmount();
  });
});
