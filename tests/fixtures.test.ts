/// <reference types="vite/client" />
import { describe, expect, it } from 'vitest';
import { ALL_RULES } from '../src/rules/index.ts';
import type { EUStandard, ScannedFile, Severity } from '../src/types/audit.ts';

const VALID_SEVERITIES: Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
const VALID_EU_STANDARDS: EUStandard[] = [
  'GDPR Art. 25/32',
  'EU Cyber Resilience Act',
  'NIS2',
  'PSD2',
];

const vulnerableModules = import.meta.glob<string>('./fixtures/*/vulnerable.sample.*', {
  query: '?raw',
  import: 'default',
  eager: true,
});

const secureModules = import.meta.glob<string>('./fixtures/*/secure.sample.*', {
  query: '?raw',
  import: 'default',
  eager: true,
});

function inferLanguage(filename: string): ScannedFile['language'] {
  const lower = filename.toLowerCase();
  if (lower.endsWith('.tsx')) return 'tsx';
  if (lower.endsWith('.ts')) return 'ts';
  if (lower.endsWith('.jsx')) return 'jsx';
  if (lower.endsWith('.js')) return 'js';
  if (lower.endsWith('.html')) return 'html';
  if (lower.endsWith('.css')) return 'css';
  if (lower.endsWith('.json')) return 'json';
  if (lower.endsWith('.env') || lower.includes('.env.')) return 'env';
  if (lower.endsWith('.sql')) return 'sql';
  return 'other';
}

function loadFixtureSample(
  modules: Record<string, string>,
  unitName: string,
  prefix: 'vulnerable.sample' | 'secure.sample',
): ScannedFile {
  const targetPrefix = `./fixtures/${unitName}/${prefix}`;
  const entry = Object.entries(modules).find(([key]) => key.startsWith(targetPrefix));
  if (!entry) {
    throw new Error(`Missing ${prefix}.* fixture for unit "${unitName}"`);
  }
  const [relPath, content] = entry;
  const normalizedPath = `tests/${relPath.replace(/^\.\//, '')}`;
  return {
    path: normalizedPath,
    content,
    language: inferLanguage(normalizedPath),
  };
}

describe('Security Audit Rules — Mandatory Proof Fixtures', () => {
  it('ALL_RULES includes all 11 required security units', () => {
    const unitNames = ALL_RULES.map((r) => r.unitName);
    expect(unitNames).toEqual(
      expect.arrayContaining([
        'single-admin-rbac',
        'customer-identity-collision',
        'client-price-tampering',
        'payment-webhook-idempotency',
        'exposed-secrets',
        'pii-leakage',
        'injection-idor-ssrf',
        'cors-csp-headers',
        'missing-rate-limit',
        'auth-session-security',
        'enterprise-breach-controls',
      ]),
    );
    expect(ALL_RULES.length).toBeGreaterThanOrEqual(11);
  });

  for (const rule of ALL_RULES) {
    describe(`Unit: ${rule.unitName} (${rule.id})`, () => {
      it(`detects >= 1 finding on tests/fixtures/${rule.unitName}/vulnerable.sample.* with valid EU/OWASP metadata`, () => {
        const vulnerableFile = loadFixtureSample(
          vulnerableModules,
          rule.unitName,
          'vulnerable.sample',
        );
        const findings = rule.scan(vulnerableFile, [vulnerableFile]);

        expect(findings.length).toBeGreaterThanOrEqual(1);
        for (const finding of findings) {
          expect(finding.unitName).toBe(rule.unitName);
          expect(finding.filePath).toBe(vulnerableFile.path);
          expect(finding.line).toBeGreaterThanOrEqual(1);
          expect(finding.snippet.trim().length).toBeGreaterThan(0);
          expect(finding.exploitScenario.trim().length).toBeGreaterThan(0);
          expect(finding.fixCode.trim().length).toBeGreaterThan(0);
          expect(VALID_SEVERITIES).toContain(finding.severity);
          expect(finding.owaspAsvs.trim().length).toBeGreaterThan(0);
          expect(VALID_EU_STANDARDS).toContain(finding.euStandard);
        }
      });

      it(`produces 0 false positives across ALL_RULES on tests/fixtures/${rule.unitName}/secure.sample.*`, () => {
        const secureFile = loadFixtureSample(secureModules, rule.unitName, 'secure.sample');
        const allFindings = ALL_RULES.flatMap((r) => r.scan(secureFile, [secureFile]));

        expect(allFindings).toEqual([]);
      });
    });
  }
});
