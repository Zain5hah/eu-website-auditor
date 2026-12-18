import type {
  AuditFinding,
  AuditReport,
  AuditRule,
  ComplianceBreakdown,
  EUStandard,
  LiveAuditMetadata,
  ScannedFile,
  Severity,
} from '../types/audit';
import { checkLinkGraph } from './linkGraphChecker';
import { detectPackages } from './packageDetector';

export interface RunAuditOptions {
  liveAudit?: LiveAuditMetadata;
}

const SEVERITY_ORDER: Record<Severity, number> = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
};

const SEVERITY_PENALTY: Record<Severity, number> = {
  CRITICAL: 20,
  HIGH: 10,
  MEDIUM: 5,
  LOW: 2,
};

const EU_STANDARDS: EUStandard[] = [
  'GDPR Art. 25/32',
  'EU Cyber Resilience Act',
  'NIS2',
  'PSD2',
];

const LANGUAGE_TO_EXT: Partial<Record<ScannedFile['language'], string>> = {
  ts: '.ts',
  tsx: '.tsx',
  js: '.js',
  jsx: '.jsx',
  html: '.html',
  css: '.css',
  json: '.json',
  sql: '.sql',
  env: '.env',
};

function matchesExtension(file: ScannedFile, supportedExtensions?: string[]): boolean {
  if (!supportedExtensions || supportedExtensions.length === 0) {
    return true;
  }
  const lower = file.path.replace(/\\/g, '/').toLowerCase();
  const baseName = lower.split('/').pop() ?? lower;
  const languageExt = LANGUAGE_TO_EXT[file.language];

  return supportedExtensions.some((ext) => {
    const normalizedExt = ext.startsWith('.') ? ext.toLowerCase() : `.${ext.toLowerCase()}`;
    if (normalizedExt === '.env') {
      return (
        baseName === '.env' ||
        baseName.startsWith('.env.') ||
        lower.endsWith('.env') ||
        languageExt === '.env'
      );
    }
    return lower.endsWith(normalizedExt) || (languageExt !== undefined && languageExt === normalizedExt);
  });
}

function inspectLiveResponseHeaders(
  liveAudit: LiveAuditMetadata,
  primaryFilePath: string,
): AuditFinding[] {
  const findings: AuditFinding[] = [];
  const isRelay = liveAudit.fetchStrategy === 'public-cors-relay';

  for (const header of liveAudit.accessibleHeaders) {
    if (header.status !== 'present' || header.value === null) {
      continue;
    }

    const nameLower = header.name.toLowerCase();
    const val = header.value.trim();

    if (nameLower === 'access-control-allow-origin' && val === '*' && !isRelay) {
      findings.push({
        id: `live-header-cors-${findings.length}`,
        ruleId: 'cors-csp-headers',
        unitName: 'cors-csp-headers',
        title: 'Wildcard Access-Control-Allow-Origin: * header on live response',
        severity: 'HIGH',
        owaspAsvs: 'V14.4 HTTP Security Headers',
        euStandard: 'NIS2',
        category: 'gdpr-cra-hygiene',
        filePath: primaryFilePath,
        line: 1,
        snippet: `Access-Control-Allow-Origin: ${val}`,
        exploitScenario:
          'Exposing Access-Control-Allow-Origin: * allows any third-party origin to read response bodies from client browsers.',
        fixCode: `Access-Control-Allow-Origin: https://app.example.eu`,
        remediationSummary:
          'Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted origins.',
      });
    }

    if (
      nameLower === 'content-security-policy' &&
      /unsafe-inline|unsafe-eval/i.test(val)
    ) {
      findings.push({
        id: `live-header-csp-${findings.length}`,
        ruleId: 'cors-csp-headers',
        unitName: 'cors-csp-headers',
        title: 'Unsafe Content-Security-Policy directive on live response (unsafe-inline / unsafe-eval)',
        severity: 'HIGH',
        owaspAsvs: 'V14.4 HTTP Security Headers',
        euStandard: 'NIS2',
        category: 'gdpr-cra-hygiene',
        filePath: primaryFilePath,
        line: 1,
        snippet: `Content-Security-Policy: ${val}`,
        exploitScenario:
          'Permitting unsafe-inline or unsafe-eval weakens CSP XSS defenses, allowing injected scripts or eval() payloads to execute.',
        fixCode: `Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'`,
        remediationSummary:
          'Remove unsafe-inline and unsafe-eval from the Content-Security-Policy header and use nonces or hashes.',
      });
    }
  }

  return findings;
}

function computeGrade(score: number): AuditReport['grade'] {
  if (score >= 90) return 'A';
  if (score >= 75) return 'B';
  if (score >= 60) return 'C';
  if (score >= 40) return 'D';
  return 'F';
}

/**
 * Runs all provided `AuditRule`s, `checkLinkGraph`, and `detectPackages` deterministically
 * over `files` and returns a complete `AuditReport`.
 */
export function runAudit(
  files: ScannedFile[],
  rules: AuditRule[],
  sourceLabel = 'Local Project',
  options?: RunAuditOptions,
): AuditReport {
  const startMs = performance.now();
  const findings: AuditFinding[] = [];
  const liveAudit = options?.liveAudit;

  for (const rule of rules) {
    for (const file of files) {
      if (!matchesExtension(file, rule.supportedExtensions)) {
        continue;
      }
      try {
        const ruleFindings = rule.scan(file, files);
        if (Array.isArray(ruleFindings) && ruleFindings.length > 0) {
          if (liveAudit && rule.id === 'cors-csp-headers') {
            // Live URL audits receive CSP via HTTP headers (which may be CORS-hidden by Fetch);
            // never emit missing-CSP findings from static HTML inspection in live-url mode.
            findings.push(
              ...ruleFindings.filter(
                (f) => !/missing Content-Security-Policy/i.test(f.title),
              ),
            );
          } else {
            findings.push(...ruleFindings);
          }
        }
      } catch {
        // Individual rule failure should not abort the deterministic audit pipeline
      }
    }
  }

  if (liveAudit) {
    const primaryFilePath = files[0]?.path || liveAudit.targetUrl;
    findings.push(...inspectLiveResponseHeaders(liveAudit, primaryFilePath));
  }

  const linkResult = liveAudit
    ? checkLinkGraph(files, {
        mode: 'live-url',
        liveAudit,
        liveBrokenLinks: liveAudit.probedBrokenLinkDetails,
      })
    : checkLinkGraph(files);
  findings.push(...linkResult.findings);

  const packageResult = detectPackages(files);
  findings.push(...packageResult.findings);

  findings.sort((a, b) => {
    const sevDiff = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
    if (sevDiff !== 0) return sevDiff;
    const pathDiff = a.filePath.localeCompare(b.filePath);
    if (pathDiff !== 0) return pathDiff;
    return a.line - b.line;
  });

  const severityCounts: Record<Severity, number> = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
  };

  let penalty = 0;
  for (const f of findings) {
    severityCounts[f.severity]++;
    penalty += SEVERITY_PENALTY[f.severity];
  }

  const isTotalLiveBlock = Boolean(liveAudit && files.length === 0 && liveAudit.corsBlocked);
  const score = isTotalLiveBlock ? 0 : Math.max(0, Math.min(100, 100 - penalty));
  const grade = isTotalLiveBlock ? 'F' : computeGrade(score);

  const complianceBreakdown: ComplianceBreakdown[] = EU_STANDARDS.map((euStandard) => {
    const matching = findings.filter((f) => f.euStandard === euStandard);
    return {
      euStandard,
      total: matching.length,
      critical: matching.filter((f) => f.severity === 'CRITICAL').length,
      high: matching.filter((f) => f.severity === 'HIGH').length,
      medium: matching.filter((f) => f.severity === 'MEDIUM').length,
      low: matching.filter((f) => f.severity === 'LOW').length,
    };
  });

  const totalLinesScanned = files.reduce((sum, f) => {
    if (!f.content) return sum;
    return sum + f.content.split(/\r?\n/).length;
  }, 0);

  const durationMs = Math.max(1, Math.round(performance.now() - startMs));

  const report: AuditReport = {
    timestamp: new Date().toISOString(),
    sourceLabel,
    filesScanned: files.length,
    totalLinesScanned,
    score,
    grade,
    findings,
    severityCounts,
    complianceBreakdown,
    linkGraph: linkResult.summary,
    packageAudit: packageResult.summary,
    durationMs,
  };

  if (liveAudit) {
    report.liveAudit = liveAudit;
  }

  return report;
}
