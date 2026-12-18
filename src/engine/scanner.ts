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
import { analyzeCspPolicy, parseCspDirectives } from '../rules/shared';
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

const WEAK_REFERRER_POLICY_RE = /^(?:unsafe-url|no-referrer-when-downgrade|origin)$/i;

function getPresentHeader(
  liveAudit: LiveAuditMetadata,
  headerName: string,
): string | null {
  const target = headerName.toLowerCase();
  for (const h of liveAudit.accessibleHeaders) {
    if (h.status === 'present' && h.value !== null && h.name.toLowerCase() === target) {
      return h.value.trim();
    }
  }
  return null;
}

function extractHtmlMetaReferrer(html: string): string | null {
  const metaRe = /<meta\b((?:[^>"']|"[^"]*"|'[^']*')*)>/gi;
  let m: RegExpExecArray | null;
  while ((m = metaRe.exec(html)) !== null) {
    const attrs = m[1] ?? '';
    if (!/\bname\s*=\s*['"]referrer['"]/i.test(attrs)) continue;
    const contentMatch = /\bcontent\s*=\s*(?:"([^"]*)"|'([^']*)')/i.exec(attrs);
    return (contentMatch?.[1] ?? contentMatch?.[2] ?? '').trim();
  }
  return null;
}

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
  files: ScannedFile[],
  alreadyHasStaticMissingCsp: boolean,
  alreadyHasStaticReferrerFinding: boolean,
): AuditFinding[] {
  const findings: AuditFinding[] = [];
  const fetchStrategy: string | undefined = liveAudit.fetchStrategy;
  const isRelay = fetchStrategy === 'public-cors-relay';
  const isLocalProxy = fetchStrategy === 'local-proxy';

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

    if (nameLower === 'content-security-policy' && val) {
      const cspIssues = analyzeCspPolicy(parseCspDirectives(val));
      for (const issue of cspIssues) {
        findings.push({
          id: `live-header-csp-${findings.length}`,
          ruleId: 'cors-csp-headers',
          unitName: 'cors-csp-headers',
          title: `${issue.title} on live response`,
          severity: issue.severity,
          owaspAsvs: 'V14.4 HTTP Security Headers',
          euStandard: 'NIS2',
          category: 'gdpr-cra-hygiene',
          filePath: primaryFilePath,
          line: 1,
          snippet: `Content-Security-Policy: ${val}`,
          exploitScenario: issue.exploitScenario,
          fixCode: issue.fixCode,
          remediationSummary: issue.remediationSummary,
        });
      }
    }
  }

  if (isLocalProxy) {
    const htmlFiles = files.filter((f) => f.language === 'html');
    const isHtmlResponse = htmlFiles.length > 0;
    const primaryHtml = htmlFiles[0]?.content ?? '';

    const cspHeader = getPresentHeader(liveAudit, 'content-security-policy');
    const xfoHeader = getPresentHeader(liveAudit, 'x-frame-options');
    const referrerHeader = getPresentHeader(liveAudit, 'referrer-policy');

    const hasMetaCsp = /<meta\b[^>]*http-equiv\s*=\s*['"]Content-Security-Policy['"]/i.test(
      primaryHtml,
    );
    const metaReferrer = extractHtmlMetaReferrer(primaryHtml);

    if (isHtmlResponse && !cspHeader && !hasMetaCsp && !alreadyHasStaticMissingCsp) {
      findings.push({
        id: `live-header-missing-csp-${findings.length}`,
        ruleId: 'cors-csp-headers',
        unitName: 'cors-csp-headers',
        title: 'Live response missing Content-Security-Policy header and meta tag',
        severity: 'MEDIUM',
        owaspAsvs: 'V14.4 HTTP Security Headers',
        euStandard: 'NIS2',
        category: 'gdpr-cra-hygiene',
        filePath: primaryFilePath,
        line: 1,
        snippet: `GET ${liveAudit.finalUrl} (no Content-Security-Policy)`,
        exploitScenario:
          'Without a Content-Security-Policy header or meta tag, any injected script or compromised third-party dependency can execute in the page origin.',
        fixCode: `Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'`,
        remediationSummary:
          'Configure a strict Content-Security-Policy HTTP response header on the server.',
      });
    }

    const hasFrameAncestors = Boolean(cspHeader && /\bframe-ancestors\b/i.test(cspHeader));
    if (isHtmlResponse && !xfoHeader && !hasFrameAncestors) {
      findings.push({
        id: `live-header-clickjacking-${findings.length}`,
        ruleId: 'cors-csp-headers',
        unitName: 'cors-csp-headers',
        title: 'Live response missing clickjacking protection (X-Frame-Options / CSP frame-ancestors)',
        severity: 'LOW',
        owaspAsvs: 'V14.4.3 HTTP & Browser Hardening',
        euStandard: 'NIS2',
        category: 'gdpr-cra-hygiene',
        filePath: primaryFilePath,
        line: 1,
        snippet: `GET ${liveAudit.finalUrl} (no X-Frame-Options or CSP frame-ancestors)`,
        exploitScenario:
          'Without X-Frame-Options or CSP frame-ancestors, attackers can embed the site in an invisible iframe for clickjacking attacks.',
        fixCode: `X-Frame-Options: DENY\nContent-Security-Policy: frame-ancestors 'none'`,
        remediationSummary:
          "Send CSP frame-ancestors 'none' (or 'self') and X-Frame-Options: DENY/SAMEORIGIN.",
      });
    }

    if (referrerHeader !== null) {
      if (!referrerHeader || WEAK_REFERRER_POLICY_RE.test(referrerHeader)) {
        findings.push({
          id: `live-header-weak-referrer-${findings.length}`,
          ruleId: 'eu-hardening-accessibility',
          unitName: 'eu-hardening-accessibility',
          title: 'Weak Referrer-Policy header on live response',
          severity: 'LOW',
          owaspAsvs: 'V14.4.3 HTTP & Browser Hardening',
          euStandard: 'NIS2',
          category: 'gdpr-cra-hygiene',
          filePath: primaryFilePath,
          line: 1,
          snippet: `Referrer-Policy: ${referrerHeader || '(empty)'}`,
          exploitScenario:
            'A permissive Referrer-Policy leaks full URL paths and query parameters (potentially containing session tokens or PII) to third-party origins.',
          fixCode: `Referrer-Policy: strict-origin-when-cross-origin`,
          remediationSummary:
            'Set Referrer-Policy to strict-origin-when-cross-origin or no-referrer.',
        });
      }
    } else if (
      isHtmlResponse &&
      (!metaReferrer || WEAK_REFERRER_POLICY_RE.test(metaReferrer)) &&
      !alreadyHasStaticReferrerFinding
    ) {
      findings.push({
        id: `live-header-missing-referrer-${findings.length}`,
        ruleId: 'eu-hardening-accessibility',
        unitName: 'eu-hardening-accessibility',
        title: 'Missing Referrer-Policy header and <meta name="referrer"> protection',
        severity: 'LOW',
        owaspAsvs: 'V14.4.3 HTTP & Browser Hardening',
        euStandard: 'NIS2',
        category: 'gdpr-cra-hygiene',
        filePath: primaryFilePath,
        line: 1,
        snippet: `GET ${liveAudit.finalUrl} (no Referrer-Policy or <meta name="referrer">)`,
        exploitScenario:
          'Without Referrer-Policy or <meta name="referrer">, browsers may leak sensitive route paths or query parameters in Referer headers.',
        fixCode: `Referrer-Policy: strict-origin-when-cross-origin`,
        remediationSummary:
          'Send Referrer-Policy: strict-origin-when-cross-origin or add <meta name="referrer" content="strict-origin-when-cross-origin" />.',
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
  const fetchStrategy: string | undefined = liveAudit?.fetchStrategy;
  const isLocalProxy = fetchStrategy === 'local-proxy';
  const liveCspHeader = liveAudit ? getPresentHeader(liveAudit, 'content-security-policy') : null;
  const liveReferrerHeader = liveAudit ? getPresentHeader(liveAudit, 'referrer-policy') : null;

  for (const rule of rules) {
    for (const file of files) {
      if (!matchesExtension(file, rule.supportedExtensions)) {
        continue;
      }
      try {
        const ruleFindings = rule.scan(file, files);
        if (Array.isArray(ruleFindings) && ruleFindings.length > 0) {
          if (liveAudit && rule.id === 'cors-csp-headers') {
            if (!isLocalProxy || liveCspHeader !== null) {
              // In direct/relay mode HTTP headers are CORS-hidden; in local-proxy mode suppress only when HTTP CSP header is present
              findings.push(
                ...ruleFindings.filter(
                  (f) => !/missing Content-Security-Policy/i.test(f.title),
                ),
              );
            } else {
              findings.push(...ruleFindings);
            }
          } else if (liveAudit && rule.id === 'eu-hardening-accessibility') {
            if (!isLocalProxy) {
              // Direct/CORS-relay modes hide HTTP Referrer-Policy/header protections
              findings.push(
                ...ruleFindings.filter(
                  (f) => !/referrer|header|clickjacking/i.test(f.title),
                ),
              );
            } else if (liveReferrerHeader !== null) {
              // Local proxy sees the real Referrer-Policy header (strict -> no issue; weak -> emitted by inspectLiveResponseHeaders)
              findings.push(
                ...ruleFindings.filter((f) => !/referrer/i.test(f.title)),
              );
            } else {
              findings.push(...ruleFindings);
            }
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
    const alreadyHasStaticMissingCsp = findings.some(
      (f) => f.ruleId === 'cors-csp-headers' && /missing Content-Security-Policy/i.test(f.title),
    );
    const alreadyHasStaticReferrerFinding = findings.some(
      (f) => f.ruleId === 'eu-hardening-accessibility' && /referrer/i.test(f.title),
    );
    findings.push(
      ...inspectLiveResponseHeaders(
        liveAudit,
        primaryFilePath,
        files,
        alreadyHasStaticMissingCsp,
        alreadyHasStaticReferrerFinding,
      ),
    );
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
