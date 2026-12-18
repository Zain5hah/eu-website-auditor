import React from 'react';
import {
  ShieldCheck,
  ShieldAlert,
  Link2,
  PackageCheck,
  Globe,
  AlertTriangle,
  Lock,
} from 'lucide-react';
import type { AuditReport, EUStandard, LiveCorsStatus } from '../types/audit';

interface ComplianceBreakdownProps {
  report: AuditReport;
  activeStandard: EUStandard | 'ALL';
  onSelectStandard: (std: EUStandard | 'ALL') => void;
}

const EU_STANDARDS_ORDER: EUStandard[] = [
  'GDPR Art. 25/32',
  'EU Cyber Resilience Act',
  'NIS2',
  'PSD2',
];

const EU_DESCRIPTIONS: Record<EUStandard, string> = {
  'GDPR Art. 25/32': 'Data protection by design, PII minimization & encryption',
  'EU Cyber Resilience Act': 'Secure-by-default software, secrets & supply-chain hygiene',
  NIS2: 'Access control, rate limiting, incident & network resilience',
  PSD2: 'Payment integrity, SCA/price validation & webhook authenticity',
};

const EU_SCOPE_TAGS: Record<EUStandard, string[]> = {
  'GDPR Art. 25/32': ['GDPR', 'ePrivacy'],
  'EU Cyber Resilience Act': ['CRA', 'EU AI Act'],
  NIS2: ['NIS2', 'DORA'],
  PSD2: ['PSD2/PSD3'],
};

const LIVE_STATUS_META: Record<
  LiveCorsStatus,
  { label: string; bg: string; color: string; border: string }
> = {
  accessible: {
    label: 'ACCESSIBLE',
    bg: 'var(--status-pass-bg)',
    color: 'var(--status-pass)',
    border: 'var(--status-pass-border)',
  },
  'partial-cors': {
    label: 'PARTIAL CORS',
    bg: 'var(--status-unverified-bg)',
    color: 'var(--status-unverified)',
    border: 'var(--status-unverified-border)',
  },
  'cors-blocked': {
    label: 'CORS BLOCKED',
    bg: 'var(--status-unverified-bg)',
    color: 'var(--status-unverified)',
    border: 'var(--status-unverified-border)',
  },
  'network-error': {
    label: 'UNREACHABLE',
    bg: 'var(--sev-critical-bg)',
    color: 'var(--sev-critical)',
    border: 'var(--sev-critical-border)',
  },
};

function computeStandardHealthPercent(
  critical: number,
  high: number,
  medium: number,
  low: number,
): number {
  const penalty = critical * 35 + high * 20 + medium * 10 + low * 5;
  return Math.max(8, Math.min(100, 100 - penalty));
}

export const ComplianceBreakdown: React.FC<ComplianceBreakdownProps> = ({
  report,
  activeStandard,
  onSelectStandard,
}) => {
  const breakdownByStd = new Map(
    report.complianceBreakdown.map((item) => [item.euStandard, item]),
  );

  const liveAudit = report.liveAudit;
  const isUnverifiedLiveBlock = Boolean(liveAudit?.corsBlocked && report.filesScanned === 0);
  const unverifiedStatusLabel =
    liveAudit?.corsStatus === 'network-error' ? 'UNREACHABLE' : 'CORS BLOCKED';

  const presentHeaders = liveAudit
    ? liveAudit.accessibleHeaders.filter((h) => h.status === 'present')
    : [];

  const linkIssueCount =
    report.linkGraph.brokenInternalLinks +
    report.linkGraph.mixedContentLinks +
    report.linkGraph.insecureExternalLinks;
  const linkHealthPercent = isUnverifiedLiveBlock
    ? 0
    : Math.max(12, Math.min(100, 100 - linkIssueCount * 20));

  const pkgIssueCount =
    report.packageAudit.suspiciousPackages +
    report.packageAudit.typosquattedPackages +
    report.packageAudit.unpinnedVersions;
  const pkgHealthPercent = isUnverifiedLiveBlock
    ? 0
    : Math.max(12, Math.min(100, 100 - pkgIssueCount * 22));

  return (
    <section
      className="glossy-squircle compliance-panel"
      aria-label="EU Compliance and Infrastructure Breakdown"
    >
      <div
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          flexWrap: 'wrap',
          gap: '0.5rem',
        }}
      >
        <h2 className="section-heading">
          <ShieldCheck size={17} color="var(--accent-primary)" />
          EU Compliance Breakdown
        </h2>
        <span style={{ fontSize: '0.76rem', color: 'var(--text-muted)' }}>
          {isUnverifiedLiveBlock
            ? 'Direct browser inspection was blocked — standards remain unverified'
            : 'Click any standard card to filter findings'}
        </span>
      </div>

      <div className="eu-grid">
        {EU_STANDARDS_ORDER.map((std) => {
          const item = breakdownByStd.get(std) ?? {
            euStandard: std,
            total: 0,
            critical: 0,
            high: 0,
            medium: 0,
            low: 0,
          };
          const isPassing = !isUnverifiedLiveBlock && item.total === 0;
          const isActive = activeStandard === std;
          const healthPercent = isUnverifiedLiveBlock
            ? 100
            : isPassing
              ? 100
              : computeStandardHealthPercent(
                  item.critical,
                  item.high,
                  item.medium,
                  item.low,
                );

          const badgeStyle = isUnverifiedLiveBlock
            ? {
                background: 'var(--status-unverified-bg)',
                color: 'var(--status-unverified)',
                border: '1px solid var(--status-unverified-border)',
              }
            : {
                background: isPassing ? 'var(--status-pass-bg)' : 'var(--sev-critical-bg)',
                color: isPassing ? 'var(--status-pass)' : 'var(--sev-critical)',
                border: `1px solid ${
                  isPassing ? 'var(--status-pass-border)' : 'var(--sev-critical-border)'
                }`,
              };

          const badgeText = isUnverifiedLiveBlock
            ? `UNVERIFIED (${unverifiedStatusLabel})`
            : isPassing
              ? 'PASS'
              : `${item.total} ISSUE${item.total === 1 ? '' : 'S'}`;

          const barClass = isUnverifiedLiveBlock
            ? 'eu-progress-fill--unverified'
            : isPassing
              ? 'eu-progress-fill--pass'
              : 'eu-progress-fill--fail';

          return (
            <button
              key={std}
              type="button"
              className={`eu-card ${isActive ? 'active-filter' : ''}`}
              onClick={() => onSelectStandard(isActive ? 'ALL' : std)}
            >
              <div className="eu-card-header">
                <span className="eu-card-title">{std}</span>
                <span className="eu-status-badge" style={badgeStyle}>
                  {badgeText}
                </span>
              </div>

              <div className="eu-progress-track" aria-hidden="true">
                <div
                  className={`eu-progress-fill ${barClass}`}
                  style={{ width: `${healthPercent}%` }}
                />
              </div>

              <div style={{ fontSize: '0.76rem', color: 'var(--text-secondary)' }}>
                {EU_DESCRIPTIONS[std]}
              </div>

              <div className="eu-scope-tags">
                {EU_SCOPE_TAGS[std].map((tag) => (
                  <span key={tag} className="eu-scope-chip">
                    {tag}
                  </span>
                ))}
              </div>

              <div className="eu-sev-row mono">
                <span style={{ color: item.critical > 0 ? 'var(--sev-critical)' : undefined }}>
                  CRIT: {item.critical}
                </span>
                <span style={{ color: item.high > 0 ? 'var(--sev-high)' : undefined }}>
                  HIGH: {item.high}
                </span>
                <span style={{ color: item.medium > 0 ? 'var(--sev-medium)' : undefined }}>
                  MED: {item.medium}
                </span>
                <span style={{ color: item.low > 0 ? 'var(--sev-low)' : undefined }}>
                  LOW: {item.low}
                </span>
              </div>
            </button>
          );
        })}
      </div>

      {liveAudit && (
        <div className="live-audit-card" aria-label="Live Website and Browser CORS Inspection">
          <div className="live-audit-header">
            <div className="live-audit-title-group">
              <span className="section-heading" style={{ fontSize: '0.88rem' }}>
                <Globe size={15} color="var(--accent-primary)" />
                Live Website &amp; Browser CORS Inspection
              </span>
              <span className="tag-badge mono" title={liveAudit.finalUrl || liveAudit.targetUrl}>
                {liveAudit.finalUrl || liveAudit.targetUrl}
              </span>
            </div>
            <span
              className="eu-status-badge"
              style={{
                background: LIVE_STATUS_META[liveAudit.corsStatus].bg,
                color: LIVE_STATUS_META[liveAudit.corsStatus].color,
                border: `1px solid ${LIVE_STATUS_META[liveAudit.corsStatus].border}`,
              }}
            >
              {LIVE_STATUS_META[liveAudit.corsStatus].label}
            </span>
          </div>

          <p className="live-audit-summary">{liveAudit.summaryMessage}</p>

          <div className="live-audit-metrics mono">
            <div className="live-metric-box">
              <span>Readable Headers</span>
              <strong>{presentHeaders.length}</strong>
            </div>
            <div className="live-metric-box">
              <span>CORS-Hidden Headers</span>
              <strong
                style={{
                  color:
                    liveAudit.corsRestrictedHeaders.length > 0
                      ? 'var(--status-unverified)'
                      : undefined,
                }}
              >
                {liveAudit.corsRestrictedHeaders.length}
              </strong>
            </div>
            <div className="live-metric-box">
              <span>Blocked Assets</span>
              <strong
                style={{
                  color:
                    liveAudit.blockedAssets.length > 0 ? 'var(--status-unverified)' : undefined,
                }}
              >
                {liveAudit.blockedAssets.length}
              </strong>
            </div>
            <div className="live-metric-box">
              <span>Links Probed</span>
              <strong>
                {liveAudit.probedLinks}
                {liveAudit.probedBrokenLinks > 0 ? ` (${liveAudit.probedBrokenLinks} broken)` : ''}
                {liveAudit.corsBlockedLinks > 0 ? ` (${liveAudit.corsBlockedLinks} CORS)` : ''}
              </strong>
            </div>
          </div>

          <div className="live-audit-details-grid">
            <div className="live-detail-block">
              <div className="live-detail-heading">
                <ShieldCheck size={13} color="var(--status-pass)" />
                <span>Readable Security Headers</span>
              </div>
              {presentHeaders.length > 0 ? (
                <ul className="live-header-list mono">
                  {presentHeaders.map((hdr) => (
                    <li key={hdr.name}>
                      <span className="live-header-name">{hdr.name}:</span>{' '}
                      <span className="live-header-val">{hdr.value}</span>
                    </li>
                  ))}
                </ul>
              ) : (
                <span className="live-detail-empty">
                  No CORS-exposed security headers readable from browser Fetch.
                </span>
              )}
            </div>

            <div className="live-detail-block">
              <div className="live-detail-heading">
                <Lock size={13} color="var(--status-unverified)" />
                <span>CORS-Restricted / Unexposed Headers</span>
              </div>
              {liveAudit.corsRestrictedHeaders.length > 0 ? (
                <div className="live-chip-list mono">
                  {liveAudit.corsRestrictedHeaders.map((hdr) => (
                    <span key={hdr} className="live-restricted-chip">
                      {hdr}
                    </span>
                  ))}
                </div>
              ) : (
                <span className="live-detail-empty">None detected.</span>
              )}
            </div>
          </div>

          {liveAudit.blockedAssets.length > 0 && (
            <div className="live-detail-block">
              <div className="live-detail-heading">
                <AlertTriangle size={13} color="var(--status-unverified)" />
                <span>
                  CORS-Blocked Script / Stylesheet Assets ({liveAudit.blockedAssets.length})
                </span>
              </div>
              <ul className="live-asset-list mono">
                {liveAudit.blockedAssets.map((asset) => (
                  <li key={asset}>{asset}</li>
                ))}
              </ul>
            </div>
          )}

          {liveAudit.probedBrokenLinkDetails && liveAudit.probedBrokenLinkDetails.length > 0 && (
            <div className="live-detail-block">
              <div className="live-detail-heading">
                <Link2 size={13} color="var(--sev-high)" />
                <span>
                  Probed Broken Same-Origin Links ({liveAudit.probedBrokenLinkDetails.length})
                </span>
              </div>
              <ul className="live-asset-list mono">
                {liveAudit.probedBrokenLinkDetails.map((item) => (
                  <li key={`${item.url}-${item.line}`}>
                    HTTP {item.status} — {item.url} (line {item.line})
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}

      <div className="infra-grid">
        <div className="infra-card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <span className="section-heading" style={{ fontSize: '0.86rem' }}>
              <Link2 size={15} color="var(--accent-primary)" />
              EU Link Integrity
            </span>
            {isUnverifiedLiveBlock ? (
              <AlertTriangle size={15} color="var(--status-unverified)" />
            ) : linkIssueCount === 0 ? (
              <ShieldCheck size={15} color="var(--status-pass)" />
            ) : (
              <ShieldAlert size={15} color="var(--sev-high)" />
            )}
          </div>
          <div className="eu-progress-track" aria-hidden="true">
            <div
              className={`eu-progress-fill ${
                isUnverifiedLiveBlock
                  ? 'eu-progress-fill--unverified'
                  : linkIssueCount === 0
                    ? 'eu-progress-fill--pass'
                    : 'eu-progress-fill--fail'
              }`}
              style={{ width: `${isUnverifiedLiveBlock ? 100 : linkHealthPercent}%` }}
            />
          </div>
          <div className="infra-stats mono">
            <div className="infra-stat">
              <span>Links Checked</span>
              <strong>{report.linkGraph.totalLinksChecked}</strong>
            </div>
            <div className="infra-stat">
              <span>Broken Internal</span>
              <strong
                style={{
                  color: report.linkGraph.brokenInternalLinks > 0 ? 'var(--sev-high)' : undefined,
                }}
              >
                {report.linkGraph.brokenInternalLinks}
              </strong>
            </div>
            <div className="infra-stat">
              <span>Mixed Content</span>
              <strong
                style={{
                  color:
                    report.linkGraph.mixedContentLinks > 0 ? 'var(--sev-critical)' : undefined,
                }}
              >
                {report.linkGraph.mixedContentLinks}
              </strong>
            </div>
            <div className="infra-stat">
              <span>Insecure External</span>
              <strong
                style={{
                  color:
                    report.linkGraph.insecureExternalLinks > 0 ? 'var(--sev-medium)' : undefined,
                }}
              >
                {report.linkGraph.insecureExternalLinks}
              </strong>
            </div>
          </div>
        </div>

        <div className="infra-card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <span className="section-heading" style={{ fontSize: '0.86rem' }}>
              <PackageCheck size={15} color="var(--accent-primary)" />
              EU Supply Chain
            </span>
            {isUnverifiedLiveBlock ? (
              <AlertTriangle size={15} color="var(--status-unverified)" />
            ) : pkgIssueCount === 0 ? (
              <ShieldCheck size={15} color="var(--status-pass)" />
            ) : (
              <ShieldAlert size={15} color="var(--sev-high)" />
            )}
          </div>
          <div className="eu-progress-track" aria-hidden="true">
            <div
              className={`eu-progress-fill ${
                isUnverifiedLiveBlock
                  ? 'eu-progress-fill--unverified'
                  : pkgIssueCount === 0
                    ? 'eu-progress-fill--pass'
                    : 'eu-progress-fill--fail'
              }`}
              style={{ width: `${isUnverifiedLiveBlock ? 100 : pkgHealthPercent}%` }}
            />
          </div>
          <div className="infra-stats mono">
            <div className="infra-stat">
              <span>Packages Checked</span>
              <strong>{report.packageAudit.packagesChecked}</strong>
            </div>
            <div className="infra-stat">
              <span>Suspicious / AI</span>
              <strong
                style={{
                  color:
                    report.packageAudit.suspiciousPackages > 0 ? 'var(--sev-critical)' : undefined,
                }}
              >
                {report.packageAudit.suspiciousPackages}
              </strong>
            </div>
            <div className="infra-stat">
              <span>Typosquatted</span>
              <strong
                style={{
                  color:
                    report.packageAudit.typosquattedPackages > 0
                      ? 'var(--sev-critical)'
                      : undefined,
                }}
              >
                {report.packageAudit.typosquattedPackages}
              </strong>
            </div>
            <div className="infra-stat">
              <span>Unpinned</span>
              <strong
                style={{
                  color:
                    report.packageAudit.unpinnedVersions > 0 ? 'var(--sev-medium)' : undefined,
                }}
              >
                {report.packageAudit.unpinnedVersions}
              </strong>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
};
