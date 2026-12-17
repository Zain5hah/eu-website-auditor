import React from 'react';
import { Clock, FileCode2, AlignLeft, ShieldOff, WifiOff, AlertTriangle } from 'lucide-react';
import type { AuditReport, Severity } from '../types/audit';

interface ScoreGaugeProps {
  report: AuditReport;
  activeSeverity: Severity | 'ALL';
  onSelectSeverity: (sev: Severity | 'ALL') => void;
}

const GRADE_STYLES: Record<AuditReport['grade'], { stroke: string; bg: string; text: string }> = {
  A: { stroke: 'var(--status-pass)', bg: 'var(--status-pass-bg)', text: 'var(--status-pass)' },
  B: { stroke: 'var(--accent-primary)', bg: 'var(--accent-primary-bg)', text: 'var(--accent-primary)' },
  C: { stroke: 'var(--sev-medium)', bg: 'var(--sev-medium-bg)', text: 'var(--sev-medium)' },
  D: { stroke: 'var(--sev-high)', bg: 'var(--sev-high-bg)', text: 'var(--sev-high)' },
  F: { stroke: 'var(--sev-critical)', bg: 'var(--sev-critical-bg)', text: 'var(--sev-critical)' },
};

const SEVERITY_ORDER: Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];

export const ScoreGauge: React.FC<ScoreGaugeProps> = ({
  report,
  activeSeverity,
  onSelectSeverity,
}) => {
  const radius = 78;
  const circumference = 2 * Math.PI * radius;
  const clampedScore = Math.max(0, Math.min(100, report.score));
  const strokeDashoffset = circumference - (clampedScore / 100) * circumference;
  const gradeStyle = GRADE_STYLES[report.grade];

  const liveAudit = report.liveAudit;
  const isUnverifiedLiveBlock = Boolean(liveAudit?.corsBlocked && report.filesScanned === 0);
  const isNetworkError = liveAudit?.corsStatus === 'network-error';
  const unverifiedLabel = isNetworkError ? 'UNREACHABLE' : 'CORS BLOCKED';

  return (
    <section className="card score-card" aria-label="Security Score Summary">
      <div style={{ width: '100%', display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.5rem' }}>
        <span className="section-heading">
          {isUnverifiedLiveBlock ? 'Live Inspection Status' : 'Security Score'}
        </span>
        <span className="tag-badge mono" title={report.sourceLabel}>
          {report.sourceLabel.length > 26
            ? `${report.sourceLabel.slice(0, 24)}...`
            : report.sourceLabel}
        </span>
      </div>

      {isUnverifiedLiveBlock ? (
        <>
          <div className="gauge-wrapper">
            <svg
              className="gauge-svg"
              viewBox="0 0 190 190"
              role="img"
              aria-label={`Live audit unverified: ${unverifiedLabel}`}
            >
              <circle
                className="gauge-track gauge-track-unverified"
                cx="95"
                cy="95"
                r={radius}
              />
            </svg>
            <div className="gauge-center">
              {isNetworkError ? (
                <WifiOff size={34} color="var(--status-unverified)" />
              ) : (
                <ShieldOff size={34} color="var(--status-unverified)" />
              )}
              <span className="gauge-unverified-badge">{unverifiedLabel}</span>
              <span className="gauge-unverified-sub">UNVERIFIED</span>
            </div>
          </div>

          <div className="unverified-banner" role="status">
            <div className="unverified-banner-title">
              <AlertTriangle size={15} />
              <span>{unverifiedLabel} — Audit Unverified</span>
            </div>
            <p className="unverified-banner-msg">{liveAudit?.summaryMessage}</p>
          </div>
        </>
      ) : (
        <>
          <div className="gauge-wrapper">
            <svg
              className="gauge-svg"
              viewBox="0 0 190 190"
              role="img"
              aria-label={`Score ${clampedScore} out of 100, Grade ${report.grade}`}
            >
              <circle className="gauge-track" cx="95" cy="95" r={radius} />
              <circle
                className="gauge-progress"
                cx="95"
                cy="95"
                r={radius}
                stroke={gradeStyle.stroke}
                strokeDasharray={circumference}
                strokeDashoffset={strokeDashoffset}
              />
            </svg>
            <div className="gauge-center">
              <span className="gauge-score" style={{ color: gradeStyle.text }}>
                {clampedScore}
              </span>
              <span
                className="gauge-grade"
                style={{ background: gradeStyle.bg, color: gradeStyle.text }}
              >
                GRADE {report.grade}
              </span>
            </div>
          </div>

          {liveAudit?.corsStatus === 'partial-cors' && (
            <div className="partial-cors-pill" title={liveAudit.summaryMessage}>
              <AlertTriangle size={13} />
              <span>PARTIAL CORS — Some assets/headers restricted</span>
            </div>
          )}
        </>
      )}

      <div className="severity-pills">
        {SEVERITY_ORDER.map((sev) => {
          const count = report.severityCounts[sev] ?? 0;
          const isSelected = activeSeverity === sev;
          return (
            <button
              key={sev}
              type="button"
              onClick={() => onSelectSeverity(isSelected ? 'ALL' : sev)}
              className={`sev-pill sev-${sev}`}
              style={{
                borderColor: isSelected ? 'currentColor' : undefined,
                boxShadow: isSelected ? '0 0 0 1px currentColor' : undefined,
              }}
              title={`Filter by ${sev} findings`}
            >
              <span className="sev-pill-count">{count}</span>
              <span className="sev-pill-label">{sev}</span>
            </button>
          );
        })}
      </div>

      <div className="scan-meta">
        <div>
          <div className="meta-item-label">
            <FileCode2 size={11} style={{ verticalAlign: 'middle', marginRight: 3 }} />
            Files
          </div>
          <div className="meta-item-value mono">{report.filesScanned}</div>
        </div>
        <div>
          <div className="meta-item-label">
            <AlignLeft size={11} style={{ verticalAlign: 'middle', marginRight: 3 }} />
            Lines
          </div>
          <div className="meta-item-value mono">{report.totalLinesScanned.toLocaleString()}</div>
        </div>
        <div>
          <div className="meta-item-label">
            <Clock size={11} style={{ verticalAlign: 'middle', marginRight: 3 }} />
            Duration
          </div>
          <div className="meta-item-value mono">{report.durationMs}ms</div>
        </div>
      </div>
    </section>
  );
};
