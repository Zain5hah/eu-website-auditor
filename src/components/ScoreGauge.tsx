import React, { useEffect, useRef, useState } from 'react';
import {
  Clock,
  FileCode2,
  AlignLeft,
  ShieldOff,
  WifiOff,
  AlertTriangle,
  Globe,
} from 'lucide-react';
import type { AuditReport, LiveCorsStatus, Severity } from '../types/audit';
import { getAuditMood } from '../utils/auditMood';
import { MoodReactionBadge } from './MoodReactionBadge';
import { SafetyProgressBar } from './SafetyProgressBar';

interface ScoreGaugeProps {
  report: AuditReport;
  isScanning?: boolean;
  activeSeverity: Severity | 'ALL';
  onSelectSeverity: (sev: Severity | 'ALL') => void;
}

const GRADE_STYLES: Record<
  AuditReport['grade'],
  {
    stroke: string;
    gradStart: string;
    gradEnd: string;
    bg: string;
    text: string;
    glow: string;
  }
> = {
  A: {
    stroke: 'var(--status-pass)',
    gradStart: '#34d399',
    gradEnd: '#38bdf8',
    bg: 'var(--status-pass-bg)',
    text: 'var(--status-pass)',
    glow: 'radial-gradient(circle, rgba(52, 211, 153, 0.55) 0%, transparent 70%)',
  },
  B: {
    stroke: 'var(--accent-primary)',
    gradStart: '#38bdf8',
    gradEnd: '#818cf8',
    bg: 'var(--accent-primary-bg)',
    text: 'var(--accent-primary)',
    glow: 'radial-gradient(circle, rgba(56, 189, 248, 0.55) 0%, transparent 70%)',
  },
  C: {
    stroke: 'var(--sev-medium)',
    gradStart: '#fbbf24',
    gradEnd: '#f59e0b',
    bg: 'var(--sev-medium-bg)',
    text: 'var(--sev-medium)',
    glow: 'radial-gradient(circle, rgba(251, 191, 36, 0.5) 0%, transparent 70%)',
  },
  D: {
    stroke: 'var(--sev-high)',
    gradStart: '#fb923c',
    gradEnd: '#ef4444',
    bg: 'var(--sev-high-bg)',
    text: 'var(--sev-high)',
    glow: 'radial-gradient(circle, rgba(251, 146, 60, 0.5) 0%, transparent 70%)',
  },
  F: {
    stroke: 'var(--sev-critical)',
    gradStart: '#fb7185',
    gradEnd: '#e11d48',
    bg: 'var(--sev-critical-bg)',
    text: 'var(--sev-critical)',
    glow: 'radial-gradient(circle, rgba(244, 63, 94, 0.55) 0%, transparent 70%)',
  },
};

const LIVE_STATUS_LABELS: Record<LiveCorsStatus, string> = {
  accessible: 'HTTP OK',
  'partial-cors': 'Partial CORS',
  'cors-blocked': 'CORS Blocked',
  'network-error': 'Unreachable',
};

const SEVERITY_ORDER: Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];

export const ScoreGauge: React.FC<ScoreGaugeProps> = ({
  report,
  isScanning = false,
  activeSeverity,
  onSelectSeverity,
}) => {
  const radius = 78;
  const circumference = 2 * Math.PI * radius;
  const clampedScore = Math.max(0, Math.min(100, report.score));
  const [displayScore, setDisplayScore] = useState<number>(clampedScore);
  const prevScoreRef = useRef<number>(clampedScore);

  useEffect(() => {
    const prefersReduced =
      typeof window !== 'undefined' &&
      window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
    if (prefersReduced) {
      prevScoreRef.current = clampedScore;
      setDisplayScore(clampedScore);
      return;
    }

    const startVal = prevScoreRef.current;
    const endVal = clampedScore;
    if (startVal === endVal) {
      setDisplayScore(endVal);
      return;
    }

    const duration = 520;
    const startTime = performance.now();
    let rafId = 0;

    const tick = (now: number) => {
      const elapsed = now - startTime;
      const progress = Math.min(1, elapsed / duration);
      const eased = 1 - Math.pow(1 - progress, 3);
      const nextVal = Math.round(startVal + (endVal - startVal) * eased);
      setDisplayScore(nextVal);

      if (progress < 1) {
        rafId = requestAnimationFrame(tick);
      } else {
        prevScoreRef.current = endVal;
      }
    };

    rafId = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(rafId);
  }, [clampedScore]);

  const strokeDashoffset = circumference - (clampedScore / 100) * circumference;
  const gradeStyle = GRADE_STYLES[report.grade];
  const gradientId = `gauge-grad-${report.grade}`;

  const moodInfo = getAuditMood(report);
  const liveAudit = report.liveAudit;
  const isUnverifiedLiveBlock = Boolean(liveAudit?.corsBlocked && report.filesScanned === 0);
  const isNetworkError = liveAudit?.corsStatus === 'network-error';
  const unverifiedLabel = isNetworkError ? 'UNREACHABLE' : 'CORS BLOCKED';

  return (
    <section className="glossy-squircle score-card" aria-label="Security Score Summary">
      <div className="score-card-header">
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
            {isScanning && <div className="gauge-scan-halo" aria-hidden="true" />}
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
            <div
              className="gauge-ambient-glow"
              style={{ background: gradeStyle.glow }}
              aria-hidden="true"
            />
            {isScanning && <div className="gauge-scan-halo" aria-hidden="true" />}
            <svg
              className="gauge-svg"
              viewBox="0 0 190 190"
              role="img"
              aria-label={`Score ${clampedScore} out of 100, Grade ${report.grade}`}
            >
              <defs>
                <linearGradient id={gradientId} x1="0%" y1="0%" x2="100%" y2="100%">
                  <stop offset="0%" stopColor={gradeStyle.gradStart} />
                  <stop offset="100%" stopColor={gradeStyle.gradEnd} />
                </linearGradient>
              </defs>
              <circle className="gauge-track" cx="95" cy="95" r={radius} />
              <circle
                className="gauge-progress"
                cx="95"
                cy="95"
                r={radius}
                stroke={`url(#${gradientId})`}
                strokeDasharray={circumference}
                strokeDashoffset={strokeDashoffset}
                style={{ filter: `drop-shadow(0 0 10px ${gradeStyle.gradStart})` }}
              />
            </svg>
            <div className="gauge-center">
              <span className="gauge-score" style={{ color: gradeStyle.text }}>
                {displayScore}
              </span>
              <span
                className="gauge-grade"
                style={{
                  background: gradeStyle.bg,
                  color: gradeStyle.text,
                  borderColor: gradeStyle.bg,
                }}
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

      <div className="score-widgets-stack">
        <MoodReactionBadge moodInfo={moodInfo} grade={report.grade} />
        <SafetyProgressBar moodInfo={moodInfo} />
      </div>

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

      <div className={`scan-meta ${liveAudit ? 'scan-meta--with-live' : ''}`}>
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
        {liveAudit && (
          <div>
            <div className="meta-item-label">
              <Globe size={11} style={{ verticalAlign: 'middle', marginRight: 3 }} />
              Live HTTP
            </div>
            <div
              className="meta-item-value mono"
              style={{
                color:
                  liveAudit.corsStatus === 'accessible'
                    ? 'var(--status-pass)'
                    : 'var(--status-unverified)',
                fontSize: '0.78rem',
              }}
            >
              {LIVE_STATUS_LABELS[liveAudit.corsStatus]}
            </div>
          </div>
        )}
      </div>
    </section>
  );
};
