import type { AuditMood } from '../config/spatial3dTypes';
import type { AuditReport } from '../types/audit';

export type { AuditMood } from '../config/spatial3dTypes';

export interface AuditMoodInfo {
  mood: AuditMood;
  isUnverified: boolean;
  label: string;
  summary: string;
  safetyPercent: number;
}

function clampPercent(value: number): number {
  if (!Number.isFinite(value)) return 0;
  return Math.max(0, Math.min(100, Math.round(value)));
}

export function getAuditMood(report: AuditReport | null): AuditMoodInfo {
  if (!report) {
    return {
      mood: 'good',
      isUnverified: false,
      label: 'Ready to Audit',
      summary: 'Paste code, upload a project, or enter a website URL to start an audit.',
      safetyPercent: 100,
    };
  }

  if (report.liveAudit?.corsBlocked && report.filesScanned === 0) {
    const isNetworkError = report.liveAudit.corsStatus === 'network-error';
    return {
      mood: 'bad',
      isUnverified: true,
      label: isNetworkError ? 'Unreachable — Unverified' : 'CORS Blocked — Unverified',
      summary: isNetworkError
        ? 'The website could not be reached from your browser, so its safety could not be verified.'
        : 'Browser CORS protections blocked direct inspection, so this website remains unverified.',
      safetyPercent: 0,
    };
  }

  const safetyPercent = clampPercent(report.score);

  if (report.score >= 80 && report.severityCounts.CRITICAL === 0) {
    const isTopScore = report.score >= 95;
    return {
      mood: 'good',
      isUnverified: false,
      label: isTopScore ? 'Safe & Sovereign' : 'Good & Safe',
      summary: isTopScore
        ? 'Looking safe! Everything is well protected.'
        : 'Looking good! Only minor improvements are recommended.',
      safetyPercent,
    };
  }

  if (report.score >= 50) {
    return {
      mood: 'middle',
      isUnverified: false,
      label: 'Needs Review',
      summary: 'A few weak spots need a quick fix.',
      safetyPercent,
    };
  }

  return {
    mood: 'bad',
    isUnverified: false,
    label: 'Critical Risk',
    summary: 'Serious risks found — fix these before going live.',
    safetyPercent,
  };
}
