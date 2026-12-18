import React from 'react';
import { SPATIAL_3D_CONFIG } from '../config/spatial3dTypes';
import type { AuditMoodInfo } from '../utils/auditMood';

export interface SafetyProgressBarProps {
  moodInfo: AuditMoodInfo;
}

export const SafetyProgressBar: React.FC<SafetyProgressBarProps> = ({
  moodInfo,
}) => {
  const isUnverified = moodInfo.isUnverified;
  const moodCfg = SPATIAL_3D_CONFIG.moods[moodInfo.mood];
  const clampedPercent = Math.max(0, Math.min(100, Math.round(moodInfo.safetyPercent)));

  const isUnreachable =
    isUnverified && moodInfo.label.toLowerCase().includes('unreachable');
  const labelText = isUnverified
    ? isUnreachable
      ? 'Safety: UNVERIFIED (Unreachable)'
      : 'Safety: UNVERIFIED (CORS Blocked)'
    : `Website Safety: ${clampedPercent}%`;

  const fillGradient = isUnverified
    ? 'repeating-linear-gradient(135deg, rgba(245, 158, 11, 0.35) 0px, rgba(245, 158, 11, 0.35) 10px, rgba(245, 158, 11, 0.14) 10px, rgba(245, 158, 11, 0.14) 20px)'
    : moodCfg.progressGradient;

  const badgeTextColor = isUnverified ? '#f59e0b' : moodCfg.badgeText;

  return (
    <div
      className="safety-progress-wrapper"
      style={{
        width: '100%',
        display: 'flex',
        flexDirection: 'column',
        gap: '7px',
        padding: '10px 12px',
        borderRadius: '18px',
        background: 'var(--glass-bg, rgba(16, 18, 28, 0.56))',
        border: '1px solid var(--glass-border, rgba(255, 255, 255, 0.14))',
      }}
    >
      <style>{`
        @keyframes euSafetyShimmer {
          0% { transform: translateX(-120%); }
          100% { transform: translateX(220%); }
        }
        .eu-safety-shimmer {
          animation: euSafetyShimmer 2.6s ease-in-out infinite;
        }
        @media (prefers-reduced-motion: reduce) {
          .eu-safety-shimmer {
            animation: none !important;
            opacity: 0 !important;
          }
          .eu-safety-fill {
            transition: none !important;
          }
        }
      `}</style>

      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: '8px',
          fontSize: '0.78rem',
          fontWeight: 700,
        }}
      >
        <span style={{ color: 'var(--text-primary, #f8fafc)' }}>{labelText}</span>
        <span
          style={{
            fontSize: '0.7rem',
            fontWeight: 800,
            padding: '2px 8px',
            borderRadius: '9999px',
            background: isUnverified ? 'rgba(245, 158, 11, 0.16)' : moodCfg.badgeBg,
            color: badgeTextColor,
            fontVariantNumeric: 'tabular-nums',
          }}
        >
          {isUnverified ? 'UNVERIFIED' : `${clampedPercent}%`}
        </span>
      </div>

      <div
        role="progressbar"
        aria-label={labelText}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={isUnverified ? 0 : clampedPercent}
        aria-valuetext={labelText}
        style={{
          position: 'relative',
          width: '100%',
          height: '12px',
          borderRadius: '9999px',
          overflow: 'hidden',
          background: 'rgba(148, 163, 184, 0.18)',
          border: isUnverified
            ? '1px dashed rgba(245, 158, 11, 0.5)'
            : '1px solid var(--glass-border, rgba(255, 255, 255, 0.14))',
          boxShadow: 'inset 0 1px 3px rgba(0, 0, 0, 0.25)',
        }}
      >
        <div
          className="eu-safety-fill"
          style={{
            position: 'relative',
            height: '100%',
            width: isUnverified ? '100%' : `${clampedPercent}%`,
            borderRadius: '9999px',
            background: fillGradient,
            transition:
              'width 0.7s var(--ease-spring, cubic-bezier(0.34, 1.56, 0.64, 1)), background 0.45s ease',
            boxShadow: isUnverified
              ? 'none'
              : `0 0 14px ${moodCfg.primaryHex}88, inset 0 1px 0 rgba(255, 255, 255, 0.45)`,
            overflow: 'hidden',
          }}
        >
          {!isUnverified && clampedPercent > 0 && (
            <span
              className="eu-safety-shimmer"
              aria-hidden="true"
              style={{
                position: 'absolute',
                inset: 0,
                width: '45%',
                background:
                  'linear-gradient(90deg, transparent, rgba(255, 255, 255, 0.42), transparent)',
                pointerEvents: 'none',
              }}
            />
          )}
        </div>
      </div>
    </div>
  );
};

export default SafetyProgressBar;
