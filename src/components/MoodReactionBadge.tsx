import React from 'react';
import { SPATIAL_3D_CONFIG } from '../config/spatial3dTypes';
import type { AuditReport } from '../types/audit';
import type { AuditMoodInfo } from '../utils/auditMood';

export interface MoodReactionBadgeProps {
  moodInfo: AuditMoodInfo;
  grade?: AuditReport['grade'];
}

export const MoodReactionBadge: React.FC<MoodReactionBadgeProps> = ({
  moodInfo,
  grade,
}) => {
  const moodCfg = SPATIAL_3D_CONFIG.moods[moodInfo.mood];
  const isUnverified = moodInfo.isUnverified;

  const borderColor = isUnverified
    ? 'rgba(245, 158, 11, 0.45)'
    : `${moodCfg.primaryHex}55`;
  const bgColor = isUnverified
    ? 'rgba(245, 158, 11, 0.14)'
    : moodCfg.badgeBg;
  const accentColor = isUnverified ? '#f59e0b' : moodCfg.primaryHex;
  const secondaryColor = isUnverified ? '#fbbf24' : moodCfg.accentHex;

  const stateKey = isUnverified ? 'unverified' : moodInfo.mood;

  return (
    <div
      className="mood-reaction-badge"
      data-mood-state={stateKey}
      role="status"
      aria-live="polite"
      style={{
        display: 'flex',
        alignItems: 'center',
        gap: '12px',
        padding: '12px 14px',
        borderRadius: '20px',
        background: `linear-gradient(135deg, ${bgColor}, var(--glass-bg, rgba(16, 18, 28, 0.56)))`,
        border: `1px solid ${borderColor}`,
        boxShadow: `0 10px 26px -12px ${accentColor}55, inset 0 1px 0 rgba(255, 255, 255, 0.18)`,
        width: '100%',
        transition: 'background 0.45s ease, border-color 0.45s ease, box-shadow 0.45s ease',
      }}
    >
      <style>{`
        @keyframes euMoodSmileyBounce {
          0%, 100% { transform: translateY(0) scale(1) rotate(0deg); }
          35% { transform: translateY(-3px) scale(1.08) rotate(-4deg); }
          65% { transform: translateY(0) scale(0.98) rotate(3deg); }
        }
        @keyframes euMoodThumbsPop {
          0%, 100% { transform: translateY(0) rotate(0deg) scale(1); }
          30% { transform: translateY(-4px) rotate(-14deg) scale(1.16); }
          60% { transform: translateY(-1px) rotate(6deg) scale(1.04); }
        }
        @keyframes euMoodEyeWink {
          0%, 42%, 52%, 100% { transform: scaleY(1); }
          47% { transform: scaleY(0.15); }
        }
        @keyframes euMoodAmberPulse {
          0%, 100% { transform: scale(1) rotate(0deg); filter: drop-shadow(0 0 6px rgba(245, 158, 11, 0.35)); }
          50% { transform: scale(1.06) rotate(-3deg); filter: drop-shadow(0 0 12px rgba(245, 158, 11, 0.65)); }
        }
        @keyframes euMoodAlertPulse {
          0%, 100% { transform: scale(1); filter: drop-shadow(0 0 6px rgba(244, 63, 94, 0.4)); }
          25% { transform: scale(1.07) rotate(-3deg); }
          50% { transform: scale(1.07) rotate(3deg); filter: drop-shadow(0 0 14px rgba(244, 63, 94, 0.72)); }
          75% { transform: scale(1.03) rotate(-2deg); }
        }
        @keyframes euMoodHaloSpin {
          0% { transform: scale(0.95); opacity: 0.55; }
          50% { transform: scale(1.12); opacity: 0.9; }
          100% { transform: scale(0.95); opacity: 0.55; }
        }
        .eu-mood-smiley {
          animation: euMoodSmileyBounce 2.8s cubic-bezier(0.34, 1.56, 0.64, 1) infinite;
          transform-origin: center;
        }
        .eu-mood-thumbs {
          animation: euMoodThumbsPop 2.4s cubic-bezier(0.34, 1.56, 0.64, 1) infinite;
          transform-origin: 40% 70%;
        }
        .eu-mood-wink-eye {
          animation: euMoodEyeWink 4.5s ease-in-out infinite;
          transform-origin: center;
          transform-box: fill-box;
        }
        .eu-mood-middle-icon {
          animation: euMoodAmberPulse 2.4s ease-in-out infinite;
          transform-origin: center;
        }
        .eu-mood-bad-icon {
          animation: euMoodAlertPulse 1.8s ease-in-out infinite;
          transform-origin: center;
        }
        .eu-mood-aura {
          animation: euMoodHaloSpin 3s ease-in-out infinite;
        }
        @media (prefers-reduced-motion: reduce) {
          .eu-mood-smiley,
          .eu-mood-thumbs,
          .eu-mood-wink-eye,
          .eu-mood-middle-icon,
          .eu-mood-bad-icon,
          .eu-mood-aura {
            animation: none !important;
          }
        }
      `}</style>

      {/* Visual Animated Reaction Cluster */}
      <div
        style={{
          position: 'relative',
          display: 'flex',
          alignItems: 'center',
          gap: '6px',
          flexShrink: 0,
          padding: '6px 8px',
          borderRadius: '16px',
          background: `radial-gradient(circle at 30% 30%, ${accentColor}30, ${secondaryColor}18)`,
          border: `1px solid ${accentColor}44`,
        }}
      >
        <span
          className="eu-mood-aura"
          aria-hidden="true"
          style={{
            position: 'absolute',
            inset: '-2px',
            borderRadius: '18px',
            boxShadow: `0 0 18px ${accentColor}44`,
            pointerEvents: 'none',
          }}
        />

        {isUnverified ? (
          <svg
            width="34"
            height="34"
            viewBox="0 0 36 36"
            fill="none"
            aria-label="Unverified CORS notice"
            className="eu-mood-middle-icon"
          >
            <defs>
              <linearGradient id="euUnverifiedGrad" x1="4" y1="4" x2="32" y2="32" gradientUnits="userSpaceOnUse">
                <stop offset="0%" stopColor="#fbbf24" />
                <stop offset="100%" stopColor="#f59e0b" />
              </linearGradient>
            </defs>
            <path
              d="M18 3.5L31 9.2V17.6C31 25.4 25.4 31.3 18 33.2C10.6 31.3 5 25.4 5 17.6V9.2L18 3.5Z"
              fill="url(#euUnverifiedGrad)"
              fillOpacity="0.22"
              stroke="url(#euUnverifiedGrad)"
              strokeWidth="2.2"
              strokeLinejoin="round"
            />
            <path d="M18 11.5V19.5" stroke="#fbbf24" strokeWidth="2.6" strokeLinecap="round" />
            <circle cx="18" cy="24.5" r="1.7" fill="#fbbf24" />
          </svg>
        ) : moodInfo.mood === 'good' ? (
          <>
            {/* Animated Smiling Face */}
            <svg
              width="34"
              height="34"
              viewBox="0 0 36 36"
              fill="none"
              aria-label="Smiling face"
              className="eu-mood-smiley"
            >
              <defs>
                <radialGradient id="euGoodFaceGrad" cx="35%" cy="30%" r="70%">
                  <stop offset="0%" stopColor="#6ee7b7" />
                  <stop offset="60%" stopColor="#10b981" />
                  <stop offset="100%" stopColor="#059669" />
                </radialGradient>
              </defs>
              <circle cx="18" cy="18" r="15" fill="url(#euGoodFaceGrad)" stroke="#a7f3d0" strokeWidth="1.4" />
              <ellipse cx="13" cy="10" rx="5" ry="2.2" fill="#ffffff" fillOpacity="0.28" transform="rotate(-18 13 10)" />
              <circle cx="12.5" cy="14.5" r="1.9" fill="#052e16" />
              <circle cx="23.5" cy="14.5" r="1.9" fill="#052e16" className="eu-mood-wink-eye" />
              <circle cx="10" cy="18.5" r="2" fill="#34d399" fillOpacity="0.55" />
              <circle cx="26" cy="18.5" r="2" fill="#34d399" fillOpacity="0.55" />
              <path
                d="M11.5 20.5C13 24.2 15.3 25.5 18 25.5C20.7 25.5 23 24.2 24.5 20.5"
                stroke="#052e16"
                strokeWidth="2.4"
                strokeLinecap="round"
              />
            </svg>

            {/* Animated Thumbs-Up */}
            <svg
              width="32"
              height="32"
              viewBox="0 0 36 36"
              fill="none"
              aria-label="Thumbs up"
              className="eu-mood-thumbs"
            >
              <defs>
                <linearGradient id="euThumbsGrad" x1="6" y1="6" x2="30" y2="30" gradientUnits="userSpaceOnUse">
                  <stop offset="0%" stopColor="#38bdf8" />
                  <stop offset="100%" stopColor="#10b981" />
                </linearGradient>
              </defs>
              <rect
                x="5"
                y="17"
                width="6.5"
                height="13"
                rx="2.5"
                fill="url(#euThumbsGrad)"
                stroke="#bae6fd"
                strokeWidth="1.2"
              />
              <path
                d="M13.5 16.8L17.4 7.5C18.1 5.9 20.4 6 21 7.6C21.4 8.7 21.1 10.6 20.4 13.5H27.2C29.4 13.5 31 15.4 30.6 17.6L29.1 26.8C28.8 28.7 27.1 30 25.2 30H14.5C13.4 30 12.5 29.1 12.5 28V18.8C12.5 18.1 12.9 17.4 13.5 16.8Z"
                fill="url(#euThumbsGrad)"
                stroke="#e0f2fe"
                strokeWidth="1.2"
                strokeLinejoin="round"
              />
            </svg>
          </>
        ) : moodInfo.mood === 'middle' ? (
          <svg
            width="36"
            height="36"
            viewBox="0 0 36 36"
            fill="none"
            aria-label="Caution thinking face"
            className="eu-mood-middle-icon"
          >
            <defs>
              <radialGradient id="euMidFaceGrad" cx="35%" cy="30%" r="70%">
                <stop offset="0%" stopColor="#fde68a" />
                <stop offset="60%" stopColor="#f59e0b" />
                <stop offset="100%" stopColor="#d97706" />
              </radialGradient>
            </defs>
            <circle cx="18" cy="18" r="15" fill="url(#euMidFaceGrad)" stroke="#fef3c7" strokeWidth="1.4" />
            <ellipse cx="13" cy="10" rx="5" ry="2.2" fill="#ffffff" fillOpacity="0.26" transform="rotate(-18 13 10)" />
            <path d="M10.5 12.2L15 13.3" stroke="#451a03" strokeWidth="1.8" strokeLinecap="round" />
            <path d="M21 13.3L25.5 11.6" stroke="#451a03" strokeWidth="1.8" strokeLinecap="round" />
            <circle cx="12.8" cy="15.8" r="1.8" fill="#451a03" />
            <circle cx="23.2" cy="15.8" r="1.8" fill="#451a03" />
            <path d="M12.5 23.2C14.8 22.1 20.5 22.2 23.5 23.4" stroke="#451a03" strokeWidth="2.3" strokeLinecap="round" />
          </svg>
        ) : (
          <svg
            width="36"
            height="36"
            viewBox="0 0 36 36"
            fill="none"
            aria-label="Critical alert face"
            className="eu-mood-bad-icon"
          >
            <defs>
              <radialGradient id="euBadFaceGrad" cx="35%" cy="30%" r="70%">
                <stop offset="0%" stopColor="#fda4af" />
                <stop offset="60%" stopColor="#f43f5e" />
                <stop offset="100%" stopColor="#be123c" />
              </radialGradient>
            </defs>
            <circle cx="18" cy="18" r="15" fill="url(#euBadFaceGrad)" stroke="#fecdd3" strokeWidth="1.4" />
            <ellipse cx="13" cy="10" rx="5" ry="2.2" fill="#ffffff" fillOpacity="0.24" transform="rotate(-18 13 10)" />
            <path d="M10.5 13L15.2 15.2" stroke="#4c0519" strokeWidth="2" strokeLinecap="round" />
            <path d="M25.5 13L20.8 15.2" stroke="#4c0519" strokeWidth="2" strokeLinecap="round" />
            <circle cx="12.8" cy="16.8" r="1.8" fill="#4c0519" />
            <circle cx="23.2" cy="16.8" r="1.8" fill="#4c0519" />
            <path
              d="M12 24.5C13.8 21.8 22.2 21.8 24 24.5"
              stroke="#4c0519"
              strokeWidth="2.3"
              strokeLinecap="round"
            />
          </svg>
        )}
      </div>

      {/* Status Label & Plain Summary */}
      <div style={{ minWidth: 0, flex: 1 }}>
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            flexWrap: 'wrap',
            gap: '6px',
          }}
        >
          <span
            style={{
              fontSize: '0.88rem',
              fontWeight: 800,
              letterSpacing: '-0.01em',
              color: 'var(--text-primary, #f8fafc)',
            }}
          >
            {moodInfo.label}
          </span>
          {isUnverified ? (
            <span
              style={{
                fontSize: '0.68rem',
                fontWeight: 800,
                letterSpacing: '0.06em',
                textTransform: 'uppercase',
                padding: '2px 8px',
                borderRadius: '9999px',
                background: 'rgba(245, 158, 11, 0.2)',
                color: '#f59e0b',
                border: '1px solid rgba(245, 158, 11, 0.4)',
              }}
            >
              UNVERIFIED
            </span>
          ) : (
            grade && (
              <span
                style={{
                  fontSize: '0.7rem',
                  fontWeight: 800,
                  padding: '2px 8px',
                  borderRadius: '9999px',
                  background: `${accentColor}24`,
                  color: accentColor,
                  border: `1px solid ${accentColor}48`,
                }}
              >
                Grade {grade}
              </span>
            )
          )}
        </div>
        <p
          style={{
            margin: '3px 0 0',
            fontSize: '0.78rem',
            lineHeight: 1.4,
            color: 'var(--text-secondary, #cbd5e1)',
          }}
        >
          {moodInfo.summary}
        </p>
      </div>
    </div>
  );
};

export default MoodReactionBadge;
