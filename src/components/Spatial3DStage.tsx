import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as THREE from 'three';
import {
  SPATIAL_3D_CONFIG,
  type MoodKey,
  type SpatialMoodConfig,
} from '../config/spatial3dTypes';
import type { AuditReport } from '../types/audit';
import { getAuditMood } from '../utils/auditMood';

export interface Spatial3DStageProps {
  report: AuditReport | null;
  theme: 'dark' | 'light';
  isScanning?: boolean;
}

function isWebGLAvailable(): boolean {
  if (typeof window === 'undefined' || typeof document === 'undefined') {
    return false;
  }
  if (typeof window.WebGLRenderingContext === 'undefined') {
    return false;
  }
  try {
    const testCanvas = document.createElement('canvas');
    const gl =
      testCanvas.getContext('webgl2') ||
      testCanvas.getContext('webgl') ||
      testCanvas.getContext('experimental-webgl');
    return Boolean(gl);
  } catch {
    return false;
  }
}

function prefersReducedMotion(): boolean {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
    return false;
  }
  try {
    return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  } catch {
    return false;
  }
}

interface LiveEngineState {
  moodConfig: SpatialMoodConfig;
  isScanning: boolean;
  reducedMotion: boolean;
  pointerNorm: { x: number; y: number };
  smoothPointer: { x: number; y: number };
}

export const Spatial3DStage: React.FC<Spatial3DStageProps> = ({
  report,
  theme,
  isScanning = false,
}) => {
  const stageRef = useRef<HTMLDivElement | null>(null);
  const canvasHostRef = useRef<HTMLDivElement | null>(null);
  const boardRef = useRef<HTMLDivElement | null>(null);
  const renderOnceRef = useRef<(() => void) | null>(null);

  const [webglReady, setWebglReady] = useState<boolean>(false);
  const [reducedMotion, setReducedMotion] = useState<boolean>(() =>
    prefersReducedMotion(),
  );

  const moodInfo = useMemo(() => getAuditMood(report), [report]);
  const moodKey: MoodKey = report ? moodInfo.mood : 'idle';
  const moodConfig = SPATIAL_3D_CONFIG.moods[moodKey];
  const bokehCfg = SPATIAL_3D_CONFIG.telemetry.bokehParams;
  const backdropGradient = SPATIAL_3D_CONFIG.ambientBackdrops[theme];

  const liveRef = useRef<LiveEngineState>({
    moodConfig,
    isScanning,
    reducedMotion,
    pointerNorm: { x: 0, y: 0 },
    smoothPointer: { x: 0, y: 0 },
  });

  useEffect(() => {
    liveRef.current.moodConfig = moodConfig;
    liveRef.current.isScanning = isScanning;
    liveRef.current.reducedMotion = reducedMotion;
    renderOnceRef.current?.();
  }, [moodConfig, isScanning, reducedMotion]);

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
      return;
    }
    const mq = window.matchMedia('(prefers-reduced-motion: reduce)');
    const onChange = () => setReducedMotion(mq.matches);
    onChange();
    if (typeof mq.addEventListener === 'function') {
      mq.addEventListener('change', onChange);
      return () => mq.removeEventListener('change', onChange);
    }
    return undefined;
  }, []);

  useEffect(() => {
    const stageEl = stageRef.current;
    if (!stageEl) return;

    const updatePointer = (clientX: number, clientY: number) => {
      const rect = stageEl.getBoundingClientRect();
      if (rect.width <= 0 || rect.height <= 0) return;
      liveRef.current.pointerNorm.x = ((clientX - rect.left) / rect.width) * 2 - 1;
      liveRef.current.pointerNorm.y = -(((clientY - rect.top) / rect.height) * 2 - 1);
    };

    const onMouseMove = (e: MouseEvent) => updatePointer(e.clientX, e.clientY);
    const onMouseLeave = () => {
      liveRef.current.pointerNorm.x = 0;
      liveRef.current.pointerNorm.y = 0;
    };
    const onTouchMove = (e: TouchEvent) => {
      if (e.touches[0]) {
        updatePointer(e.touches[0].clientX, e.touches[0].clientY);
      }
    };

    stageEl.addEventListener('mousemove', onMouseMove);
    stageEl.addEventListener('mouseleave', onMouseLeave);
    stageEl.addEventListener('touchmove', onTouchMove, { passive: true });

    return () => {
      stageEl.removeEventListener('mousemove', onMouseMove);
      stageEl.removeEventListener('mouseleave', onMouseLeave);
      stageEl.removeEventListener('touchmove', onTouchMove);
    };
  }, []);

  // Telemetry board 3D perspective smooth LERP
  useEffect(() => {
    let rafId = 0;
    const boardPointer = { x: 0, y: 0 };

    const updateBoard = () => {
      const board = boardRef.current;
      if (board) {
        if (liveRef.current.reducedMotion) {
          board.style.transform = `rotateY(${bokehCfg.baseRotateY}deg) rotateX(${bokehCfg.baseRotateX}deg)`;
        } else {
          const damp = SPATIAL_3D_CONFIG.camera.damping;
          boardPointer.x += (liveRef.current.pointerNorm.x - boardPointer.x) * damp;
          boardPointer.y += (liveRef.current.pointerNorm.y - boardPointer.y) * damp;
          const ry = bokehCfg.baseRotateY + boardPointer.x * bokehCfg.tiltScaleY;
          const rx = bokehCfg.baseRotateX + boardPointer.y * bokehCfg.tiltScaleX;
          board.style.transform = `rotateY(${ry.toFixed(2)}deg) rotateX(${rx.toFixed(2)}deg)`;
        }
      }
      if (!liveRef.current.reducedMotion) {
        rafId = requestAnimationFrame(updateBoard);
      }
    };

    updateBoard();
    return () => {
      if (rafId) cancelAnimationFrame(rafId);
    };
  }, [bokehCfg, reducedMotion]);

  // Three.js Bokeh Telemetry Engine
  useEffect(() => {
    const container = canvasHostRef.current;
    if (!container || !isWebGLAvailable()) {
      setWebglReady(false);
      return;
    }

    let renderer: THREE.WebGLRenderer | null = null;
    try {
      renderer = new THREE.WebGLRenderer({
        antialias: true,
        alpha: true,
        powerPreference: 'high-performance',
      });
    } catch {
      setWebglReady(false);
      return;
    }

    const camCfg = SPATIAL_3D_CONFIG.camera;
    const lightCfg = SPATIAL_3D_CONFIG.lighting;
    const initialW = Math.max(container.clientWidth || 800, 1);
    const initialH = Math.max(container.clientHeight || 300, 1);

    renderer.setSize(initialW, initialH);
    renderer.setPixelRatio(
      Math.min(typeof window !== 'undefined' ? window.devicePixelRatio || 1 : 1, 2),
    );
    renderer.toneMapping = THREE.ACESFilmicToneMapping;
    renderer.toneMappingExposure = camCfg.toneMappingExposure;

    container.appendChild(renderer.domElement);
    setWebglReady(true);

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(
      camCfg.fov,
      initialW / initialH,
      camCfg.near,
      camCfg.far,
    );
    camera.position.set(...camCfg.position);

    scene.add(new THREE.AmbientLight(lightCfg.ambientColor, lightCfg.ambientIntensity));
    const keyLight = new THREE.DirectionalLight(
      lightCfg.keyLight.color,
      lightCfg.keyLight.intensity,
    );
    keyLight.position.set(...lightCfg.keyLight.position);
    scene.add(keyLight);

    lightCfg.rimLights.forEach((rl) => {
      const pointLight = new THREE.PointLight(rl.color, rl.intensity, rl.distance);
      pointLight.position.set(...rl.position);
      scene.add(pointLight);
    });

    const telemetryGroup = new THREE.Group();
    const bCount = bokehCfg.particleCount;
    const bGeo = new THREE.BufferGeometry();
    const bPos = new Float32Array(bCount * 3);
    const bCol = new Float32Array(bCount * 3);
    const palette = bokehCfg.palette.map((hex) => new THREE.Color(hex));

    for (let i = 0; i < bCount; i++) {
      const rx = Math.sin(i * 12.9898) * 0.5;
      const ry = Math.cos(i * 78.233) * 0.5;
      const rz = Math.sin(i * 45.164) * 0.5;
      bPos[i * 3] = rx * bokehCfg.spread[0];
      bPos[i * 3 + 1] = ry * bokehCfg.spread[1];
      bPos[i * 3 + 2] = rz * bokehCfg.spread[2] + bokehCfg.zOffset;

      const c = palette[i % palette.length];
      bCol[i * 3] = c.r;
      bCol[i * 3 + 1] = c.g;
      bCol[i * 3 + 2] = c.b;
    }

    bGeo.setAttribute('position', new THREE.BufferAttribute(bPos, 3));
    bGeo.setAttribute('color', new THREE.BufferAttribute(bCol, 3));
    const bokehParticles = new THREE.Points(
      bGeo,
      new THREE.PointsMaterial({
        size: bokehCfg.particleSize,
        vertexColors: true,
        transparent: true,
        opacity: bokehCfg.particleOpacity,
      }),
    );
    telemetryGroup.add(bokehParticles);

    const satellites = bokehCfg.satellites.map((satCfg) => {
      const sat = new THREE.Mesh(
        new THREE.SphereGeometry(satCfg.radius, 24, 24),
        new THREE.MeshBasicMaterial({ color: satCfg.color }),
      );
      sat.position.set(...satCfg.position);
      telemetryGroup.add(sat);
      return { mesh: sat, baseY: satCfg.position[1] };
    });
    scene.add(telemetryGroup);

    let simTime = 0;
    let lastNow = performance.now();
    let rafId = 0;
    let disposed = false;

    const renderFrame = (advanceTime: boolean) => {
      if (disposed || !renderer) return;
      const now = performance.now();
      const dt = Math.min(0.05, Math.max(0, (now - lastNow) * 0.001));
      lastNow = now;

      const state = liveRef.current;
      const scanBoost = state.isScanning ? 1.45 : 1.0;
      if (advanceTime && !state.reducedMotion) {
        simTime += dt * state.moodConfig.motionMultiplier * scanBoost;
      }

      if (state.reducedMotion) {
        state.smoothPointer.x = 0;
        state.smoothPointer.y = 0;
      } else {
        state.smoothPointer.x +=
          (state.pointerNorm.x - state.smoothPointer.x) * camCfg.damping;
        state.smoothPointer.y +=
          (state.pointerNorm.y - state.smoothPointer.y) * camCfg.damping;
      }

      camera.position.x = state.smoothPointer.x * camCfg.parallaxScale.x;
      camera.position.y = state.smoothPointer.y * camCfg.parallaxScale.y;
      camera.lookAt(0, 0, 0);

      bokehParticles.rotation.y = simTime * 0.06 + state.smoothPointer.x * 0.15;
      bokehParticles.rotation.x = state.smoothPointer.y * 0.1;
      satellites.forEach((sat, idx) => {
        sat.mesh.position.y = sat.baseY + Math.sin(simTime * 1.6 + idx * 2.0) * 0.22;
      });

      renderer.render(scene, camera);
    };

    renderOnceRef.current = () => renderFrame(false);

    const tick = () => {
      if (disposed) return;
      renderFrame(true);
      if (!liveRef.current.reducedMotion) {
        rafId = requestAnimationFrame(tick);
      }
    };

    renderFrame(false);
    if (!liveRef.current.reducedMotion) {
      rafId = requestAnimationFrame(tick);
    }

    const handleResize = () => {
      if (disposed || !renderer || !container) return;
      const w = Math.max(container.clientWidth || 1, 1);
      const h = Math.max(container.clientHeight || 1, 1);
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      renderer.setSize(w, h);
      renderFrame(false);
    };

    window.addEventListener('resize', handleResize);
    let resizeObserver: ResizeObserver | null = null;
    if (typeof ResizeObserver === 'function') {
      resizeObserver = new ResizeObserver(handleResize);
      resizeObserver.observe(container);
    }

    return () => {
      disposed = true;
      renderOnceRef.current = null;
      if (rafId) cancelAnimationFrame(rafId);
      window.removeEventListener('resize', handleResize);
      if (resizeObserver) resizeObserver.disconnect();

      scene.traverse((obj) => {
        const meshLike = obj as THREE.Mesh;
        if (meshLike.geometry && typeof meshLike.geometry.dispose === 'function') {
          meshLike.geometry.dispose();
        }
        const mat = meshLike.material;
        if (Array.isArray(mat)) {
          mat.forEach((m) => m.dispose());
        } else if (mat && typeof mat.dispose === 'function') {
          mat.dispose();
        }
      });

      if (renderer) {
        renderer.dispose();
        if (renderer.domElement.parentNode) {
          renderer.domElement.parentNode.removeChild(renderer.domElement);
        }
      }
    };
  }, [bokehCfg, reducedMotion]);

  const isLight = theme === 'light';
  const statusDotColor = moodInfo.isUnverified ? '#f59e0b' : moodConfig.primaryHex;
  const statusPillText = isScanning
    ? 'Auditing Target…'
    : !report
      ? 'Ready to Audit'
      : moodInfo.isUnverified
        ? moodInfo.label
        : `${moodInfo.label} • ${report.score}/100`;

  const boardSurfaceBg = isLight
    ? 'rgba(255, 255, 255, 0.94)'
    : 'rgba(15, 23, 42, 0.82)';
  const boardSubCardBg = isLight
    ? 'rgba(248, 250, 252, 0.96)'
    : 'rgba(2, 6, 23, 0.72)';
  const boardBorder = isLight
    ? 'rgba(15, 23, 42, 0.1)'
    : 'rgba(255, 255, 255, 0.12)';

  const liveSiteTitle = report?.liveAudit?.siteContext?.pageTitle;
  const scopeDisplay = liveSiteTitle || (report ? report.sourceLabel : 'Awaiting input');
  const scopeSub = report
    ? report.liveAudit?.siteContext
      ? `${report.liveAudit.siteContext.protocol} · ${report.filesScanned} files · ${report.totalLinesScanned} lines`
      : `${report.filesScanned} files · ${report.totalLinesScanned} lines`
    : 'Live URL, GitHub, ZIP, or Code';

  return (
    <section
      ref={stageRef}
      aria-label="Interactive 3D Spatial Telemetry Stage"
      data-webgl-active={webglReady ? 'true' : 'false'}
      style={{
        position: 'relative',
        minHeight: '280px',
        borderRadius: '28px',
        overflow: 'hidden',
        border: '1px solid var(--glass-border)',
        boxShadow: 'var(--glass-shadow)',
        display: 'flex',
        flexDirection: 'column',
        justifyContent: 'space-between',
        background: backdropGradient,
        transition: 'background 0.6s var(--ease-apple)',
        userSelect: 'none',
      }}
    >
      {/* WebGL Canvas Host */}
      <div
        ref={canvasHostRef}
        aria-hidden="true"
        style={{
          position: 'absolute',
          inset: 0,
          zIndex: 1,
          pointerEvents: 'none',
        }}
      />

      {/* Graceful SVG fallback when WebGL is unavailable */}
      {!webglReady && (
        <div
          data-testid="spatial-fallback-backdrop"
          aria-hidden="true"
          style={{
            position: 'absolute',
            inset: 0,
            zIndex: 1,
            pointerEvents: 'none',
            overflow: 'hidden',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
          }}
        >
          <svg
            width="100%"
            height="100%"
            viewBox="0 0 800 320"
            preserveAspectRatio="xMidYMid slice"
            style={{ opacity: isLight ? 0.35 : 0.65 }}
          >
            <defs>
              <radialGradient id="euTelemetryOrbA" cx="50%" cy="50%" r="50%">
                <stop offset="0%" stopColor={moodConfig.primaryHex} stopOpacity="0.45" />
                <stop offset="100%" stopColor={moodConfig.primaryHex} stopOpacity="0" />
              </radialGradient>
              <radialGradient id="euTelemetryOrbB" cx="50%" cy="50%" r="50%">
                <stop offset="0%" stopColor={moodConfig.accentHex} stopOpacity="0.35" />
                <stop offset="100%" stopColor={moodConfig.accentHex} stopOpacity="0" />
              </radialGradient>
            </defs>
            <circle cx="170" cy="100" r="105" fill="url(#euTelemetryOrbA)" />
            <circle cx="640" cy="215" r="120" fill="url(#euTelemetryOrbB)" />
          </svg>
        </div>
      )}

      {/* Top Status Pill */}
      <div
        style={{
          position: 'relative',
          zIndex: 10,
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: '10px',
          padding: '16px 20px 6px',
        }}
      >
        <div
          style={{
            display: 'inline-flex',
            alignItems: 'center',
            gap: '8px',
            padding: '6px 14px',
            borderRadius: '9999px',
            background: 'var(--glass-bg-strong)',
            border: '1px solid var(--glass-border)',
            backdropFilter: 'blur(18px)',
            WebkitBackdropFilter: 'blur(18px)',
            color: 'var(--text-primary)',
            fontSize: '0.76rem',
            fontWeight: 700,
          }}
        >
          <span
            aria-hidden="true"
            style={{
              width: '9px',
              height: '9px',
              borderRadius: '9999px',
              backgroundColor: statusDotColor,
              boxShadow: `0 0 10px ${statusDotColor}`,
              flexShrink: 0,
            }}
          />
          <span>{statusPillText}</span>
        </div>
      </div>

      {/* Center Spatial Telemetry Perspective Board */}
      <div
        style={{
          position: 'relative',
          zIndex: 10,
          flex: 1,
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          padding: '10px 20px 22px',
        }}
      >
        <div
          style={{
            width: '100%',
            maxWidth: '820px',
            perspective: `${bokehCfg.perspective}px`,
            transformStyle: 'preserve-3d',
          }}
        >
          <div
            ref={boardRef}
            style={{
              transform: `rotateY(${bokehCfg.baseRotateY}deg) rotateX(${bokehCfg.baseRotateX}deg)`,
              transformStyle: 'preserve-3d',
              transition: 'transform 0.28s var(--ease-apple)',
              borderRadius: '24px',
              background: boardSurfaceBg,
              border: `1px solid ${boardBorder}`,
              backdropFilter: 'blur(24px) saturate(180%)',
              WebkitBackdropFilter: 'blur(24px) saturate(180%)',
              boxShadow: isLight
                ? '0 22px 50px -16px rgba(15, 23, 42, 0.14)'
                : '0 28px 65px -20px rgba(0, 0, 0, 0.65)',
              padding: '16px 18px',
              color: 'var(--text-primary)',
            }}
          >
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: '10px',
                paddingBottom: '10px',
                marginBottom: '12px',
                borderBottom: `1px solid ${boardBorder}`,
                fontSize: '0.78rem',
              }}
            >
              <span style={{ fontWeight: 700, color: 'var(--text-primary)' }}>
                Spatial Audit Telemetry
              </span>
              <span
                style={{
                  fontSize: '0.7rem',
                  fontWeight: 800,
                  padding: '3px 10px',
                  borderRadius: '9999px',
                  background: moodInfo.isUnverified
                    ? 'rgba(245, 158, 11, 0.18)'
                    : moodConfig.badgeBg,
                  color: moodInfo.isUnverified ? '#b45309' : moodConfig.badgeText,
                }}
              >
                {report
                  ? moodInfo.isUnverified
                    ? 'UNVERIFIED'
                    : `SCORE ${report.score}% · GRADE ${report.grade}`
                  : 'READY'}
              </span>
            </div>

            <div
              style={{
                display: 'grid',
                gridTemplateColumns: 'repeat(auto-fit, minmax(170px, 1fr))',
                gap: '10px',
                transformStyle: 'preserve-3d',
              }}
            >
              <div
                style={{
                  transform: `translateZ(${bokehCfg.floatZ}px)`,
                  borderRadius: '18px',
                  background: boardSubCardBg,
                  border: `1px solid ${boardBorder}`,
                  padding: '12px 14px',
                  boxShadow: isLight
                    ? '0 8px 20px -10px rgba(15, 23, 42, 0.1)'
                    : '0 14px 30px -12px rgba(0, 0, 0, 0.3)',
                }}
              >
                <div
                  style={{
                    fontSize: '0.68rem',
                    textTransform: 'uppercase',
                    letterSpacing: '0.06em',
                    color: 'var(--text-muted)',
                    fontWeight: 700,
                  }}
                >
                  Safety Posture
                </div>
                <div
                  style={{
                    fontSize: '1.4rem',
                    fontWeight: 800,
                    marginTop: '4px',
                    color: statusDotColor,
                    fontVariantNumeric: 'tabular-nums',
                  }}
                >
                  {report
                    ? moodInfo.isUnverified
                      ? 'UNVERIFIED'
                      : `${moodInfo.safetyPercent}%`
                    : '100%'}
                </div>
                <div
                  style={{
                    fontSize: '0.74rem',
                    color: 'var(--text-secondary)',
                    marginTop: '2px',
                  }}
                >
                  {moodInfo.label}
                </div>
              </div>

              <div
                style={{
                  transform: `translateZ(${Math.round(bokehCfg.floatZ * 0.75)}px)`,
                  borderRadius: '18px',
                  background: boardSubCardBg,
                  border: `1px solid ${boardBorder}`,
                  padding: '12px 14px',
                  boxShadow: isLight
                    ? '0 8px 20px -10px rgba(15, 23, 42, 0.1)'
                    : '0 14px 30px -12px rgba(0, 0, 0, 0.3)',
                }}
              >
                <div
                  style={{
                    fontSize: '0.68rem',
                    textTransform: 'uppercase',
                    letterSpacing: '0.06em',
                    color: 'var(--text-muted)',
                    fontWeight: 700,
                  }}
                >
                  Findings
                </div>
                <div
                  style={{
                    fontSize: '1.4rem',
                    fontWeight: 800,
                    marginTop: '4px',
                    color: 'var(--text-primary)',
                    fontVariantNumeric: 'tabular-nums',
                  }}
                >
                  {report ? report.findings.length : 0}
                </div>
                <div
                  style={{
                    fontSize: '0.74rem',
                    color: 'var(--text-secondary)',
                    marginTop: '2px',
                  }}
                >
                  {report
                    ? `${report.severityCounts.CRITICAL} Critical · ${report.severityCounts.HIGH} High`
                    : 'No scan run yet'}
                </div>
              </div>

              <div
                style={{
                  transform: `translateZ(${bokehCfg.floatZ}px)`,
                  borderRadius: '18px',
                  background: boardSubCardBg,
                  border: `1px solid ${boardBorder}`,
                  padding: '12px 14px',
                  boxShadow: isLight
                    ? '0 8px 20px -10px rgba(15, 23, 42, 0.1)'
                    : '0 14px 30px -12px rgba(0, 0, 0, 0.3)',
                }}
              >
                <div
                  style={{
                    fontSize: '0.68rem',
                    textTransform: 'uppercase',
                    letterSpacing: '0.06em',
                    color: 'var(--text-muted)',
                    fontWeight: 700,
                  }}
                >
                  Inspected Scope
                </div>
                <div
                  style={{
                    fontSize: '0.88rem',
                    fontWeight: 700,
                    marginTop: '6px',
                    color: 'var(--text-primary)',
                    whiteSpace: 'nowrap',
                    overflow: 'hidden',
                    textOverflow: 'ellipsis',
                  }}
                  title={scopeDisplay}
                >
                  {scopeDisplay}
                </div>
                <div
                  style={{
                    fontSize: '0.74rem',
                    color: 'var(--text-secondary)',
                    marginTop: '4px',
                  }}
                >
                  {scopeSub}
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
};

export default Spatial3DStage;
