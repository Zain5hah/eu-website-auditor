import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as THREE from 'three';
import {
  SPATIAL_3D_CONFIG,
  type MoodKey,
  type SceneId,
  type SpatialMoodConfig,
} from '../config/spatial3dTypes';
import type { AuditReport } from '../types/audit';
import { getAuditMood } from '../utils/auditMood';

export interface Spatial3DStageProps {
  activeSceneId: SceneId;
  onSelectScene: (sceneId: SceneId) => void;
  report: AuditReport | null;
  theme: 'dark' | 'light';
  isScanning?: boolean;
}

const SCENE_ORDER: SceneId[] = ['01', '02', '03', '04'];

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

function createStripedCanvasTexture(
  primaryHex: string,
  stripeHex: string,
  repeat: [number, number] = [3, 2],
): THREE.CanvasTexture | null {
  if (typeof document === 'undefined') return null;
  const canvas = document.createElement('canvas');
  canvas.width = 512;
  canvas.height = 512;
  const ctx = canvas.getContext('2d');
  if (!ctx) return null;

  ctx.fillStyle = primaryHex;
  ctx.fillRect(0, 0, 512, 512);
  ctx.fillStyle = stripeHex;
  for (let i = 0; i < 512; i += 44) {
    ctx.fillRect(0, i, 512, 13);
  }

  const tex = new THREE.CanvasTexture(canvas);
  tex.wrapS = THREE.RepeatWrapping;
  tex.wrapT = THREE.RepeatWrapping;
  tex.repeat.set(repeat[0], repeat[1]);
  tex.colorSpace = THREE.SRGBColorSpace;
  return tex;
}

const FLUID_VERTEX_SHADER = `
  uniform float uTime;
  uniform float uWaveSpeed;
  uniform float uWaveAmplitude;
  varying vec3 vNormal;
  varying vec3 vPos;
  varying float vDisp;
  void main() {
    vec3 p = position;
    float t = uTime * uWaveSpeed;
    float wave1 = sin(p.x * 2.4 + t) * cos(p.y * 2.3 + t * 0.82) * sin(p.z * 2.2 - t * 0.64);
    float wave2 = sin((p.x + p.y) * 3.2 - t * 1.18) * 0.16;
    float disp = wave1 * uWaveAmplitude + wave2;
    vDisp = disp;
    vec3 newPos = position + normal * disp;
    vPos = newPos;
    vNormal = normalize(normalMatrix * normal);
    gl_Position = projectionMatrix * modelViewMatrix * vec4(newPos, 1.0);
  }
`;

const FLUID_FRAGMENT_SHADER = `
  uniform float uTime;
  uniform vec3 uMoodColor;
  uniform vec3 uAccentColor;
  uniform vec3 uDeepViolet;
  uniform vec3 uCoral;
  uniform vec3 uCyan;
  uniform float uFresnelPower;
  uniform float uFresnelIntensity;
  varying vec3 vNormal;
  varying vec3 vPos;
  varying float vDisp;
  void main() {
    float pattern = sin((vPos.x * 7.5 + vPos.y * 9.5 + vDisp * 12.0) + uTime * 0.6);
    float bands = smoothstep(-0.2, 0.85, pattern);
    float fineLine = smoothstep(0.65, 0.95, sin((vPos.y * 22.0 - vPos.z * 16.0) + vDisp * 18.0));

    vec3 col = mix(uDeepViolet, uAccentColor, bands);
    col = mix(col, uCyan, fineLine * 0.65);
    col = mix(col, uCoral, smoothstep(0.2, 0.6, vNormal.y) * 0.45);
    col = mix(col, uMoodColor, 0.24);

    vec3 lightDir = normalize(vec3(0.6, 0.8, 0.9));
    float diff = max(dot(normalize(vNormal), lightDir), 0.18);
    float fresnel = pow(1.0 - max(dot(normalize(vNormal), vec3(0.0, 0.0, 1.0)), 0.0), uFresnelPower);

    vec3 finalColor = col * (0.55 + diff * 0.68) + vec3(0.95, 0.72, 1.0) * fresnel * uFresnelIntensity;
    gl_FragColor = vec4(finalColor, 1.0);
  }
`;

interface LiveEngineState {
  activeSceneId: SceneId;
  moodConfig: SpatialMoodConfig;
  isScanning: boolean;
  reducedMotion: boolean;
  pointerNorm: { x: number; y: number };
  smoothPointer: { x: number; y: number };
  dragVelocity: { x: number; y: number };
  isDragging: boolean;
  lastDrag: { x: number; y: number };
}

export const Spatial3DStage: React.FC<Spatial3DStageProps> = ({
  activeSceneId,
  onSelectScene,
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
  const sceneConfig =
    SPATIAL_3D_CONFIG.scenes[activeSceneId] ??
    SPATIAL_3D_CONFIG.scenes[SPATIAL_3D_CONFIG.defaultSceneId];
  const backdropGradient =
    SPATIAL_3D_CONFIG.ambientBackdrops[activeSceneId]?.[theme] ??
    SPATIAL_3D_CONFIG.ambientBackdrops[SPATIAL_3D_CONFIG.defaultSceneId][theme];

  const bokehCfg = SPATIAL_3D_CONFIG.scenes['04'].bokehParams!;

  const liveRef = useRef<LiveEngineState>({
    activeSceneId,
    moodConfig,
    isScanning,
    reducedMotion,
    pointerNorm: { x: 0, y: 0 },
    smoothPointer: { x: 0, y: 0 },
    dragVelocity: { x: 0, y: 0 },
    isDragging: false,
    lastDrag: { x: 0, y: 0 },
  });

  useEffect(() => {
    liveRef.current.activeSceneId = activeSceneId;
    liveRef.current.moodConfig = moodConfig;
    liveRef.current.isScanning = isScanning;
    liveRef.current.reducedMotion = reducedMotion;
    renderOnceRef.current?.();
  }, [activeSceneId, moodConfig, isScanning, reducedMotion]);

  // Subscribe to prefers-reduced-motion changes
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

  // Spatial parallax pointer tracking (works for both WebGL and fallback / Scene 04 board)
  useEffect(() => {
    const stageEl = stageRef.current;
    if (!stageEl) return;

    const updatePointer = (clientX: number, clientY: number) => {
      const rect = stageEl.getBoundingClientRect();
      if (rect.width <= 0 || rect.height <= 0) return;
      liveRef.current.pointerNorm.x = ((clientX - rect.left) / rect.width) * 2 - 1;
      liveRef.current.pointerNorm.y = -(((clientY - rect.top) / rect.height) * 2 - 1);
    };

    const onMouseMove = (e: MouseEvent) => {
      updatePointer(e.clientX, e.clientY);
      if (liveRef.current.isDragging) {
        liveRef.current.dragVelocity.y += (e.clientX - liveRef.current.lastDrag.x) * 0.008;
        liveRef.current.dragVelocity.x += (e.clientY - liveRef.current.lastDrag.y) * 0.008;
        liveRef.current.lastDrag = { x: e.clientX, y: e.clientY };
      }
    };

    const onMouseDown = (e: MouseEvent) => {
      const target = e.target as HTMLElement | null;
      if (target?.closest('button, input, a')) return;
      liveRef.current.isDragging = true;
      liveRef.current.lastDrag = { x: e.clientX, y: e.clientY };
    };

    const onMouseUp = () => {
      liveRef.current.isDragging = false;
    };

    const onMouseLeave = () => {
      liveRef.current.pointerNorm.x = 0;
      liveRef.current.pointerNorm.y = 0;
      liveRef.current.isDragging = false;
    };

    const onTouchStart = (e: TouchEvent) => {
      const target = e.target as HTMLElement | null;
      if (target?.closest('button, input, a') || !e.touches[0]) return;
      liveRef.current.isDragging = true;
      liveRef.current.lastDrag = {
        x: e.touches[0].clientX,
        y: e.touches[0].clientY,
      };
      updatePointer(e.touches[0].clientX, e.touches[0].clientY);
    };

    const onTouchMove = (e: TouchEvent) => {
      if (!e.touches[0]) return;
      updatePointer(e.touches[0].clientX, e.touches[0].clientY);
      if (liveRef.current.isDragging) {
        liveRef.current.dragVelocity.y +=
          (e.touches[0].clientX - liveRef.current.lastDrag.x) * 0.008;
        liveRef.current.dragVelocity.x +=
          (e.touches[0].clientY - liveRef.current.lastDrag.y) * 0.008;
        liveRef.current.lastDrag = {
          x: e.touches[0].clientX,
          y: e.touches[0].clientY,
        };
      }
    };

    const onTouchEnd = () => {
      liveRef.current.isDragging = false;
    };

    stageEl.addEventListener('mousemove', onMouseMove);
    stageEl.addEventListener('mousedown', onMouseDown);
    stageEl.addEventListener('mouseleave', onMouseLeave);
    window.addEventListener('mouseup', onMouseUp);
    stageEl.addEventListener('touchstart', onTouchStart, { passive: true });
    stageEl.addEventListener('touchmove', onTouchMove, { passive: true });
    window.addEventListener('touchend', onTouchEnd);

    return () => {
      stageEl.removeEventListener('mousemove', onMouseMove);
      stageEl.removeEventListener('mousedown', onMouseDown);
      stageEl.removeEventListener('mouseleave', onMouseLeave);
      window.removeEventListener('mouseup', onMouseUp);
      stageEl.removeEventListener('touchstart', onTouchStart);
      stageEl.removeEventListener('touchmove', onTouchMove);
      window.removeEventListener('touchend', onTouchEnd);
    };
  }, []);

  // Scene 04 DOM 3D perspective card smooth LERP (runs even in fallback mode)
  useEffect(() => {
    if (activeSceneId !== '04') {
      if (boardRef.current) {
        boardRef.current.style.transform = `rotateY(${bokehCfg.baseRotateY}deg) rotateX(${bokehCfg.baseRotateX}deg)`;
      }
      return;
    }

    let rafId = 0;
    let boardPointer = { x: 0, y: 0 };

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
  }, [activeSceneId, bokehCfg, reducedMotion]);

  // Three.js WebGL Engine Lifecycle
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
    const initialH = Math.max(container.clientHeight || 420, 1);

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

    const createdTextures: THREE.Texture[] = [];

    // Lighting from JSON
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

    // -------------------------------------------------------------------------
    // SCENE 01: Sculptural Clearcoat Striped Ribbons
    // -------------------------------------------------------------------------
    const group01 = new THREE.Group();
    const rParams = SPATIAL_3D_CONFIG.scenes['01'].ribbonParams!;

    const mainStripeTex = createStripedCanvasTexture(
      rParams.mainRibbon.stripePrimary ?? rParams.mainRibbon.color,
      rParams.mainRibbon.stripeSecondary ?? '#140c1f',
      rParams.mainRibbon.repeat ?? [3, 2],
    );
    if (mainStripeTex) createdTextures.push(mainStripeTex);

    const mainRibbonMat = new THREE.MeshPhysicalMaterial({
      map: mainStripeTex,
      color: rParams.mainRibbon.color,
      metalness: rParams.mainRibbon.metalness,
      roughness: rParams.mainRibbon.roughness,
      clearcoat: rParams.mainRibbon.clearcoat,
      clearcoatRoughness: rParams.mainRibbon.clearcoatRoughness,
    });
    const ribbonMain = new THREE.Mesh(
      new THREE.TorusKnotGeometry(
        rParams.mainRibbon.radius,
        rParams.mainRibbon.tube,
        rParams.mainRibbon.tubularSegments,
        rParams.mainRibbon.radialSegments,
        rParams.mainRibbon.p,
        rParams.mainRibbon.q,
      ),
      mainRibbonMat,
    );
    ribbonMain.position.set(...rParams.mainRibbon.position);
    group01.add(ribbonMain);

    const accentStripeTex = createStripedCanvasTexture(
      rParams.accentRibbon.stripePrimary ?? rParams.accentRibbon.color,
      rParams.accentRibbon.stripeSecondary ?? '#090b1c',
      rParams.accentRibbon.repeat ?? [3, 2],
    );
    if (accentStripeTex) createdTextures.push(accentStripeTex);

    const ribbonAccent = new THREE.Mesh(
      new THREE.TorusKnotGeometry(
        rParams.accentRibbon.radius,
        rParams.accentRibbon.tube,
        rParams.accentRibbon.tubularSegments,
        rParams.accentRibbon.radialSegments,
        rParams.accentRibbon.p,
        rParams.accentRibbon.q,
      ),
      new THREE.MeshPhysicalMaterial({
        map: accentStripeTex,
        color: rParams.accentRibbon.color,
        metalness: rParams.accentRibbon.metalness,
        roughness: rParams.accentRibbon.roughness,
        clearcoat: rParams.accentRibbon.clearcoat,
        clearcoatRoughness: rParams.accentRibbon.clearcoatRoughness,
      }),
    );
    ribbonAccent.position.set(...rParams.accentRibbon.position);
    group01.add(ribbonAccent);

    const ribbonDark = new THREE.Mesh(
      new THREE.TorusKnotGeometry(
        rParams.darkRibbon.radius,
        rParams.darkRibbon.tube,
        rParams.darkRibbon.tubularSegments,
        rParams.darkRibbon.radialSegments,
        rParams.darkRibbon.p,
        rParams.darkRibbon.q,
      ),
      new THREE.MeshPhysicalMaterial({
        color: rParams.darkRibbon.color,
        metalness: rParams.darkRibbon.metalness,
        roughness: rParams.darkRibbon.roughness,
        clearcoat: rParams.darkRibbon.clearcoat,
        clearcoatRoughness: rParams.darkRibbon.clearcoatRoughness,
      }),
    );
    ribbonDark.position.set(...rParams.darkRibbon.position);
    group01.add(ribbonDark);
    scene.add(group01);

    // -------------------------------------------------------------------------
    // SCENE 02: Liquid Iridescent Morphing Shader
    // -------------------------------------------------------------------------
    const group02 = new THREE.Group();
    const fParams = SPATIAL_3D_CONFIG.scenes['02'].fluidParams!;
    const fluidUniforms = {
      uTime: { value: 0 },
      uMoodColor: { value: new THREE.Color(fParams.moodColor) },
      uAccentColor: { value: new THREE.Color(fParams.accentColor) },
      uWaveSpeed: { value: fParams.waveSpeed },
      uWaveAmplitude: { value: fParams.waveAmplitude },
      uFresnelPower: { value: fParams.fresnelPower },
      uFresnelIntensity: { value: fParams.fresnelIntensity },
      uDeepViolet: { value: new THREE.Vector3(...fParams.deepViolet) },
      uCoral: { value: new THREE.Vector3(...fParams.coral) },
      uCyan: { value: new THREE.Vector3(...fParams.cyan) },
    };

    const fluidBlobMesh = new THREE.Mesh(
      new THREE.IcosahedronGeometry(fParams.radius, fParams.detail),
      new THREE.ShaderMaterial({
        vertexShader: FLUID_VERTEX_SHADER,
        fragmentShader: FLUID_FRAGMENT_SHADER,
        uniforms: fluidUniforms,
      }),
    );
    group02.add(fluidBlobMesh);
    scene.add(group02);

    // -------------------------------------------------------------------------
    // SCENE 03: Architectural 3D Wall & Swinging Pendulum
    // -------------------------------------------------------------------------
    const group03 = new THREE.Group();
    const pParams = SPATIAL_3D_CONFIG.scenes['03'].pendulumParams!;

    const arcMesh = new THREE.Mesh(
      new THREE.TorusGeometry(
        pParams.arc.radius,
        pParams.arc.tube,
        pParams.arc.radialSegments,
        pParams.arc.tubularSegments,
        pParams.arc.arc,
      ),
      new THREE.MeshPhysicalMaterial({
        color: pParams.arc.color,
        roughness: pParams.arc.roughness,
        metalness: pParams.arc.metalness,
      }),
    );
    arcMesh.position.set(...pParams.arc.position);
    arcMesh.rotation.z = pParams.arc.rotationZ;
    group03.add(arcMesh);

    const peachArc = new THREE.Mesh(
      new THREE.TorusGeometry(
        pParams.peachArc.radius,
        pParams.peachArc.tube,
        pParams.peachArc.radialSegments,
        pParams.peachArc.tubularSegments,
        pParams.peachArc.arc,
      ),
      new THREE.MeshPhysicalMaterial({
        color: pParams.peachArc.color,
        roughness: pParams.peachArc.roughness,
        metalness: pParams.peachArc.metalness,
      }),
    );
    peachArc.position.set(...pParams.peachArc.position);
    peachArc.rotation.z = pParams.peachArc.rotationZ;
    group03.add(peachArc);

    const pendulumPivot = new THREE.Group();
    pendulumPivot.position.set(...pParams.pivotPosition);

    const cordMesh = new THREE.Mesh(
      new THREE.CylinderGeometry(
        pParams.cordRadius,
        pParams.cordRadius,
        pParams.cordLength,
        12,
      ),
      new THREE.MeshBasicMaterial({ color: pParams.cordColor }),
    );
    cordMesh.position.y = -pParams.cordLength / 2;
    pendulumPivot.add(cordMesh);

    const bobMat = new THREE.MeshPhysicalMaterial({
      color: pParams.bobColor,
      roughness: pParams.bobRoughness,
      metalness: pParams.bobMetalness,
      clearcoat: pParams.bobClearcoat,
    });
    const bobMesh = new THREE.Mesh(
      new THREE.SphereGeometry(pParams.bobRadius, 36, 36),
      bobMat,
    );
    bobMesh.position.y = -pParams.cordLength;
    pendulumPivot.add(bobMesh);
    group03.add(pendulumPivot);

    const coneMesh = new THREE.Mesh(
      new THREE.ConeGeometry(
        pParams.cone.radius,
        pParams.cone.height,
        pParams.cone.radialSegments,
      ),
      new THREE.MeshPhysicalMaterial({
        color: pParams.cone.color,
        roughness: pParams.cone.roughness,
        metalness: pParams.cone.metalness,
      }),
    );
    coneMesh.position.set(...pParams.cone.position);
    group03.add(coneMesh);

    const shelfMesh = new THREE.Mesh(
      new THREE.BoxGeometry(...pParams.shelf.size),
      new THREE.MeshPhysicalMaterial({
        color: pParams.shelf.color,
        roughness: pParams.shelf.roughness,
      }),
    );
    shelfMesh.position.set(...pParams.shelf.position);
    group03.add(shelfMesh);

    const floatingOrbMesh = new THREE.Mesh(
      new THREE.SphereGeometry(pParams.floatingOrb.radius, 32, 32),
      new THREE.MeshPhysicalMaterial({
        color: pParams.floatingOrb.color,
        roughness: pParams.floatingOrb.roughness,
      }),
    );
    floatingOrbMesh.position.set(...pParams.floatingOrb.position);
    group03.add(floatingOrbMesh);
    scene.add(group03);

    // -------------------------------------------------------------------------
    // SCENE 04: Bokeh Particle Cloud & Orbital Satellites
    // -------------------------------------------------------------------------
    const group04 = new THREE.Group();
    const bParams = SPATIAL_3D_CONFIG.scenes['04'].bokehParams!;
    const bCount = bParams.particleCount;
    const bGeo = new THREE.BufferGeometry();
    const bPos = new Float32Array(bCount * 3);
    const bCol = new Float32Array(bCount * 3);
    const palette = bParams.palette.map((hex) => new THREE.Color(hex));

    for (let i = 0; i < bCount; i++) {
      // Deterministic pseudo-random spread for crisp consistent framing
      const rx = Math.sin(i * 12.9898) * 0.5;
      const ry = Math.cos(i * 78.233) * 0.5;
      const rz = Math.sin(i * 45.164) * 0.5;
      bPos[i * 3] = rx * bParams.spread[0];
      bPos[i * 3 + 1] = ry * bParams.spread[1];
      bPos[i * 3 + 2] = rz * bParams.spread[2] + bParams.zOffset;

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
        size: bParams.particleSize,
        vertexColors: true,
        transparent: true,
        opacity: bParams.particleOpacity,
      }),
    );
    group04.add(bokehParticles);

    const satellites = bParams.satellites.map((satCfg) => {
      const sat = new THREE.Mesh(
        new THREE.SphereGeometry(satCfg.radius, 24, 24),
        new THREE.MeshBasicMaterial({ color: satCfg.color }),
      );
      sat.position.set(...satCfg.position);
      group04.add(sat);
      return { mesh: sat, baseY: satCfg.position[1] };
    });
    scene.add(group04);

    // Reusable color targets (zero per-frame allocations)
    const targetRibbonColor = new THREE.Color(liveRef.current.moodConfig.ribbonTintHex);
    const targetPrimaryColor = new THREE.Color(liveRef.current.moodConfig.primaryHex);
    const targetAccentColor = new THREE.Color(liveRef.current.moodConfig.accentHex);
    const baseBobColor = new THREE.Color(pParams.bobColor);
    const targetBobColor = new THREE.Color(pParams.bobColor);

    let currentPendulumAmp = liveRef.current.moodConfig.pendulumAmplitude;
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
      const motionRate = state.moodConfig.motionMultiplier * scanBoost;

      if (advanceTime && !state.reducedMotion) {
        simTime += dt * motionRate;
      }

      // Sync group visibility
      group01.visible = state.activeSceneId === '01';
      group02.visible = state.activeSceneId === '02';
      group03.visible = state.activeSceneId === '03';
      group04.visible = state.activeSceneId === '04';

      // Smooth pointer LERP & drag velocity damping
      if (state.reducedMotion) {
        state.smoothPointer.x = 0;
        state.smoothPointer.y = 0;
        state.dragVelocity.x = 0;
        state.dragVelocity.y = 0;
      } else {
        state.smoothPointer.x +=
          (state.pointerNorm.x - state.smoothPointer.x) * camCfg.damping;
        state.smoothPointer.y +=
          (state.pointerNorm.y - state.smoothPointer.y) * camCfg.damping;
        state.dragVelocity.x *= camCfg.dragDamping;
        state.dragVelocity.y *= camCfg.dragDamping;
      }

      camera.position.x = state.smoothPointer.x * camCfg.parallaxScale.x;
      camera.position.y = state.smoothPointer.y * camCfg.parallaxScale.y;
      camera.lookAt(0, 0, 0);

      // Update mood targets
      targetRibbonColor.set(state.moodConfig.ribbonTintHex);
      targetPrimaryColor.set(state.moodConfig.primaryHex);
      targetAccentColor.set(state.moodConfig.accentHex);

      // Scene 01 animation
      if (group01.visible) {
        mainRibbonMat.color.lerp(targetRibbonColor, state.reducedMotion ? 1 : 0.08);
        ribbonMain.rotation.z = simTime * 0.24 + state.dragVelocity.y;
        ribbonMain.rotation.x =
          Math.sin(simTime * 0.45) * 0.18 + state.smoothPointer.y * 0.25;
        ribbonMain.position.y =
          rParams.mainRibbon.position[1] + Math.sin(simTime * 1.1) * 0.12;

        ribbonAccent.rotation.x = simTime * 0.35;
        ribbonAccent.rotation.y = simTime * 0.28 + state.smoothPointer.x * 0.35;
        ribbonAccent.position.y =
          rParams.accentRibbon.position[1] + Math.cos(simTime * 0.9) * 0.16;

        ribbonDark.rotation.y = -simTime * 0.32;
        ribbonDark.rotation.z = simTime * 0.22;
        ribbonDark.position.y =
          rParams.darkRibbon.position[1] + Math.sin(simTime * 1.2 + 1.0) * 0.18;
      }

      // Scene 02 animation
      if (group02.visible) {
        fluidUniforms.uTime.value = simTime;
        fluidUniforms.uMoodColor.value.lerp(
          targetPrimaryColor,
          state.reducedMotion ? 1 : 0.08,
        );
        fluidUniforms.uAccentColor.value.lerp(
          targetAccentColor,
          state.reducedMotion ? 1 : 0.08,
        );
        fluidBlobMesh.rotation.y =
          simTime * 0.26 + state.smoothPointer.x * 0.5 + state.dragVelocity.y;
        fluidBlobMesh.rotation.x =
          Math.sin(simTime * 0.4) * 0.22 +
          state.smoothPointer.y * 0.35 +
          state.dragVelocity.x;
      }

      // Scene 03 animation
      if (group03.visible) {
        const targetAmp = state.moodConfig.pendulumAmplitude * (state.isScanning ? 1.25 : 1);
        currentPendulumAmp +=
          (targetAmp - currentPendulumAmp) * (state.reducedMotion ? 1 : 0.08);
        pendulumPivot.rotation.z = state.reducedMotion
          ? currentPendulumAmp * 0.45
          : Math.sin(simTime * pParams.swingSpeed) * currentPendulumAmp;
        floatingOrbMesh.position.y =
          pParams.floatingOrb.position[1] + Math.sin(simTime * 2.0) * 0.22;
        coneMesh.rotation.y = simTime * 0.2 + state.dragVelocity.y * 0.5;
        group03.rotation.y = state.smoothPointer.x * 0.14;

        targetBobColor.copy(baseBobColor).lerp(targetPrimaryColor, 0.45);
        bobMat.color.lerp(targetBobColor, state.reducedMotion ? 1 : 0.08);
      }

      // Scene 04 animation
      if (group04.visible) {
        bokehParticles.rotation.y = simTime * 0.06 + state.smoothPointer.x * 0.15;
        bokehParticles.rotation.x = state.smoothPointer.y * 0.1;
        satellites.forEach((sat, idx) => {
          sat.mesh.position.y = sat.baseY + Math.sin(simTime * 1.6 + idx * 2.0) * 0.22;
        });
      }

      renderer.render(scene, camera);
    };

    renderOnceRef.current = () => {
      renderFrame(false);
    };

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
      if (rafId) {
        cancelAnimationFrame(rafId);
      }
      window.removeEventListener('resize', handleResize);
      if (resizeObserver) {
        resizeObserver.disconnect();
      }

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

      createdTextures.forEach((tex) => tex.dispose());

      if (renderer) {
        renderer.dispose();
        if (renderer.domElement.parentNode) {
          renderer.domElement.parentNode.removeChild(renderer.domElement);
        }
      }
    };
  }, [reducedMotion]);

  const stepScene = (delta: -1 | 1) => {
    const idx = SCENE_ORDER.indexOf(activeSceneId);
    const nextIdx = (idx + delta + SCENE_ORDER.length) % SCENE_ORDER.length;
    onSelectScene(SCENE_ORDER[nextIdx]);
  };

  const isLight = theme === 'light';
  const statusDotColor = moodInfo.isUnverified ? '#f59e0b' : moodConfig.primaryHex;
  const statusPillText = isScanning
    ? 'Auditing Source…'
    : !report
      ? 'Ready to Audit'
      : moodInfo.isUnverified
        ? moodInfo.label
        : `${moodInfo.label} • ${report.score}/100`;

  const boardSurfaceBg = isLight
    ? 'rgba(255, 255, 255, 0.86)'
    : 'rgba(15, 23, 42, 0.78)';
  const boardSubCardBg = isLight
    ? 'rgba(241, 245, 249, 0.86)'
    : 'rgba(2, 6, 23, 0.68)';
  const boardBorder = isLight
    ? 'rgba(15, 23, 42, 0.12)'
    : 'rgba(255, 255, 255, 0.14)';

  return (
    <section
      ref={stageRef}
      aria-label="Interactive 3D Spatial Audit Stage"
      data-scene-id={activeSceneId}
      data-webgl-active={webglReady ? 'true' : 'false'}
      style={{
        position: 'relative',
        minHeight: '360px',
        borderRadius: '36px',
        overflow: 'hidden',
        border: '1px solid var(--glass-border, rgba(255, 255, 255, 0.14))',
        boxShadow:
          'var(--glass-shadow, 0 28px 70px -15px rgba(0, 0, 0, 0.65), inset 0 1px 0 0 rgba(255, 255, 255, 0.22))',
        display: 'flex',
        flexDirection: 'column',
        justifyContent: 'space-between',
        background: backdropGradient,
        transition: 'background 0.75s var(--ease-apple, cubic-bezier(0.22, 1, 0.36, 1))',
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

      {/* Graceful CSS/SVG Spatial Fallback when WebGL is unavailable */}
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
            viewBox="0 0 800 380"
            preserveAspectRatio="xMidYMid slice"
            style={{ opacity: isLight ? 0.55 : 0.72 }}
          >
            <defs>
              <radialGradient id="euFallbackOrbA" cx="50%" cy="50%" r="50%">
                <stop offset="0%" stopColor={moodConfig.primaryHex} stopOpacity="0.55" />
                <stop offset="100%" stopColor={moodConfig.primaryHex} stopOpacity="0" />
              </radialGradient>
              <radialGradient id="euFallbackOrbB" cx="50%" cy="50%" r="50%">
                <stop offset="0%" stopColor={moodConfig.accentHex} stopOpacity="0.45" />
                <stop offset="100%" stopColor={moodConfig.accentHex} stopOpacity="0" />
              </radialGradient>
            </defs>
            {activeSceneId === '01' && (
              <>
                <circle cx="400" cy="250" r="170" fill="url(#euFallbackOrbA)" />
                <circle cx="170" cy="95" r="115" fill="url(#euFallbackOrbB)" />
                <path
                  d="M 140 280 C 260 120, 540 120, 660 280"
                  fill="none"
                  stroke={moodConfig.ribbonTintHex}
                  strokeWidth="18"
                  strokeLinecap="round"
                  strokeOpacity="0.38"
                />
              </>
            )}
            {activeSceneId === '02' && (
              <>
                <circle cx="400" cy="185" r="155" fill="url(#euFallbackOrbA)" />
                <ellipse
                  cx="400"
                  cy="185"
                  rx="130"
                  ry="98"
                  fill="url(#euFallbackOrbB)"
                  stroke={moodConfig.accentHex}
                  strokeOpacity="0.35"
                  strokeWidth="2"
                />
              </>
            )}
            {activeSceneId === '03' && (
              <>
                <circle cx="530" cy="170" r="140" fill="url(#euFallbackOrbA)" />
                <path
                  d="M 450 230 A 90 90 0 1 1 610 230"
                  fill="none"
                  stroke={moodConfig.primaryHex}
                  strokeWidth="14"
                  strokeOpacity="0.35"
                  strokeLinecap="round"
                />
                <line
                  x1="540"
                  y1="30"
                  x2={540 + moodConfig.pendulumAmplitude * 120}
                  y2="205"
                  stroke="#ff7b63"
                  strokeWidth="3"
                />
                <circle
                  cx={540 + moodConfig.pendulumAmplitude * 120}
                  cy="205"
                  r="22"
                  fill={moodConfig.primaryHex}
                  fillOpacity="0.7"
                />
              </>
            )}
            {activeSceneId === '04' && (
              <>
                <circle cx="170" cy="110" r="90" fill="url(#euFallbackOrbA)" />
                <circle cx="640" cy="240" r="110" fill="url(#euFallbackOrbB)" />
                <circle cx="120" cy="250" r="10" fill="#2dd4bf" fillOpacity="0.65" />
                <circle cx="670" cy="95" r="12" fill="#f59e0b" fillOpacity="0.65" />
                <circle cx="240" cy="70" r="8" fill="#e879f9" fillOpacity="0.65" />
              </>
            )}
          </svg>
        </div>
      )}

      {/* Top HUD */}
      <div
        style={{
          position: 'relative',
          zIndex: 10,
          display: 'flex',
          flexWrap: 'wrap',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: '10px',
          padding: '18px 22px 8px',
        }}
      >
        <div
          style={{
            display: 'inline-flex',
            alignItems: 'center',
            gap: '8px',
            padding: '7px 14px',
            borderRadius: '9999px',
            background: 'var(--glass-bg, rgba(16, 18, 28, 0.56))',
            border: '1px solid var(--glass-border, rgba(255, 255, 255, 0.14))',
            backdropFilter: 'blur(20px) saturate(175%)',
            WebkitBackdropFilter: 'blur(20px) saturate(175%)',
            color: 'var(--text-primary, #f8fafc)',
            fontSize: '0.76rem',
            fontWeight: 700,
            letterSpacing: '0.01em',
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

        <div
          style={{
            display: 'inline-flex',
            alignItems: 'center',
            gap: '8px',
            padding: '7px 14px',
            borderRadius: '9999px',
            background: 'var(--glass-bg, rgba(16, 18, 28, 0.56))',
            border: '1px solid var(--glass-border, rgba(255, 255, 255, 0.14))',
            backdropFilter: 'blur(20px) saturate(175%)',
            WebkitBackdropFilter: 'blur(20px) saturate(175%)',
            color: 'var(--text-secondary, #cbd5e1)',
            fontSize: '0.73rem',
            fontWeight: 600,
          }}
        >
          <span>
            {reducedMotion
              ? 'Reduced motion active'
              : 'Move or drag to orbit 3D'}
          </span>
        </div>
      </div>

      {/* Center Stage Layer */}
      <div
        style={{
          position: 'relative',
          zIndex: 10,
          flex: 1,
          display: 'flex',
          alignItems: activeSceneId === '04' ? 'center' : 'flex-end',
          justifyContent: activeSceneId === '04' ? 'center' : 'flex-start',
          padding: '12px 22px',
          minHeight: '215px',
        }}
      >
        {activeSceneId === '04' ? (
          /* Scene 04: Interactive Spatial 3D Perspective Telemetry Card */
          <div
            style={{
              width: '100%',
              maxWidth: '760px',
              perspective: `${bokehCfg.perspective}px`,
              transformStyle: 'preserve-3d',
            }}
          >
            <div
              ref={boardRef}
              style={{
                transform: `rotateY(${bokehCfg.baseRotateY}deg) rotateX(${bokehCfg.baseRotateX}deg)`,
                transformStyle: 'preserve-3d',
                transition: 'transform 0.28s var(--ease-apple, cubic-bezier(0.22, 1, 0.36, 1))',
                borderRadius: '26px',
                background: boardSurfaceBg,
                border: `1px solid ${boardBorder}`,
                backdropFilter: 'blur(26px) saturate(180%)',
                WebkitBackdropFilter: 'blur(26px) saturate(180%)',
                boxShadow: isLight
                  ? '0 28px 65px -18px rgba(15, 23, 42, 0.22)'
                  : '0 32px 75px -20px rgba(0, 0, 0, 0.72)',
                padding: '16px 18px',
                color: 'var(--text-primary, #f8fafc)',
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
                  fontSize: '0.75rem',
                }}
              >
                <span style={{ fontWeight: 700, color: 'var(--text-primary, #f8fafc)' }}>
                  Spatial Audit Telemetry
                </span>
                <span
                  style={{
                    fontSize: '0.7rem',
                    fontWeight: 800,
                    padding: '3px 9px',
                    borderRadius: '9999px',
                    background: moodInfo.isUnverified
                      ? 'rgba(245, 158, 11, 0.18)'
                      : moodConfig.badgeBg,
                    color: moodInfo.isUnverified ? '#f59e0b' : moodConfig.badgeText,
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
                  gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))',
                  gap: '10px',
                  transformStyle: 'preserve-3d',
                }}
              >
                {/* Floating Sub-Card 1: Safety & Score */}
                <div
                  style={{
                    transform: `translateZ(${bokehCfg.floatZ}px)`,
                    borderRadius: '18px',
                    background: boardSubCardBg,
                    border: `1px solid ${boardBorder}`,
                    padding: '12px',
                    boxShadow: '0 14px 30px -12px rgba(0, 0, 0, 0.3)',
                  }}
                >
                  <div
                    style={{
                      fontSize: '0.68rem',
                      textTransform: 'uppercase',
                      letterSpacing: '0.06em',
                      color: 'var(--text-secondary, #cbd5e1)',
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
                      fontSize: '0.72rem',
                      color: 'var(--text-secondary, #cbd5e1)',
                      marginTop: '2px',
                    }}
                  >
                    {moodInfo.label}
                  </div>
                </div>

                {/* Floating Sub-Card 2: Findings */}
                <div
                  style={{
                    transform: `translateZ(${Math.round(bokehCfg.floatZ * 0.75)}px)`,
                    borderRadius: '18px',
                    background: boardSubCardBg,
                    border: `1px solid ${boardBorder}`,
                    padding: '12px',
                    boxShadow: '0 14px 30px -12px rgba(0, 0, 0, 0.3)',
                  }}
                >
                  <div
                    style={{
                      fontSize: '0.68rem',
                      textTransform: 'uppercase',
                      letterSpacing: '0.06em',
                      color: 'var(--text-secondary, #cbd5e1)',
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
                      color: 'var(--text-primary, #f8fafc)',
                      fontVariantNumeric: 'tabular-nums',
                    }}
                  >
                    {report ? report.findings.length : 0}
                  </div>
                  <div
                    style={{
                      fontSize: '0.72rem',
                      color: 'var(--text-secondary, #cbd5e1)',
                      marginTop: '2px',
                    }}
                  >
                    {report
                      ? `${report.severityCounts.CRITICAL} Critical · ${report.severityCounts.HIGH} High`
                      : 'No scan run yet'}
                  </div>
                </div>

                {/* Floating Sub-Card 3: Source Scope */}
                <div
                  style={{
                    transform: `translateZ(${bokehCfg.floatZ}px)`,
                    borderRadius: '18px',
                    background: boardSubCardBg,
                    border: `1px solid ${boardBorder}`,
                    padding: '12px',
                    boxShadow: '0 14px 30px -12px rgba(0, 0, 0, 0.3)',
                  }}
                >
                  <div
                    style={{
                      fontSize: '0.68rem',
                      textTransform: 'uppercase',
                      letterSpacing: '0.06em',
                      color: 'var(--text-secondary, #cbd5e1)',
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
                      color: 'var(--text-primary, #f8fafc)',
                      whiteSpace: 'nowrap',
                      overflow: 'hidden',
                      textOverflow: 'ellipsis',
                    }}
                    title={report?.sourceLabel ?? 'Awaiting input'}
                  >
                    {report ? report.sourceLabel : 'Awaiting input'}
                  </div>
                  <div
                    style={{
                      fontSize: '0.72rem',
                      color: 'var(--text-secondary, #cbd5e1)',
                      marginTop: '4px',
                    }}
                  >
                    {report
                      ? `${report.filesScanned} files · ${report.totalLinesScanned} lines`
                      : 'Code, ZIP, GitHub, or URL'}
                  </div>
                </div>
              </div>
            </div>
          </div>
        ) : (
          /* Scenes 01, 02, 03: Compact Factual Glass Caption Card (leaves 3D sculpture unobstructed) */
          <div
            style={{
              maxWidth: '340px',
              padding: '12px 16px',
              borderRadius: '22px',
              background: 'var(--glass-bg, rgba(16, 18, 28, 0.56))',
              border: '1px solid var(--glass-border, rgba(255, 255, 255, 0.14))',
              backdropFilter: 'blur(22px) saturate(180%)',
              WebkitBackdropFilter: 'blur(22px) saturate(180%)',
              color: 'var(--text-primary, #f8fafc)',
              boxShadow: '0 14px 36px -14px rgba(0, 0, 0, 0.35)',
            }}
          >
            <div
              style={{
                fontSize: '0.86rem',
                fontWeight: 800,
                letterSpacing: '-0.01em',
                color: 'var(--text-primary, #f8fafc)',
              }}
            >
              {sceneConfig.label}
            </div>
            <div
              style={{
                fontSize: '0.75rem',
                lineHeight: 1.45,
                marginTop: '3px',
                color: 'var(--text-secondary, #cbd5e1)',
              }}
            >
              {activeSceneId === '03'
                ? `${moodInfo.label} — Pendulum swing ${Math.round(moodConfig.pendulumAmplitude * 100)}%`
                : sceneConfig.subtitle}
            </div>
          </div>
        )}
      </div>

      {/* Bottom Scene Switcher Strip */}
      <div
        style={{
          position: 'relative',
          zIndex: 10,
          display: 'flex',
          flexWrap: 'wrap',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: '12px',
          padding: '10px 22px 18px',
        }}
      >
        {/* Stepper & Progress Track */}
        <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
          <button
            type="button"
            onClick={() => stepScene(-1)}
            aria-label="Previous 3D scene"
            style={{
              width: '34px',
              height: '34px',
              borderRadius: '9999px',
              border: '1px solid var(--glass-border, rgba(255, 255, 255, 0.14))',
              background: 'var(--glass-bg, rgba(16, 18, 28, 0.56))',
              color: 'var(--text-primary, #f8fafc)',
              display: 'inline-flex',
              alignItems: 'center',
              justifyContent: 'center',
              fontSize: '0.85rem',
              fontWeight: 700,
            }}
          >
            ←
          </button>

          <span
            style={{
              fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace',
              fontSize: '0.74rem',
              fontWeight: 800,
              color: 'var(--text-primary, #f8fafc)',
            }}
          >
            {activeSceneId}
          </span>

          <div
            style={{
              width: '96px',
              height: '5px',
              borderRadius: '9999px',
              background: 'rgba(148, 163, 184, 0.25)',
              overflow: 'hidden',
            }}
          >
            <div
              style={{
                height: '100%',
                width: `${sceneConfig.progressPercent}%`,
                borderRadius: '9999px',
                background: moodConfig.progressGradient,
                transition: 'width 0.45s var(--ease-apple, cubic-bezier(0.22, 1, 0.36, 1))',
              }}
            />
          </div>

          <span
            style={{
              fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace',
              fontSize: '0.74rem',
              fontWeight: 700,
              color: 'var(--text-secondary, #cbd5e1)',
            }}
          >
            04
          </span>

          <button
            type="button"
            onClick={() => stepScene(1)}
            aria-label="Next 3D scene"
            style={{
              width: '34px',
              height: '34px',
              borderRadius: '9999px',
              border: '1px solid var(--glass-border, rgba(255, 255, 255, 0.14))',
              background: 'var(--glass-bg, rgba(16, 18, 28, 0.56))',
              color: 'var(--text-primary, #f8fafc)',
              display: 'inline-flex',
              alignItems: 'center',
              justifyContent: 'center',
              fontSize: '0.85rem',
              fontWeight: 700,
            }}
          >
            →
          </button>
        </div>

        {/* Clickable Scene Pills + Shader Name Tag */}
        <div
          style={{
            display: 'flex',
            flexWrap: 'wrap',
            alignItems: 'center',
            gap: '6px',
          }}
        >
          {SCENE_ORDER.map((id) => {
            const cfg = SPATIAL_3D_CONFIG.scenes[id];
            const isActive = id === activeSceneId;
            return (
              <button
                key={id}
                type="button"
                onClick={() => onSelectScene(id)}
                aria-pressed={isActive}
                style={{
                  padding: '6px 12px',
                  borderRadius: '9999px',
                  border: isActive
                    ? `1px solid ${moodConfig.primaryHex}`
                    : '1px solid var(--glass-border, rgba(255, 255, 255, 0.14))',
                  background: isActive
                    ? moodConfig.badgeBg
                    : 'var(--glass-bg, rgba(16, 18, 28, 0.56))',
                  color: isActive
                    ? 'var(--text-primary, #f8fafc)'
                    : 'var(--text-secondary, #cbd5e1)',
                  fontSize: '0.73rem',
                  fontWeight: isActive ? 800 : 600,
                  transition: 'all 0.25s ease',
                }}
              >
                {cfg.shortLabel}
              </button>
            );
          })}

          <span
            style={{
              padding: '6px 11px',
              borderRadius: '9999px',
              border: '1px solid var(--glass-border, rgba(255, 255, 255, 0.14))',
              background: 'var(--glass-bg, rgba(16, 18, 28, 0.56))',
              color: 'var(--text-secondary, #cbd5e1)',
              fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace',
              fontSize: '0.68rem',
              fontWeight: 600,
            }}
          >
            {sceneConfig.shaderName}
          </span>
        </div>
      </div>
    </section>
  );
};

export default Spatial3DStage;
