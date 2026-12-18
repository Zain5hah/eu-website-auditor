import rawSpatial3DConfig from './spatial3d.json';

export type SceneId = '01' | '02' | '03' | '04';

export type AuditMood = 'good' | 'middle' | 'bad';

export type MoodKey = AuditMood | 'idle';

export type Vec3 = [number, number, number];

export interface SpatialCameraConfig {
  fov: number;
  near: number;
  far: number;
  position: Vec3;
  parallaxScale: { x: number; y: number };
  damping: number;
  dragDamping: number;
  toneMappingExposure: number;
}

export interface SpatialDirectionalLightConfig {
  color: string;
  intensity: number;
  position: Vec3;
}

export interface SpatialPointLightConfig {
  color: string;
  intensity: number;
  distance: number;
  position: Vec3;
}

export interface SpatialLightingConfig {
  ambientColor: string;
  ambientIntensity: number;
  keyLight: SpatialDirectionalLightConfig;
  rimLights: SpatialPointLightConfig[];
}

export interface SpatialThemeBackdrop {
  dark: string;
  light: string;
}

export interface RibbonMeshConfig {
  radius: number;
  tube: number;
  tubularSegments: number;
  radialSegments: number;
  p: number;
  q: number;
  position: Vec3;
  color: string;
  stripePrimary?: string;
  stripeSecondary?: string;
  metalness: number;
  roughness: number;
  clearcoat: number;
  clearcoatRoughness: number;
  repeat?: [number, number];
}

export interface RibbonSceneParams {
  mainRibbon: RibbonMeshConfig;
  accentRibbon: RibbonMeshConfig;
  darkRibbon: RibbonMeshConfig;
}

export interface FluidSceneParams {
  radius: number;
  detail: number;
  moodColor: string;
  accentColor: string;
  deepViolet: Vec3;
  coral: Vec3;
  cyan: Vec3;
  waveSpeed: number;
  waveAmplitude: number;
  fresnelPower: number;
  fresnelIntensity: number;
}

export interface PendulumArcConfig {
  radius: number;
  tube: number;
  radialSegments: number;
  tubularSegments: number;
  arc: number;
  color: string;
  roughness: number;
  metalness: number;
  position: Vec3;
  rotationZ: number;
}

export interface PendulumSceneParams {
  arc: PendulumArcConfig;
  peachArc: PendulumArcConfig;
  pivotPosition: Vec3;
  cordLength: number;
  cordRadius: number;
  cordColor: string;
  bobRadius: number;
  bobColor: string;
  bobRoughness: number;
  bobMetalness: number;
  bobClearcoat: number;
  cone: {
    radius: number;
    height: number;
    radialSegments: number;
    color: string;
    roughness: number;
    metalness: number;
    position: Vec3;
  };
  shelf: {
    size: Vec3;
    color: string;
    roughness: number;
    position: Vec3;
  };
  floatingOrb: {
    radius: number;
    color: string;
    roughness: number;
    position: Vec3;
  };
  swingSpeed: number;
}

export interface BokehSatelliteConfig {
  radius: number;
  color: string;
  position: Vec3;
}

export interface BokehSceneParams {
  particleCount: number;
  particleSize: number;
  particleOpacity: number;
  palette: string[];
  spread: Vec3;
  zOffset: number;
  satellites: BokehSatelliteConfig[];
  perspective: number;
  baseRotateY: number;
  baseRotateX: number;
  tiltScaleY: number;
  tiltScaleX: number;
  floatZ: number;
}

export interface SpatialSceneConfig {
  id: SceneId;
  label: string;
  shortLabel: string;
  shaderName: string;
  progressPercent: number;
  subtitle: string;
  ribbonParams?: RibbonSceneParams;
  fluidParams?: FluidSceneParams;
  pendulumParams?: PendulumSceneParams;
  bokehParams?: BokehSceneParams;
}

export interface SpatialMoodConfig {
  primaryHex: string;
  accentHex: string;
  ribbonTintHex: string;
  badgeBg: string;
  badgeText: string;
  progressGradient: string;
  motionMultiplier: number;
  pendulumAmplitude: number;
}

export interface Spatial3DConfig {
  version: string;
  defaultSceneId: SceneId;
  camera: SpatialCameraConfig;
  lighting: SpatialLightingConfig;
  ambientBackdrops: Record<SceneId, SpatialThemeBackdrop>;
  scenes: Record<SceneId, SpatialSceneConfig>;
  moods: Record<MoodKey, SpatialMoodConfig>;
}

const VALID_SCENE_IDS: SceneId[] = ['01', '02', '03', '04'];
const VALID_MOOD_KEYS: MoodKey[] = ['idle', 'good', 'middle', 'bad'];

export function validateSpatial3DConfig(candidate: unknown): Spatial3DConfig {
  if (!candidate || typeof candidate !== 'object') {
    throw new Error('Invalid spatial3d.json: expected root object');
  }
  const cfg = candidate as Spatial3DConfig;

  if (typeof cfg.version !== 'string' || !cfg.version.trim()) {
    throw new Error('Invalid spatial3d.json: missing version');
  }
  if (!VALID_SCENE_IDS.includes(cfg.defaultSceneId)) {
    throw new Error(`Invalid spatial3d.json: invalid defaultSceneId "${String(cfg.defaultSceneId)}"`);
  }
  if (!cfg.camera || typeof cfg.camera.fov !== 'number') {
    throw new Error('Invalid spatial3d.json: missing camera configuration');
  }
  if (!cfg.lighting || !Array.isArray(cfg.lighting.rimLights)) {
    throw new Error('Invalid spatial3d.json: missing lighting configuration');
  }
  for (const sceneId of VALID_SCENE_IDS) {
    if (!cfg.scenes?.[sceneId] || cfg.scenes[sceneId].id !== sceneId) {
      throw new Error(`Invalid spatial3d.json: missing scene "${sceneId}"`);
    }
    if (!cfg.ambientBackdrops?.[sceneId]?.dark || !cfg.ambientBackdrops?.[sceneId]?.light) {
      throw new Error(`Invalid spatial3d.json: missing dark/light backdrop for scene "${sceneId}"`);
    }
  }
  for (const moodKey of VALID_MOOD_KEYS) {
    if (!cfg.moods?.[moodKey]?.primaryHex) {
      throw new Error(`Invalid spatial3d.json: missing mood "${moodKey}"`);
    }
  }

  return cfg;
}

export const SPATIAL_3D_CONFIG: Spatial3DConfig = validateSpatial3DConfig(rawSpatial3DConfig);

export function loadSpatial3DConfig(): Spatial3DConfig {
  return SPATIAL_3D_CONFIG;
}
