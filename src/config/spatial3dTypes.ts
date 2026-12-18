import rawSpatial3DConfig from './spatial3d.json';

export type SceneId = 'telemetry';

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

export interface SpatialTelemetryConfig {
  id: SceneId;
  label: string;
  shaderName: string;
  subtitle: string;
  bokehParams: BokehSceneParams;
}

export interface SpatialMoodConfig {
  primaryHex: string;
  accentHex: string;
  badgeBg: string;
  badgeText: string;
  progressGradient: string;
  motionMultiplier: number;
}

export interface Spatial3DConfig {
  version: string;
  defaultSceneId: SceneId;
  camera: SpatialCameraConfig;
  lighting: SpatialLightingConfig;
  ambientBackdrops: SpatialThemeBackdrop;
  telemetry: SpatialTelemetryConfig;
  moods: Record<MoodKey, SpatialMoodConfig>;
}

const VALID_MOOD_KEYS: MoodKey[] = ['idle', 'good', 'middle', 'bad'];

export function validateSpatial3DConfig(candidate: unknown): Spatial3DConfig {
  if (!candidate || typeof candidate !== 'object') {
    throw new Error('Invalid spatial3d.json: expected root object');
  }
  const cfg = candidate as Spatial3DConfig;

  if (typeof cfg.version !== 'string' || !cfg.version.trim()) {
    throw new Error('Invalid spatial3d.json: missing version');
  }
  if (cfg.defaultSceneId !== 'telemetry') {
    throw new Error(
      `Invalid spatial3d.json: invalid defaultSceneId "${String(cfg.defaultSceneId)}"`,
    );
  }
  if (!cfg.camera || typeof cfg.camera.fov !== 'number') {
    throw new Error('Invalid spatial3d.json: missing camera configuration');
  }
  if (!cfg.lighting || !Array.isArray(cfg.lighting.rimLights)) {
    throw new Error('Invalid spatial3d.json: missing lighting configuration');
  }
  if (!cfg.ambientBackdrops?.dark || !cfg.ambientBackdrops?.light) {
    throw new Error('Invalid spatial3d.json: missing dark/light backdrop');
  }
  if (!cfg.telemetry || cfg.telemetry.id !== 'telemetry' || !cfg.telemetry.bokehParams) {
    throw new Error('Invalid spatial3d.json: missing telemetry configuration');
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
