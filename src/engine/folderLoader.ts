import type { ScannedFile } from '../types/audit';

const IGNORED_SEGMENTS = new Set([
  'node_modules',
  '.git',
  '.svn',
  '.hg',
  'dist',
  'build',
  '.next',
  '.nuxt',
  '.svelte-kit',
  'coverage',
  '__macosx',
  '.cache',
  '.turbo',
  'vendor',
]);

const TEXT_EXTENSIONS = new Set([
  'ts',
  'tsx',
  'mts',
  'cts',
  'js',
  'jsx',
  'mjs',
  'cjs',
  'html',
  'htm',
  'css',
  'scss',
  'less',
  'json',
  'jsonc',
  'env',
  'sql',
  'md',
  'mdx',
  'txt',
  'yaml',
  'yml',
  'toml',
  'xml',
  'svg',
  'vue',
  'svelte',
]);

const MAX_FILE_BYTES = 1_000_000; // 1 MB

/**
 * Normalizes a file path to forward slashes without leading `./` or `/`.
 */
export function normalizePath(rawPath: string): string {
  return rawPath.replace(/\\/g, '/').replace(/^\.?\//, '');
}

/**
 * Returns true if a file path should be skipped during scanning (binaries, build artifacts, node_modules).
 */
export function shouldSkipPath(rawPath: string, sizeBytes?: number): boolean {
  const path = normalizePath(rawPath);
  if (!path || path.endsWith('/')) {
    return true;
  }

  if (typeof sizeBytes === 'number' && sizeBytes > MAX_FILE_BYTES) {
    return true;
  }

  const lower = path.toLowerCase();
  const segments = lower.split('/');
  for (const seg of segments.slice(0, -1)) {
    if (IGNORED_SEGMENTS.has(seg)) {
      return true;
    }
  }

  const fileName = segments[segments.length - 1] ?? '';
  if (
    fileName.endsWith('.min.js') ||
    fileName.endsWith('.min.css') ||
    fileName.endsWith('.map') ||
    fileName === 'package-lock.json' ||
    fileName === 'yarn.lock' ||
    fileName === 'pnpm-lock.yaml'
  ) {
    return true;
  }

  if (fileName.startsWith('.env')) {
    return false;
  }

  const dotIdx = fileName.lastIndexOf('.');
  if (dotIdx === -1) {
    return false;
  }

  const ext = fileName.slice(dotIdx + 1);
  return !TEXT_EXTENSIONS.has(ext);
}

/**
 * Maps a filename or path to a `ScannedFile['language']`.
 */
export function detectLanguage(rawPath: string): ScannedFile['language'] {
  const lower = normalizePath(rawPath).toLowerCase();
  const fileName = lower.split('/').pop() ?? lower;

  if (fileName.startsWith('.env') || fileName.endsWith('.env')) {
    return 'env';
  }

  const dotIdx = fileName.lastIndexOf('.');
  const ext = dotIdx >= 0 ? fileName.slice(dotIdx + 1) : '';

  switch (ext) {
    case 'ts':
    case 'mts':
    case 'cts':
      return 'ts';
    case 'tsx':
      return 'tsx';
    case 'js':
    case 'mjs':
    case 'cjs':
      return 'js';
    case 'jsx':
      return 'jsx';
    case 'html':
    case 'htm':
      return 'html';
    case 'css':
    case 'scss':
    case 'less':
      return 'css';
    case 'json':
    case 'jsonc':
      return 'json';
    case 'sql':
      return 'sql';
    default:
      return 'other';
  }
}

/**
 * Strips a single common root folder prefix when all files share one (e.g. zip/folder upload wrapper).
 */
export function stripCommonRootFolder(files: ScannedFile[]): ScannedFile[] {
  if (files.length <= 1) {
    return files;
  }
  const firstSlash = files[0].path.indexOf('/');
  if (firstSlash <= 0) {
    return files;
  }
  const prefix = files[0].path.slice(0, firstSlash + 1);
  const allSharePrefix = files.every((f) => f.path.startsWith(prefix) && f.path.length > prefix.length);
  if (!allSharePrefix) {
    return files;
  }
  return files.map((f) => ({
    ...f,
    path: f.path.slice(prefix.length),
  }));
}

/**
 * Loads a browser `FileList` or `File[]` (folder upload or multi-file upload) into `ScannedFile[]`.
 */
export async function loadFromFileList(fileList: FileList | File[]): Promise<ScannedFile[]> {
  const files = Array.from(fileList);
  const scanned: ScannedFile[] = [];

  for (const file of files) {
    const relPath = normalizePath(
      (file as File & { webkitRelativePath?: string }).webkitRelativePath || file.name,
    );
    if (shouldSkipPath(relPath, file.size)) {
      continue;
    }

    const content = await file.text();
    if (content.includes('\u0000')) {
      continue;
    }

    scanned.push({
      path: relPath,
      content,
      language: detectLanguage(relPath),
    });
  }

  return stripCommonRootFolder(scanned);
}

/**
 * Wraps pasted source code into a single-element `ScannedFile[]`.
 */
export function loadFromPastedCode(
  code: string,
  filename = 'pasted-snippet.ts',
  languageOverride?: ScannedFile['language'],
): ScannedFile[] {
  const normalized = normalizePath(filename) || 'pasted-snippet.ts';
  return [
    {
      path: normalized,
      content: code,
      language: languageOverride ?? detectLanguage(normalized),
    },
  ];
}
