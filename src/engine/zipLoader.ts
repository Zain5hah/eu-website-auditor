import JSZip from 'jszip';
import type { ScannedFile } from '../types/audit';
import {
  detectLanguage,
  normalizePath,
  shouldSkipPath,
  stripCommonRootFolder,
} from './folderLoader';

/**
 * Extracts a client-side `.zip` archive into `ScannedFile[]` using `jszip` (zero network calls).
 */
export async function loadFromZip(
  input: File | Blob | ArrayBuffer | Uint8Array,
): Promise<ScannedFile[]> {
  const zip = await JSZip.loadAsync(input);
  const scanned: ScannedFile[] = [];

  const entries = Object.values(zip.files);
  for (const entry of entries) {
    if (entry.dir) {
      continue;
    }

    const path = normalizePath(entry.name);
    if (shouldSkipPath(path)) {
      continue;
    }

    const content = await entry.async('string');
    if (content.includes('\u0000') || content.length > 1_000_000) {
      continue;
    }

    scanned.push({
      path,
      content,
      language: detectLanguage(path),
    });
  }

  return stripCommonRootFolder(scanned);
}
