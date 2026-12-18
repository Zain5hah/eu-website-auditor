import React, { useMemo, useRef, useState } from 'react';
import {
  Code2,
  FolderUp,
  FileArchive,
  Github,
  Globe,
  Info,
  Play,
  AlertCircle,
  Loader2,
} from 'lucide-react';
import { detectScriptLanguage } from '../engine';
import type { ScannedFile } from '../types/audit';

type InputMode = 'live-url' | 'paste' | 'upload' | 'github';

interface InputSourcePanelProps {
  isScanning: boolean;
  errorMessage: string | null;
  onAuditZip: (file: File) => Promise<void>;
  onAuditFolder: (files: FileList) => Promise<void>;
  onAuditPasted: (code: string, filename: string, language?: ScannedFile['language']) => void;
  onAuditGitHub: (url: string) => Promise<void>;
  onAuditLiveUrl: (url: string) => Promise<void>;
}

const LANGUAGE_TO_DEFAULT_FILENAME: Record<string, string> = {
  ts: 'src/handler.ts',
  tsx: 'src/Component.tsx',
  js: 'src/handler.js',
  jsx: 'src/Component.jsx',
  html: 'index.html',
  css: 'styles.css',
  json: 'package.json',
  env: '.env',
  sql: 'schema.sql',
  other: 'script.txt',
};

const KNOWN_DEFAULT_FILENAMES = new Set<string>([
  ...Object.values(LANGUAGE_TO_DEFAULT_FILENAME),
  'data.json',
  'script.php',
  'script.py',
  'pasted-snippet.ts',
]);

function getExtensionForLanguage(
  language: ScannedFile['language'],
  suggestedDefaultFilename: string,
): string {
  switch (language) {
    case 'ts':
      return 'ts';
    case 'tsx':
      return 'tsx';
    case 'js':
      return 'js';
    case 'jsx':
      return 'jsx';
    case 'html':
      return 'html';
    case 'css':
      return 'css';
    case 'json':
      return 'json';
    case 'env':
      return 'env';
    case 'sql':
      return 'sql';
    default: {
      const dotIdx = suggestedDefaultFilename.lastIndexOf('.');
      return dotIdx >= 0 ? suggestedDefaultFilename.slice(dotIdx + 1) : 'txt';
    }
  }
}

function syncFilenameExtension(
  currentFilename: string,
  targetLanguage: ScannedFile['language'],
  suggestedDefaultFilename: string,
): string {
  const trimmed = currentFilename.trim();
  if (!trimmed || KNOWN_DEFAULT_FILENAMES.has(trimmed)) {
    return suggestedDefaultFilename;
  }

  const slashIdx = trimmed.lastIndexOf('/');
  const dir = slashIdx >= 0 ? trimmed.slice(0, slashIdx + 1) : '';
  const base = slashIdx >= 0 ? trimmed.slice(slashIdx + 1) : trimmed;

  if (targetLanguage === 'env' && (base === '.env' || base.startsWith('.env.'))) {
    return trimmed;
  }

  const nextExt = getExtensionForLanguage(targetLanguage, suggestedDefaultFilename);
  const dotIdx = base.lastIndexOf('.');
  const stem = dotIdx > 0 ? base.slice(0, dotIdx) : dotIdx === 0 ? 'snippet' : base;
  return `${dir}${stem}.${nextExt}`;
}

const DEFAULT_PASTE_SNIPPET = `// Paste any TypeScript, JavaScript, HTML, .env, or package.json snippet
app.post('/api/checkout', async (req, res) => {
  const { total, price } = req.body;
  const charge = await stripe.charges.create({ amount: total * 100, currency: 'eur' });
  res.json({ paid: true, price, charge });
});
`;

export const InputSourcePanel: React.FC<InputSourcePanelProps> = ({
  isScanning,
  errorMessage,
  onAuditZip,
  onAuditFolder,
  onAuditPasted,
  onAuditGitHub,
  onAuditLiveUrl,
}) => {
  const initialDetection = detectScriptLanguage(DEFAULT_PASTE_SNIPPET);
  const [mode, setMode] = useState<InputMode>('live-url');
  const [autoRecognize, setAutoRecognize] = useState(true);
  const [languageOverride, setLanguageOverride] = useState<ScannedFile['language']>(
    initialDetection.primaryLanguage,
  );
  const [filename, setFilename] = useState(initialDetection.suggestedFilename);
  const [pastedCode, setPastedCode] = useState(DEFAULT_PASTE_SNIPPET);
  const [githubUrl, setGithubUrl] = useState('');
  const [liveUrl, setLiveUrl] = useState('');
  const [isDraggingZip, setIsDraggingZip] = useState(false);

  const zipInputRef = useRef<HTMLInputElement>(null);
  const folderInputRef = useRef<HTMLInputElement>(null);

  const detection = useMemo(
    () => (autoRecognize ? detectScriptLanguage(pastedCode) : null),
    [autoRecognize, pastedCode],
  );
  const effectiveLanguage: ScannedFile['language'] =
    autoRecognize && detection ? detection.primaryLanguage : languageOverride;

  const handleLanguageChange = (nextLang: ScannedFile['language']) => {
    setAutoRecognize(false);
    setLanguageOverride(nextLang);
    const defaultName = LANGUAGE_TO_DEFAULT_FILENAME[nextLang] ?? `snippet.${nextLang}`;
    setFilename((prev) => syncFilenameExtension(prev, nextLang, defaultName));
  };

  const handleToggleAutoRecognize = () => {
    const nextAuto = !autoRecognize;
    setAutoRecognize(nextAuto);
    if (nextAuto) {
      const detected = detectScriptLanguage(pastedCode);
      setLanguageOverride(detected.primaryLanguage);
      setFilename((prev) =>
        syncFilenameExtension(prev, detected.primaryLanguage, detected.suggestedFilename),
      );
    } else {
      const preservedLang = effectiveLanguage;
      setLanguageOverride(preservedLang);
      const defaultName =
        detection?.suggestedFilename ??
        LANGUAGE_TO_DEFAULT_FILENAME[preservedLang] ??
        `snippet.${preservedLang}`;
      setFilename((prev) => syncFilenameExtension(prev, preservedLang, defaultName));
    }
  };

  const handlePastedCodeChange = (nextCode: string) => {
    setPastedCode(nextCode);
    if (autoRecognize) {
      const detected = detectScriptLanguage(nextCode);
      setFilename((prev) =>
        syncFilenameExtension(prev, detected.primaryLanguage, detected.suggestedFilename),
      );
    }
  };

  const handleZipDrop = async (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setIsDraggingZip(false);
    const file = e.dataTransfer.files?.[0];
    if (file) {
      await onAuditZip(file);
    }
  };

  return (
    <section className="glossy-squircle input-panel" aria-label="Audit Input Source">
      {isScanning && (
        <div className="scan-progress-bar" aria-hidden="true">
          <div className="scan-progress-beam" />
        </div>
      )}
      <div className="input-panel-top">
        <div className="mode-tabs" role="tablist" aria-label="Input Modes">
          <button
            type="button"
            role="tab"
            aria-selected={mode === 'live-url'}
            className={`mode-tab ${mode === 'live-url' ? 'active' : ''}`}
            onClick={() => setMode('live-url')}
          >
            <Globe size={15} />
            Live Website URL
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={mode === 'paste'}
            className={`mode-tab ${mode === 'paste' ? 'active' : ''}`}
            onClick={() => setMode('paste')}
          >
            <Code2 size={15} />
            Paste Code
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={mode === 'upload'}
            className={`mode-tab ${mode === 'upload' ? 'active' : ''}`}
            onClick={() => setMode('upload')}
          >
            <FileArchive size={15} />
            Upload .zip / Folder
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={mode === 'github'}
            className={`mode-tab ${mode === 'github' ? 'active' : ''}`}
            onClick={() => setMode('github')}
          >
            <Github size={15} />
            Public GitHub Repo
          </button>
        </div>
      </div>

      {mode === 'live-url' && (
        <div className="live-url-panel">
          <form
            className="form-row"
            onSubmit={(e) => {
              e.preventDefault();
              if (liveUrl.trim()) {
                void onAuditLiveUrl(liveUrl.trim());
              }
            }}
          >
            <input
              type="text"
              className="field-input mono"
              aria-label="Live Website URL"
              style={{ flex: 1, minWidth: '260px' }}
              value={liveUrl}
              onChange={(e) => setLiveUrl(e.target.value)}
              placeholder="https://www.lidl.de or https://www.bewerbung.de or GitHub URL"
            />
            <button
              type="submit"
              className="btn btn-primary"
              disabled={isScanning || !liveUrl.trim()}
            >
              {isScanning ? <Loader2 size={15} className="spin" /> : <Globe size={15} />}
              {isScanning ? 'Auditing Live URL...' : 'Audit Live URL'}
            </button>
          </form>

          <div className="live-url-note">
            <Info size={16} className="live-url-note-icon" />
            <div>
              <strong>Live Website &amp; Context Audit:</strong>{' '}
              Inspects the website directly first and automatically falls back to a public CORS
              relay when a site blocks browser cross-origin reads, extracting HTML, scripts,
              tech stack, trackers, links, and plain-English context.
            </div>
          </div>
        </div>
      )}

      {mode === 'paste' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
          <div className="form-row">
            <label style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', fontWeight: 600 }}>
              Language
              <select
                className="field-select"
                style={{ marginLeft: '0.5rem' }}
                value={effectiveLanguage}
                onChange={(e) =>
                  handleLanguageChange(e.target.value as ScannedFile['language'])
                }
              >
                <option value="ts">TypeScript (.ts)</option>
                <option value="tsx">React TSX (.tsx)</option>
                <option value="js">JavaScript (.js)</option>
                <option value="jsx">React JSX (.jsx)</option>
                <option value="html">HTML (.html)</option>
                <option value="css">CSS (.css)</option>
                <option value="json">package.json (.json)</option>
                <option value="env">Environment (.env)</option>
                <option value="sql">SQL (.sql)</option>
                <option value="other" hidden>
                  Other (Auto)
                </option>
              </select>
            </label>

            <button
              type="button"
              role="switch"
              aria-checked={autoRecognize}
              aria-label="Auto-Recognize Script"
              className={`btn ${autoRecognize ? 'btn-success-outline' : ''}`}
              style={{ padding: '0.42rem 0.78rem', fontSize: '0.78rem' }}
              onClick={handleToggleAutoRecognize}
            >
              <span>Auto-Recognize Script</span>
              <span className="mono" style={{ opacity: 0.85 }}>
                {autoRecognize ? 'ON' : 'OFF'}
              </span>
            </button>

            {autoRecognize && detection && (
              <span className="tag-badge mono" data-testid="auto-detect-badge">
                Auto: {detection.displayLabel}
              </span>
            )}

            <label
              style={{
                fontSize: '0.8rem',
                color: 'var(--text-secondary)',
                fontWeight: 600,
                flex: 1,
                minWidth: '200px',
                display: 'flex',
                alignItems: 'center',
                gap: '0.5rem',
              }}
            >
              Filename
              <input
                type="text"
                className="field-input mono"
                style={{ flex: 1 }}
                value={filename}
                onChange={(e) => setFilename(e.target.value)}
                placeholder="e.g. src/checkout.ts"
              />
            </label>

            <button
              type="button"
              className="btn btn-primary"
              disabled={isScanning || !pastedCode.trim()}
              onClick={() => {
                const effectiveFilename =
                  filename.trim() ||
                  LANGUAGE_TO_DEFAULT_FILENAME[effectiveLanguage] ||
                  'snippet.ts';
                onAuditPasted(pastedCode, effectiveFilename, effectiveLanguage);
              }}
            >
              {isScanning ? <Loader2 size={15} className="spin" /> : <Play size={15} />}
              Run Security Audit
            </button>
          </div>

          <textarea
            className="field-textarea"
            value={pastedCode}
            onChange={(e) => handlePastedCodeChange(e.target.value)}
            placeholder="Paste source code, .env, HTML, CSS, or package.json here..."
            spellCheck={false}
          />
        </div>
      )}

      {mode === 'upload' && (
        <div className="upload-grid">
          <div
            className={`dropzone ${isDraggingZip ? 'dragging' : ''}`}
            onDragOver={(e) => {
              e.preventDefault();
              setIsDraggingZip(true);
            }}
            onDragLeave={() => setIsDraggingZip(false)}
            onDrop={handleZipDrop}
          >
            <FileArchive size={28} color="var(--accent-primary)" />
            <strong style={{ fontSize: '0.92rem' }}>Upload .zip Archive</strong>
            <span style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
              Extracted in browser memory via JSZip
            </span>
            <input
              ref={zipInputRef}
              type="file"
              accept=".zip,application/zip"
              style={{ display: 'none' }}
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (file) void onAuditZip(file);
                e.target.value = '';
              }}
            />
            <button
              type="button"
              className="btn"
              disabled={isScanning}
              onClick={() => zipInputRef.current?.click()}
            >
              Select .zip File
            </button>
          </div>

          <div className="dropzone">
            <FolderUp size={28} color="var(--accent-primary)" />
            <strong style={{ fontSize: '0.92rem' }}>Upload Project Folder</strong>
            <span style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
              Automatically skips node_modules, .git, dist, and binary files
            </span>
            <input
              ref={folderInputRef}
              type="file"
              multiple
              webkitdirectory=""
              style={{ display: 'none' }}
              onChange={(e) => {
                if (e.target.files && e.target.files.length > 0) {
                  void onAuditFolder(e.target.files);
                }
                e.target.value = '';
              }}
            />
            <button
              type="button"
              className="btn"
              disabled={isScanning}
              onClick={() => folderInputRef.current?.click()}
            >
              Select Folder
            </button>
          </div>
        </div>
      )}

      {mode === 'github' && (
        <form
          className="form-row"
          onSubmit={(e) => {
            e.preventDefault();
            if (githubUrl.trim()) {
              void onAuditGitHub(githubUrl.trim());
            }
          }}
        >
          <input
            type="text"
            className="field-input mono"
            style={{ flex: 1, minWidth: '260px' }}
            value={githubUrl}
            onChange={(e) => setGithubUrl(e.target.value)}
            placeholder="https://github.com/owner/repo or owner/repo"
          />
          <button
            type="submit"
            className="btn btn-primary"
            disabled={isScanning || !githubUrl.trim()}
          >
            {isScanning ? <Loader2 size={15} className="spin" /> : <Github size={15} />}
            {isScanning ? 'Fetching Repo...' : 'Fetch & Audit Repo'}
          </button>
        </form>
      )}

      {errorMessage && (
        <div className="error-banner" role="alert">
          <AlertCircle size={16} />
          <span>{errorMessage}</span>
        </div>
      )}
    </section>
  );
};
