import React, { useRef, useState } from 'react';
import {
  Code2,
  FolderUp,
  FileArchive,
  Github,
  Globe,
  Info,
  Play,
  ShieldAlert,
  ShieldCheck,
  AlertCircle,
  Loader2,
} from 'lucide-react';
import type { ScannedFile } from '../types/audit';
import { SECURE_DEMO_FILES, VULNERABLE_DEMO_FILES } from './SamplePresets';

type InputMode = 'paste' | 'upload' | 'github' | 'live-url';

interface InputSourcePanelProps {
  isScanning: boolean;
  errorMessage: string | null;
  onAuditFiles: (files: ScannedFile[], sourceLabel: string) => void;
  onAuditZip: (file: File) => Promise<void>;
  onAuditFolder: (files: FileList) => Promise<void>;
  onAuditPasted: (code: string, filename: string) => void;
  onAuditGitHub: (url: string) => Promise<void>;
  onAuditLiveUrl: (url: string) => Promise<void>;
}

const LANGUAGE_TO_DEFAULT_FILENAME: Record<string, string> = {
  ts: 'src/handler.ts',
  tsx: 'src/Component.tsx',
  js: 'src/handler.js',
  jsx: 'src/Component.jsx',
  html: 'index.html',
  json: 'package.json',
  env: '.env',
  sql: 'schema.sql',
};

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
  onAuditFiles,
  onAuditZip,
  onAuditFolder,
  onAuditPasted,
  onAuditGitHub,
  onAuditLiveUrl,
}) => {
  const [mode, setMode] = useState<InputMode>('paste');
  const [language, setLanguage] = useState('ts');
  const [filename, setFilename] = useState('src/handler.ts');
  const [pastedCode, setPastedCode] = useState(DEFAULT_PASTE_SNIPPET);
  const [githubUrl, setGithubUrl] = useState('');
  const [liveUrl, setLiveUrl] = useState('');
  const [isDraggingZip, setIsDraggingZip] = useState(false);

  const zipInputRef = useRef<HTMLInputElement>(null);
  const folderInputRef = useRef<HTMLInputElement>(null);

  const handleLanguageChange = (nextLang: string) => {
    setLanguage(nextLang);
    setFilename(LANGUAGE_TO_DEFAULT_FILENAME[nextLang] ?? `snippet.${nextLang}`);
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
        </div>

        <div className="demo-presets">
          <button
            type="button"
            className="btn btn-danger-outline"
            disabled={isScanning}
            onClick={() => onAuditFiles(VULNERABLE_DEMO_FILES, 'demo:vulnerable-ai-app')}
          >
            <ShieldAlert size={15} />
            Sample: Vulnerable
          </button>
          <button
            type="button"
            className="btn btn-success-outline"
            disabled={isScanning}
            onClick={() => onAuditFiles(SECURE_DEMO_FILES, 'demo:eu-compliant-secure-app')}
          >
            <ShieldCheck size={15} />
            Sample: Secure
          </button>
        </div>
      </div>

      {mode === 'paste' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
          <div className="form-row">
            <label style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', fontWeight: 600 }}>
              Language
              <select
                className="field-select"
                style={{ marginLeft: '0.5rem' }}
                value={language}
                onChange={(e) => handleLanguageChange(e.target.value)}
              >
                <option value="ts">TypeScript (.ts)</option>
                <option value="tsx">React TSX (.tsx)</option>
                <option value="js">JavaScript (.js)</option>
                <option value="jsx">React JSX (.jsx)</option>
                <option value="html">HTML (.html)</option>
                <option value="json">package.json (.json)</option>
                <option value="env">Environment (.env)</option>
                <option value="sql">SQL (.sql)</option>
              </select>
            </label>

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
              onClick={() => onAuditPasted(pastedCode, filename.trim() || 'snippet.ts')}
            >
              {isScanning ? <Loader2 size={15} className="spin" /> : <Play size={15} />}
              Run Security Audit
            </button>
          </div>

          <textarea
            className="field-textarea"
            value={pastedCode}
            onChange={(e) => setPastedCode(e.target.value)}
            placeholder="Paste source code, .env, HTML, or package.json here..."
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
              placeholder="https://example.com"
            />
            <button
              type="submit"
              className="btn btn-primary"
              disabled={isScanning || !liveUrl.trim()}
            >
              {isScanning ? <Loader2 size={15} className="spin" /> : <Globe size={15} />}
              {isScanning ? 'Inspecting Live URL...' : 'Audit Live URL'}
            </button>
          </form>

          <div className="live-url-note">
            <Info size={16} className="live-url-note-icon" />
            <div>
              <strong>Direct Browser Inspection (CORS Applies):</strong>{' '}
              Requests run directly from your browser via unauthenticated <code>fetch()</code>.
              Accessible HTML, CORS-readable scripts/stylesheets, exposed security headers, and
              same-origin links are audited locally. When browser CORS (
              <code>Access-Control-Allow-Origin</code> /{' '}
              <code>Access-Control-Expose-Headers</code>) restricts deeper HTML, script, asset, or
              header inspection, the report explicitly detects and displays those limitations
              instead of failing silently.
            </div>
          </div>
        </div>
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
