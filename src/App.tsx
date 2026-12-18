import React, { useEffect, useState } from 'react';
import {
  Shield,
  Sun,
  Moon,
  Download,
  FileJson,
  FileText,
  Github,
} from 'lucide-react';
import type { AuditReport, EUStandard, ScannedFile, Severity } from './types/audit';
import {
  runAudit,
  loadZipFile,
  loadFolderFiles,
  loadPastedCode,
  loadPublicGitHubRepo,
  loadLiveWebsiteUrl,
  exportReportAsJson,
  exportReportAsMarkdown,
} from './engine';
import { ALL_RULES } from './rules';
import { SPATIAL_3D_CONFIG } from './config/spatial3dTypes';
import { Spatial3DStage } from './components/Spatial3DStage';
import { AuthorWatermark } from './components/AuthorWatermark';
import { InputSourcePanel } from './components/InputSourcePanel';
import { ScoreGauge } from './components/ScoreGauge';
import { SiteContextCard } from './components/SiteContextCard';
import { ComplianceBreakdown } from './components/ComplianceBreakdown';
import { VulnerabilityInspector } from './components/VulnerabilityInspector';

function triggerFileDownload(filename: string, content: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  URL.revokeObjectURL(url);
}

function isGitHubRepoUrl(rawUrl: string): boolean {
  try {
    const u = new URL(rawUrl.trim().startsWith('http') ? rawUrl.trim() : `https://${rawUrl.trim()}`);
    if (u.hostname !== 'github.com' && u.hostname !== 'www.github.com') {
      return false;
    }
    const parts = u.pathname.split('/').filter(Boolean);
    // Route /owner/repo or /owner/repo/tree/... to GitHub repo loader (leave /blob/ for raw file check)
    return parts.length >= 2 && parts[2] !== 'blob';
  } catch {
    return false;
  }
}

export function App(): React.ReactElement {
  const [theme, setTheme] = useState<'dark' | 'light'>('dark');
  const [report, setReport] = useState<AuditReport | null>(null);
  const [isScanning, setIsScanning] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [severityFilter, setSeverityFilter] = useState<Severity | 'ALL'>('ALL');
  const [standardFilter, setStandardFilter] = useState<EUStandard | 'ALL'>('ALL');

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
  }, [theme]);

  const executeAudit = (files: ScannedFile[], sourceLabel: string) => {
    if (files.length === 0) {
      setErrorMessage('No scannable text/source files were found in the selected input.');
      return;
    }
    const nextReport = runAudit(files, ALL_RULES, sourceLabel);
    setReport(nextReport);
    setSeverityFilter('ALL');
    setStandardFilter('ALL');
    setErrorMessage(null);
  };

  const handleAuditPasted = (
    code: string,
    filename: string,
    language?: ScannedFile['language'],
  ) => {
    setErrorMessage(null);
    const files = loadPastedCode(code, filename, language);
    executeAudit(files, `paste:${filename}`);
  };

  const handleAuditZip = async (file: File) => {
    setIsScanning(true);
    setErrorMessage(null);
    try {
      const files = await loadZipFile(file);
      executeAudit(files, `zip:${file.name}`);
    } catch (err) {
      setErrorMessage(
        err instanceof Error ? err.message : 'Failed to extract .zip archive.',
      );
    } finally {
      setIsScanning(false);
    }
  };

  const handleAuditFolder = async (fileList: FileList) => {
    setIsScanning(true);
    setErrorMessage(null);
    try {
      const files = await loadFolderFiles(fileList);
      executeAudit(files, 'folder:local-upload');
    } catch (err) {
      setErrorMessage(
        err instanceof Error ? err.message : 'Failed to read folder files.',
      );
    } finally {
      setIsScanning(false);
    }
  };

  const handleAuditGitHub = async (url: string) => {
    setIsScanning(true);
    setErrorMessage(null);
    try {
      const result = await loadPublicGitHubRepo(url);
      executeAudit(result.files, result.sourceLabel);
    } catch (err) {
      setErrorMessage(
        err instanceof Error ? err.message : 'Failed to fetch public GitHub repository.',
      );
    } finally {
      setIsScanning(false);
    }
  };

  const handleAuditLiveUrl = async (url: string) => {
    if (isGitHubRepoUrl(url)) {
      await handleAuditGitHub(url);
      return;
    }

    setIsScanning(true);
    setErrorMessage(null);
    try {
      const result = await loadLiveWebsiteUrl(url);
      const nextReport = runAudit(result.files, ALL_RULES, result.sourceLabel, {
        liveAudit: result.liveAudit,
      });
      setReport(nextReport);
      setSeverityFilter('ALL');
      setStandardFilter('ALL');
      setErrorMessage(null);
    } catch (err) {
      setErrorMessage(
        err instanceof Error
          ? err.message
          : 'Invalid website URL. Provide an http:// or https:// URL.',
      );
    } finally {
      setIsScanning(false);
    }
  };

  const handleExportJson = () => {
    if (!report) return;
    const slug =
      report.sourceLabel
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, '-')
        .replace(/^-|-$/g, '') || 'audit';
    triggerFileDownload(
      `eu-audit-${slug}.json`,
      exportReportAsJson(report),
      'application/json;charset=utf-8',
    );
  };

  const handleExportMarkdown = () => {
    if (!report) return;
    const slug =
      report.sourceLabel
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, '-')
        .replace(/^-|-$/g, '') || 'audit';
    triggerFileDownload(
      `eu-audit-${slug}.md`,
      exportReportAsMarkdown(report),
      'text/markdown;charset=utf-8',
    );
  };

  const activeBackdrop = SPATIAL_3D_CONFIG.ambientBackdrops[theme];

  return (
    <div className="app-shell">
      <div
        className="spatial-ambient-backdrop"
        style={{ background: activeBackdrop }}
        aria-hidden="true"
      />

      <AuthorWatermark theme={theme} />

      <div className="floating-nav-wrap">
        <header className="apple-floating-nav">
          <div className="brand">
            <div className="brand-icon">
              <Shield size={18} />
            </div>
            <div>
              <h1 className="brand-title">EU Website Auditor</h1>
              <div className="brand-meta">GDPR • CRA • NIS2 • PSD2</div>
            </div>
          </div>

          <div className="header-actions">
            {report && (
              <>
                <button
                  type="button"
                  className="btn"
                  onClick={handleExportJson}
                  title="Download JSON Audit Report"
                >
                  <FileJson size={14} />
                  JSON
                </button>
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={handleExportMarkdown}
                  title="Download Markdown Audit Report"
                >
                  <FileText size={14} />
                  <Download size={13} />
                  Markdown
                </button>
              </>
            )}

            <a
              className="btn btn-icon"
              href="https://github.com/Zain5hah/eu-website-auditor"
              target="_blank"
              rel="noopener noreferrer"
              aria-label="View repository on GitHub"
              title="View repository on GitHub"
            >
              <Github size={16} />
            </a>

            <button
              type="button"
              className="btn theme-toggle-pill"
              aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
              title={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
              onClick={() => setTheme((prev) => (prev === 'dark' ? 'light' : 'dark'))}
            >
              {theme === 'dark' ? <Sun size={15} /> : <Moon size={15} />}
              <span>{theme === 'dark' ? 'White' : 'Dark'}</span>
            </button>
          </div>
        </header>
      </div>

      <main className="main-container">
        <Spatial3DStage report={report} theme={theme} isScanning={isScanning} />

        <InputSourcePanel
          isScanning={isScanning}
          errorMessage={errorMessage}
          onAuditZip={handleAuditZip}
          onAuditFolder={handleAuditFolder}
          onAuditPasted={handleAuditPasted}
          onAuditGitHub={handleAuditGitHub}
          onAuditLiveUrl={handleAuditLiveUrl}
        />

        {report && (
          <div className="results-stack" key={`${report.timestamp}-${report.sourceLabel}`}>
            <div className="summary-grid">
              <ScoreGauge
                report={report}
                isScanning={isScanning}
                activeSeverity={severityFilter}
                onSelectSeverity={setSeverityFilter}
              />
              <ComplianceBreakdown
                report={report}
                activeStandard={standardFilter}
                onSelectStandard={setStandardFilter}
              />
            </div>

            <SiteContextCard report={report} />

            <VulnerabilityInspector
              findings={report.findings}
              liveAudit={report.liveAudit}
              filesScanned={report.filesScanned}
              severityFilter={severityFilter}
              standardFilter={standardFilter}
              onSeverityChange={setSeverityFilter}
              onStandardChange={setStandardFilter}
            />
          </div>
        )}
      </main>

      <footer className="app-footer">
        <span>
          EU Website Auditor • {ALL_RULES.length} EU &amp; OWASP rule units active.
        </span>
        <span>GDPR Art. 25/32 • EU Cyber Resilience Act • NIS2 • PSD2</span>
      </footer>
    </div>
  );
}

export default App;
