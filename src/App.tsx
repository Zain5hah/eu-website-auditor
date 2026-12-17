import React, { useEffect, useState } from 'react';
import {
  Shield,
  Sun,
  Moon,
  Download,
  FileJson,
  FileText,
  Lock,
  Github,
  Cpu,
  Globe,
  Link2,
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
import { InputSourcePanel } from './components/InputSourcePanel';
import { ScoreGauge } from './components/ScoreGauge';
import { ComplianceBreakdown } from './components/ComplianceBreakdown';
import { VulnerabilityInspector } from './components/VulnerabilityInspector';
import { VULNERABLE_DEMO_FILES } from './components/SamplePresets';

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

export function App(): React.ReactElement {
  const [theme, setTheme] = useState<'dark' | 'light'>('dark');
  const [report, setReport] = useState<AuditReport | null>(() =>
    runAudit(VULNERABLE_DEMO_FILES, ALL_RULES, 'demo:vulnerable-ai-app'),
  );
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

  const handleAuditPasted = (code: string, filename: string) => {
    setErrorMessage(null);
    const files = loadPastedCode(code, filename);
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
        err instanceof Error ? err.message : 'Invalid website URL. Provide an http:// or https:// URL.',
      );
    } finally {
      setIsScanning(false);
    }
  };

  const handleExportJson = () => {
    if (!report) return;
    const slug = report.sourceLabel.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'audit';
    triggerFileDownload(
      `eu-audit-${slug}.json`,
      exportReportAsJson(report),
      'application/json;charset=utf-8',
    );
  };

  const handleExportMarkdown = () => {
    if (!report) return;
    const slug = report.sourceLabel.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'audit';
    triggerFileDownload(
      `eu-audit-${slug}.md`,
      exportReportAsMarkdown(report),
      'text/markdown;charset=utf-8',
    );
  };

  return (
    <div className="app-shell">
      <div className="ambient-canvas" aria-hidden="true">
        <div className="ambient-orb ambient-orb--1" />
        <div className="ambient-orb ambient-orb--2" />
        <div className="ambient-orb ambient-orb--3" />
        <div className="ambient-grid" />
      </div>

      <header className="app-header">
        <div className="header-inner">
          <div className="brand">
            <div className="brand-icon">
              <Shield size={22} />
            </div>
            <div>
              <h1 className="brand-title">EU-Standard Zero-API Website Auditor</h1>
              <div className="brand-subtitle">
                <span className="zero-api-badge">
                  <span className="live-dot" aria-hidden="true" />
                  <Lock size={10} />
                  ZERO API KEYS • 100% LOCAL
                </span>
                <span>GDPR Art. 25/32 • EU CRA • NIS2 • PSD2 • OWASP ASVS</span>
              </div>
            </div>
          </div>

          <div className="header-actions">
            <a
              className="btn"
              href="https://github.com/Zain5hah/eu-website-auditor"
              target="_blank"
              rel="noopener noreferrer"
              title="View open-source repository on GitHub"
            >
              <Github size={15} />
              GitHub
            </a>
            {report && (
              <>
                <button
                  type="button"
                  className="btn"
                  onClick={handleExportJson}
                  title="Download JSON Audit Report"
                >
                  <FileJson size={15} />
                  Download JSON Report
                </button>
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={handleExportMarkdown}
                  title="Download Markdown Audit Report"
                >
                  <FileText size={15} />
                  <Download size={14} />
                  Download Markdown Report
                </button>
              </>
            )}
            <button
              type="button"
              className="btn btn-icon"
              aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
              title={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
              onClick={() => setTheme((prev) => (prev === 'dark' ? 'light' : 'dark'))}
            >
              {theme === 'dark' ? <Sun size={17} /> : <Moon size={17} />}
            </button>
          </div>
        </div>
      </header>

      <main className="main-container">
        <section className="card hero-banner" aria-label="Auditor Overview">
          <div className="hero-copy">
            <span className="hero-kicker">Deterministic EU Security &amp; Compliance Engine</span>
            <h2 className="hero-headline">
              Audit AI-generated websites, source repos, and live URLs with zero AI or API keys
            </h2>
            <p className="hero-desc">
              Runs 100% locally in your browser via Acorn AST parsing, lexical rules, link-graph checks, and supply-chain verification.
            </p>
          </div>
          <div className="hero-pills">
            <span className="hero-pill">
              <Cpu size={13} color="var(--accent-primary)" />
              {ALL_RULES.length} EU/OWASP Rule Units
            </span>
            <span className="hero-pill">
              <Link2 size={13} color="var(--accent-secondary)" />
              Link &amp; Package Graph
            </span>
            <span className="hero-pill">
              <Globe size={13} color="var(--status-pass)" />
              Live URL CORS Transparency
            </span>
          </div>
        </section>

        <InputSourcePanel
          isScanning={isScanning}
          errorMessage={errorMessage}
          onAuditFiles={executeAudit}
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
        <span>Deterministic AST, regex, link-graph, package-integrity &amp; client-side live-URL engine ({ALL_RULES.length} EU rule units active).</span>
        <span>All analysis runs locally in your browser — zero AI models, zero API keys, zero proxy servers.</span>
      </footer>
    </div>
  );
}

export default App;
