import React from 'react';
import {
  Globe,
  Layers,
  Activity,
  ExternalLink,
  Shield,
  FileCode2,
  Link2,
  AlertTriangle,
} from 'lucide-react';
import type { AuditReport } from '../types/audit';

interface SiteContextCardProps {
  report: AuditReport;
}

const STRATEGY_LABEL: Record<string, string> = {
  direct: 'Direct Browser Fetch',
  'github-raw': 'GitHub Raw Source',
  'local-proxy': 'Local Audit Proxy (Full Headers & HTML)',
};

export const SiteContextCard: React.FC<SiteContextCardProps> = ({ report }) => {
  const liveAudit = report.liveAudit;
  const ctx = liveAudit?.siteContext;

  if (!liveAudit || !ctx) {
    return null;
  }

  const sizeKb = (ctx.htmlBytes / 1024).toFixed(1);
  const strategyText =
    liveAudit.fetchStrategy === 'public-cors-relay'
      ? liveAudit.relayHost
        ? `Public CORS Relay (${liveAudit.relayHost})`
        : 'Public CORS Relay'
      : (liveAudit.fetchStrategy && STRATEGY_LABEL[liveAudit.fetchStrategy]) ||
        'Direct Browser Fetch';

  return (
    <section
      className="glossy-squircle site-context-card"
      aria-label="Website Context and Profile"
    >
      <div className="site-context-header">
        <div className="site-context-title-block">
          <div className="site-context-title-row">
            <Globe size={18} color="var(--accent-primary)" />
            <h2 className="site-context-title">
              {ctx.pageTitle || new URL(liveAudit.finalUrl || liveAudit.targetUrl).hostname}
            </h2>
            <span
              className={`site-protocol-badge ${
                ctx.protocol === 'HTTPS' ? 'is-https' : 'is-http'
              }`}
            >
              {ctx.protocol}
            </span>
            {ctx.httpStatus !== null && (
              <span className="tag-badge mono">HTTP {ctx.httpStatus}</span>
            )}
            {ctx.language && (
              <span className="tag-badge mono">lang: {ctx.language}</span>
            )}
          </div>

          <a
            className="site-context-url mono"
            href={liveAudit.finalUrl || liveAudit.targetUrl}
            target="_blank"
            rel="noopener noreferrer"
          >
            <span>{liveAudit.finalUrl || liveAudit.targetUrl}</span>
            <ExternalLink size={12} />
          </a>

          {ctx.metaDescription && (
            <p className="site-context-desc">{ctx.metaDescription}</p>
          )}
        </div>

        <div className="site-context-meta-badges">
          <span className="tag-badge">{strategyText}</span>
          <span className="tag-badge mono">{sizeKb} KB HTML</span>
        </div>
      </div>

      <div className="plain-callout site-context-summary-box">
        <span className="plain-callout-label">Website Context</span>
        <p className="plain-callout-text">{ctx.contextSummary}</p>
      </div>

      <div className="site-context-metrics mono">
        <div className="site-metric-tile">
          <span className="site-metric-label">
            <FileCode2 size={12} /> Scripts
          </span>
          <strong>
            {ctx.externalScriptCount + ctx.inlineScriptCount} total ({ctx.externalScriptCount} ext ·{' '}
            {ctx.inlineScriptCount} inline)
          </strong>
        </div>

        <div className="site-metric-tile">
          <span className="site-metric-label">
            <Shield size={12} /> Forms &amp; Frames
          </span>
          <strong
            style={{
              color: ctx.insecureFormCount > 0 ? 'var(--sev-critical)' : undefined,
            }}
          >
            {ctx.formCount} form{ctx.formCount === 1 ? '' : 's'}
            {ctx.insecureFormCount > 0 ? ` (${ctx.insecureFormCount} insecure)` : ''} ·{' '}
            {ctx.iframeCount} iframe{ctx.iframeCount === 1 ? '' : 's'}
          </strong>
        </div>

        <div className="site-metric-tile">
          <span className="site-metric-label">
            <Link2 size={12} /> Links
          </span>
          <strong>
            {ctx.internalLinkCount} internal · {ctx.externalLinkCount} external
          </strong>
        </div>

        <div className="site-metric-tile">
          <span className="site-metric-label">
            <Layers size={12} /> Meta CSP &amp; SEO
          </span>
          <strong>
            {ctx.hasMetaCsp ? 'Meta CSP present' : 'No Meta CSP'} ·{' '}
            {ctx.hasViewport ? 'Viewport' : 'No Viewport'}
          </strong>
        </div>
      </div>

      <div className="site-context-tags-grid">
        <div className="site-tag-group">
          <div className="site-tag-heading">
            <Layers size={14} color="var(--accent-primary)" />
            <span>Detected Stack &amp; Platforms</span>
          </div>
          {ctx.detectedStack.length > 0 ? (
            <div className="site-chip-row">
              {ctx.detectedStack.map((tech) => (
                <span key={tech} className="site-chip site-chip--tech">
                  {tech}
                </span>
              ))}
            </div>
          ) : (
            <span className="site-tag-empty">No common framework markers in initial HTML.</span>
          )}
        </div>

        <div className="site-tag-group">
          <div className="site-tag-heading">
            <Activity size={14} color="var(--sev-medium)" />
            <span>Tracking &amp; Analytics Signals</span>
          </div>
          {ctx.trackingSignals.length > 0 ? (
            <div className="site-chip-row">
              {ctx.trackingSignals.map((sig) => (
                <span key={sig} className="site-chip site-chip--tracker">
                  <AlertTriangle size={11} />
                  {sig}
                </span>
              ))}
            </div>
          ) : (
            <span className="site-tag-empty">No common ad/analytics tags detected in HTML.</span>
          )}
        </div>
      </div>

      {ctx.thirdPartyDomains.length > 0 && (
        <div className="site-tag-group">
          <div className="site-tag-heading">
            <Globe size={14} color="var(--text-muted)" />
            <span>Third-Party Domains Connected ({ctx.thirdPartyDomains.length})</span>
          </div>
          <div className="site-chip-row mono">
            {ctx.thirdPartyDomains.map((domain) => (
              <span key={domain} className="site-chip">
                {domain}
              </span>
            ))}
          </div>
        </div>
      )}
    </section>
  );
};
