import type { AuditReport } from '../types/audit';

/**
 * Serializes an `AuditReport` into formatted JSON.
 */
export function exportReportAsJson(report: AuditReport): string {
  return JSON.stringify(report, null, 2);
}

/**
 * Formats an `AuditReport` into a structured Markdown security & EU compliance report.
 */
export function exportReportAsMarkdown(report: AuditReport): string {
  const lines: string[] = [];

  lines.push(`# EU-Standard Website Security & Compliance Audit Report`);
  lines.push('');
  lines.push(`- **Source:** \`${report.sourceLabel}\``);
  lines.push(`- **Timestamp:** ${report.timestamp}`);
  lines.push(`- **Score:** ${report.score}/100 (**Grade ${report.grade}**)`);
  lines.push(`- **Files Scanned:** ${report.filesScanned} (${report.totalLinesScanned} lines)`);
  lines.push(`- **Duration:** ${report.durationMs} ms`);
  lines.push('');

  lines.push(`## Severity Summary`);
  lines.push('');
  lines.push(`| Severity | Count |`);
  lines.push(`| --- | ---: |`);
  lines.push(`| CRITICAL | ${report.severityCounts.CRITICAL} |`);
  lines.push(`| HIGH | ${report.severityCounts.HIGH} |`);
  lines.push(`| MEDIUM | ${report.severityCounts.MEDIUM} |`);
  lines.push(`| LOW | ${report.severityCounts.LOW} |`);
  lines.push('');

  lines.push(`## EU Regulatory Compliance Breakdown`);
  lines.push('');
  lines.push(`| EU Standard | Total | Critical | High | Medium | Low |`);
  lines.push(`| --- | ---: | ---: | ---: | ---: | ---: |`);
  for (const row of report.complianceBreakdown) {
    lines.push(
      `| ${row.euStandard} | ${row.total} | ${row.critical} | ${row.high} | ${row.medium} | ${row.low} |`,
    );
  }
  lines.push('');

  lines.push(`## Link Graph & Package Integrity`);
  lines.push('');
  lines.push(
    `- **Link Graph:** ${report.linkGraph.totalLinksChecked} links checked, ${report.linkGraph.brokenInternalLinks} broken internal, ${report.linkGraph.mixedContentLinks} mixed-content, ${report.linkGraph.insecureExternalLinks} insecure external`,
  );
  lines.push(
    `- **Package Audit:** ${report.packageAudit.packagesChecked} packages checked, ${report.packageAudit.typosquattedPackages} typosquatted, ${report.packageAudit.suspiciousPackages} suspicious/undeclared, ${report.packageAudit.unpinnedVersions} unpinned`,
  );
  lines.push('');

  if (report.liveAudit) {
    const live = report.liveAudit;
    lines.push(`## Live Website / CORS Inspection`);
    lines.push('');
    lines.push(`- **Target URL:** \`${live.targetUrl}\``);
    lines.push(`- **Final URL:** \`${live.finalUrl}\``);
    if (live.fetchStrategy) {
      lines.push(`- **Fetch Strategy:** \`${live.fetchStrategy}\`${live.relayHost ? ` (${live.relayHost})` : ''}`);
    }
    lines.push(`- **CORS Status:** \`${live.corsStatus}\` (Blocked: ${live.corsBlocked ? 'Yes' : 'No'})`);
    lines.push(`- **Summary:** ${live.summaryMessage}`);
    if (live.siteContext) {
      const ctx = live.siteContext;
      lines.push('');
      lines.push(`### Website Context`);
      if (ctx.pageTitle) lines.push(`- **Page Title:** ${ctx.pageTitle}`);
      if (ctx.metaDescription) lines.push(`- **Description:** ${ctx.metaDescription}`);
      lines.push(`- **Protocol:** ${ctx.protocol}${ctx.language ? ` | **Language:** ${ctx.language}` : ''}`);
      if (ctx.detectedStack.length > 0) {
        lines.push(`- **Detected Stack:** ${ctx.detectedStack.join(', ')}`);
      }
      if (ctx.trackingSignals.length > 0) {
        lines.push(`- **Tracking Signals:** ${ctx.trackingSignals.join(', ')}`);
      }
      if (ctx.thirdPartyDomains.length > 0) {
        lines.push(`- **Third-Party Domains (${ctx.thirdPartyDomains.length}):** ${ctx.thirdPartyDomains.join(', ')}`);
      }
      lines.push(`- **Context Summary:** ${ctx.contextSummary}`);
      lines.push('');
    }
    lines.push(
      `- **Live Link Probes:** ${live.probedLinks} probed, ${live.probedBrokenLinks} broken (HTTP >= 400), ${live.corsBlockedLinks} CORS/network blocked`,
    );
    if (live.corsRestrictedHeaders.length > 0) {
      lines.push(
        `- **CORS-Restricted / Unexposed Headers:** ${live.corsRestrictedHeaders.map((h) => `\`${h}\``).join(', ')}`,
      );
    }
    if (live.blockedAssets.length > 0) {
      lines.push(
        `- **CORS-Blocked Assets (${live.blockedAssets.length}):** ${live.blockedAssets.map((a) => `\`${a}\``).join(', ')}`,
      );
    }
    if (live.accessibleHeaders.length > 0) {
      lines.push('');
      lines.push(`| Header | Status | Value |`);
      lines.push(`| --- | --- | --- |`);
      for (const h of live.accessibleHeaders) {
        lines.push(`| ${h.name} | ${h.status} | ${h.value ? `\`${h.value}\`` : '—'} |`);
      }
    }
    lines.push('');
  }

  lines.push(`## Findings (${report.findings.length})`);
  lines.push('');

  if (report.findings.length === 0) {
    lines.push(`No security or compliance findings detected.`);
  } else {
    for (const f of report.findings) {
      lines.push(`### [${f.severity}] ${f.title} (${f.ruleId})`);
      lines.push(`- **File:** \`${f.filePath}:${f.line}\``);
      lines.push(`- **EU Standard:** ${f.euStandard} | **OWASP ASVS:** ${f.owaspAsvs}`);
      lines.push(`- **Snippet:** \`${f.snippet}\``);
      lines.push(`- **Exploit Scenario:** ${f.exploitScenario}`);
      lines.push(`- **Remediation:** ${f.remediationSummary}`);
      lines.push('');
      lines.push('```ts');
      lines.push(f.fixCode);
      lines.push('```');
      lines.push('');
    }
  }

  return lines.join('\n');
}

/**
 * Triggers a client-side browser download for the audit report in JSON or Markdown format.
 */
export function downloadReport(report: AuditReport, format: 'json' | 'markdown'): void {
  const isJson = format === 'json';
  const content = isJson ? exportReportAsJson(report) : exportReportAsMarkdown(report);
  const mimeType = isJson ? 'application/json;charset=utf-8' : 'text/markdown;charset=utf-8';
  const extension = isJson ? 'json' : 'md';
  const slug = report.sourceLabel
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-|-$/g, '') || 'audit';

  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = `eu-audit-${slug}.${extension}`;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  URL.revokeObjectURL(url);
}
