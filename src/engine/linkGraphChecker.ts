import type {
  AuditFinding,
  LinkGraphSummary,
  LiveAuditMetadata,
  LiveBrokenLinkDetail,
  ScannedFile,
} from '../types/audit';
import {
  maskHtmlToInlineScriptsPreserveLines,
  stripCommentsInsideHtmlScriptsPreserveLines,
  stripCommentsPreserveLines,
} from '../rules/shared';
import { findRegexMatches, getLineAndColumn, getSnippet } from './astParser';
import { normalizePath } from './folderLoader';

export interface CheckLinkGraphOptions {
  mode?: 'source' | 'live-url';
  liveAudit?: LiveAuditMetadata;
  liveBrokenLinks?: LiveBrokenLinkDetail[];
}

const IGNORED_HTTP_HOSTS = [
  'http://localhost',
  'http://127.0.0.1',
  'http://0.0.0.0',
  'http://[::1]',
  'http://www.w3.org',
  'http://w3.org',
  'http://schema.org',
  'http://xmlns.com',
  'http://purl.org',
];

const ROUTE_FILE_CANDIDATES = (cleanTarget: string): string[] => {
  const noLeading = cleanTarget.replace(/^\/+/, '');
  if (!noLeading) {
    return ['index.html', 'public/index.html', 'src/pages/index.tsx', 'src/pages/index.jsx', 'src/app/page.tsx', 'src/app/page.jsx'];
  }
  return [
    noLeading,
    `public/${noLeading}`,
    `src/${noLeading}`,
    `${noLeading}.html`,
    `public/${noLeading}.html`,
    `${noLeading}/index.html`,
    `public/${noLeading}/index.html`,
    `src/pages/${noLeading}.tsx`,
    `src/pages/${noLeading}.jsx`,
    `src/pages/${noLeading}.ts`,
    `src/pages/${noLeading}.js`,
    `src/pages/${noLeading}/index.tsx`,
    `src/pages/${noLeading}/index.jsx`,
    `src/app/${noLeading}/page.tsx`,
    `src/app/${noLeading}/page.jsx`,
    `app/${noLeading}/page.tsx`,
    `app/${noLeading}/page.jsx`,
  ];
};

function resolveRelativePath(fromFile: string, target: string): string {
  const dirParts = normalizePath(fromFile).split('/').slice(0, -1);
  const targetParts = target.split('/');

  for (const part of targetParts) {
    if (!part || part === '.') continue;
    if (part === '..') {
      dirParts.pop();
    } else {
      dirParts.push(part);
    }
  }
  return dirParts.join('/');
}

function isIgnoredHttpUrl(url: string): boolean {
  const lower = url.toLowerCase();
  return IGNORED_HTTP_HOSTS.some(
    (prefix) =>
      lower === prefix ||
      lower.startsWith(`${prefix}/`) ||
      lower.startsWith(`${prefix}:`),
  );
}

function stripQueryAndHash(target: string): string {
  return target.split('#')[0].split('?')[0].trim();
}

function hasFileExtension(path: string): boolean {
  const lastSegment = path.split('/').pop() ?? '';
  return /\.[a-z0-9]{1,8}$/i.test(lastSegment);
}

function stripCssCommentsPreserveLines(content: string): string {
  const out: string[] = [];
  let i = 0;
  const len = content.length;
  let inSingle = false;
  let inDouble = false;

  while (i < len) {
    const ch = content[i];
    const next = content[i + 1] ?? '';

    if (inSingle) {
      out.push(ch);
      if (ch === '\\' && i + 1 < len) {
        out.push(next);
        i += 2;
        continue;
      }
      if (ch === "'" || ch === '\n') inSingle = false;
      i++;
      continue;
    }

    if (inDouble) {
      out.push(ch);
      if (ch === '\\' && i + 1 < len) {
        out.push(next);
        i += 2;
        continue;
      }
      if (ch === '"' || ch === '\n') inDouble = false;
      i++;
      continue;
    }

    if (ch === '/' && next === '*') {
      out.push('  ');
      i += 2;
      while (i < len && !(content[i] === '*' && content[i + 1] === '/')) {
        out.push(content[i] === '\n' ? '\n' : ' ');
        i++;
      }
      if (i < len) {
        out.push('  ');
        i += 2;
      }
      continue;
    }

    if (ch === "'") inSingle = true;
    else if (ch === '"') inDouble = true;

    out.push(ch);
    i++;
  }

  return out.join('');
}

function stripCommentsForLinkCheck(file: ScannedFile): string {
  if (file.language === 'html') {
    return stripCommentsInsideHtmlScriptsPreserveLines(file.content);
  }
  if (file.language === 'css') {
    return stripCssCommentsPreserveLines(file.content);
  }
  if (['ts', 'tsx', 'js', 'jsx'].includes(file.language)) {
    return stripCommentsPreserveLines(file.content);
  }
  return file.content;
}

/**
 * Checks internal link integrity, mixed-content (`http://`), `javascript:` XSS URIs,
 * and insecure external links (`target="_blank"` without `noopener`, `http://` scripts/forms/iframes).
 */
export function checkLinkGraph(
  files: ScannedFile[],
  options: CheckLinkGraphOptions = {},
): {
  findings: AuditFinding[];
  summary: LinkGraphSummary;
} {
  const mode = options.mode ?? 'source';
  const findings: AuditFinding[] = [];
  const filePathSet = new Set(files.map((f) => normalizePath(f.path).toLowerCase()));
  const declaredRoutes = new Set<string>();

  // Collect declared SPA routes (<Route path="/foo"> or path: '/foo')
  if (mode === 'source') {
    for (const f of files) {
      if (f.language === 'ts' || f.language === 'tsx' || f.language === 'js' || f.language === 'jsx') {
        const cleanedCode = stripCommentsPreserveLines(f.content);
        for (const m of findRegexMatches(cleanedCode, /\bpath\s*[:=]\s*['"](\/[^'"]*)['"]/g)) {
          if (m.groups[0]) {
            declaredRoutes.add(stripQueryAndHash(m.groups[0]).toLowerCase());
          }
        }
      }
    }
  }

  let totalLinksChecked = 0;
  let brokenInternalLinks = 0;
  let mixedContentLinks = 0;
  let insecureExternalLinks = 0;
  let findingCounter = 0;

  const nextId = (suffix: string) => `link-graph-${++findingCounter}-${suffix}`;

  if (
    mode === 'live-url' &&
    options.liveAudit?.targetUrl &&
    options.liveAudit.targetUrl.toLowerCase().startsWith('http://') &&
    !isIgnoredHttpUrl(options.liveAudit.targetUrl)
  ) {
    totalLinksChecked++;
    mixedContentLinks++;
    insecureExternalLinks++;
    findings.push({
      id: nextId('insecure-primary-http'),
      ruleId: 'LINK-002',
      unitName: 'Link Graph Checker',
      title: 'Live website URL uses unencrypted HTTP instead of HTTPS',
      severity: 'HIGH',
      owaspAsvs: 'V9.1.1',
      euStandard: 'GDPR Art. 25/32',
      category: 'link-graph',
      filePath: files[0]?.path || options.liveAudit.targetUrl,
      line: 1,
      column: 0,
      snippet: options.liveAudit.targetUrl,
      exploitScenario:
        'Serving a website over unencrypted HTTP exposes user traffic, cookies, and form submissions to interception and active MITM tampering.',
      fixCode: options.liveAudit.targetUrl.replace(/^http:\/\//i, 'https://'),
      remediationSummary:
        'Serve the site exclusively over HTTPS with HSTS enabled and redirect HTTP requests to HTTPS.',
    });
  }

  const targetFiles = files.filter((f) =>
    ['html', 'tsx', 'jsx', 'ts', 'js', 'css'].includes(f.language),
  );

  for (const file of targetFiles) {
    const content = stripCommentsForLinkCheck(file);

    // 1. Check <a ... target="_blank"> / <Link ... target="_blank"> without rel="noopener"
    if (['html', 'tsx', 'jsx'].includes(file.language)) {
      const anchorRegex = /<(?:a|Link)\b([^>]*)>/gi;
      for (const m of findRegexMatches(content, anchorRegex)) {
        const attrs = m.groups[0] ?? '';
        if (/target\s*=\s*['"]_blank['"]/i.test(attrs)) {
          totalLinksChecked++;
          const relMatch = /\brel\s*=\s*['"]([^'"]*)['"]/i.exec(attrs);
          const relValue = relMatch?.[1]?.toLowerCase() ?? '';
          if (!relValue.includes('noopener')) {
            insecureExternalLinks++;
            findings.push({
              id: nextId('tabnabbing'),
              ruleId: 'LINK-003',
              unitName: 'Link Graph Checker',
              title: 'External link with target="_blank" missing rel="noopener noreferrer"',
              severity: 'MEDIUM',
              owaspAsvs: 'V14.4.3',
              euStandard: 'EU Cyber Resilience Act',
              category: 'link-graph',
              filePath: file.path,
              line: m.line,
              column: m.column,
              snippet: getSnippet(file.content, m.line),
              exploitScenario:
                'A newly opened tab can access window.opener and redirect the originating page to a phishing site (reverse tabnabbing).',
              fixCode: '<a href="https://example.com" target="_blank" rel="noopener noreferrer">',
              remediationSummary:
                'Add rel="noopener noreferrer" to every anchor or Link element using target="_blank".',
            });
          }
        }
      }
    }

    // 2. Check mixed-content & insecure http:// scripts/forms/iframes/links/fetch/axios/xhr
    const seenHttpEndpoints = new Set<string>();
    const httpRegex =
      /((?:src|href|action)\s*=\s*['"]|(?:fetch|axios(?:\.(?:get|post|put|patch|delete|request))?|\.\s*open)\s*\(\s*(?:['"`](?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)['"`]\s*,\s*)?['"`]|url\s*\(\s*['"]?)(http:\/\/[^\s'"`)]+)/gi;
    for (const m of findRegexMatches(content, httpRegex)) {
      const prefix = (m.groups[0] ?? '').toLowerCase();
      const url = m.groups[1] ?? '';
      if (!url || isIgnoredHttpUrl(url)) {
        continue;
      }

      seenHttpEndpoints.add(`${m.line}:${url.toLowerCase()}`);
      totalLinksChecked++;
      mixedContentLinks++;

      const lineText = getSnippet(content, m.line, 240);
      const trimmedPrefix = prefix.trim();
      const isActiveContent =
        /<(?:script|iframe|form|embed|object)\b/i.test(lineText) ||
        trimmedPrefix.startsWith('action=') ||
        /^(?:fetch|axios|\.\s*open)\b/i.test(trimmedPrefix);

      if (isActiveContent) {
        insecureExternalLinks++;
      }

      findings.push({
        id: nextId('mixed-content'),
        ruleId: isActiveContent ? 'LINK-002' : 'LINK-004',
        unitName: 'Link Graph Checker',
        title: isActiveContent
          ? 'Insecure HTTP active resource or form submission (MITM risk)'
          : 'Mixed-content HTTP URL detected',
        severity: isActiveContent ? 'HIGH' : 'MEDIUM',
        owaspAsvs: 'V9.1.1',
        euStandard: 'GDPR Art. 25/32',
        category: 'link-graph',
        filePath: file.path,
        line: m.line,
        column: m.column,
        snippet: getSnippet(file.content, m.line),
        exploitScenario: isActiveContent
          ? 'An attacker on the network can intercept and tamper with unencrypted HTTP scripts, frames, API requests, or form submissions.'
          : 'Loading assets over unencrypted HTTP on an HTTPS site exposes users to passive eavesdropping and active content injection.',
        fixCode: m.match.replace(/http:\/\//i, 'https://'),
        remediationSummary: 'Upgrade the URL to https:// to enforce encrypted transport.',
      });
    }

    // 2a. Check cleartext http:// API endpoint literals in JS/TS and inline <script> blocks
    const jsEndpointContent = ['ts', 'tsx', 'js', 'jsx'].includes(file.language)
      ? content
      : file.language === 'html'
        ? maskHtmlToInlineScriptsPreserveLines(file.content)
        : '';

    if (jsEndpointContent) {
      const jsHttpLiteralRegex =
        /(['"`])(http:\/\/[a-z0-9.-]+\.[a-z]{2,}(?::\d+)?(?:\/[^\s'"`]*)?)\1/gi;
      for (const m of findRegexMatches(jsEndpointContent, jsHttpLiteralRegex)) {
        const url = m.groups[1] ?? '';
        if (!url || isIgnoredHttpUrl(url)) {
          continue;
        }
        const before = jsEndpointContent.slice(Math.max(0, m.index - 24), m.index);
        if (/\b(?:src|href|action|to)\s*=\s*$/i.test(before)) {
          continue;
        }
        const dedupeKey = `${m.line}:${url.toLowerCase()}`;
        if (seenHttpEndpoints.has(dedupeKey)) {
          continue;
        }
        seenHttpEndpoints.add(dedupeKey);

        totalLinksChecked++;
        mixedContentLinks++;
        insecureExternalLinks++;

        findings.push({
          id: nextId('mixed-content-js-api'),
          ruleId: 'LINK-002',
          unitName: 'Link Graph Checker',
          title: 'Insecure HTTP API endpoint or active request in JavaScript (MITM risk)',
          severity: 'HIGH',
          owaspAsvs: 'V9.1.1',
          euStandard: 'GDPR Art. 25/32',
          category: 'link-graph',
          filePath: file.path,
          line: m.line,
          column: m.column,
          snippet: getSnippet(file.content, m.line),
          exploitScenario:
            'Calling or configuring an unencrypted http:// API endpoint in JavaScript exposes tokens, user data, and responses to interception and active MITM tampering.',
          fixCode: m.match.replace(/http:\/\//i, 'https://'),
          remediationSummary:
            'Upgrade all JavaScript API endpoints and fetch/XHR/axios URLs to https://.',
        });
      }
    }

    // 2b. Check javascript: XSS URIs in href/to/src/action attributes
    if (['html', 'tsx', 'jsx', 'ts', 'js'].includes(file.language)) {
      const jsUriRegex = /\b(?:href|to|src|action)\s*=\s*(?:"\s*(javascript:[^"]*)"|'\s*(javascript:[^']*)')/gi;
      for (const m of findRegexMatches(content, jsUriRegex)) {
        const jsUri = (m.groups[0] ?? m.groups[1] ?? '').trim();
        if (!jsUri) continue;
        totalLinksChecked++;
        insecureExternalLinks++;
        findings.push({
          id: nextId('javascript-uri'),
          ruleId: 'LINK-005',
          unitName: 'Link Graph Checker',
          title: 'Dangerous javascript: URI enables DOM XSS execution',
          severity: 'HIGH',
          owaspAsvs: 'V5.3.3',
          euStandard: 'EU Cyber Resilience Act',
          category: 'link-graph',
          filePath: file.path,
          line: m.line,
          column: m.column,
          snippet: getSnippet(file.content, m.line),
          exploitScenario:
            'javascript: URIs execute arbitrary JavaScript in the page origin when activated, enabling DOM XSS and session or data theft.',
          fixCode: '<button type="button" onClick={handleAction}>Action</button>',
          remediationSummary:
            'Replace javascript: URIs with safe event handlers or validated http(s)/relative navigation links.',
        });
      }
    }

    // 3. Check internal links (href, to, src) for broken references (source mode only)
    if (mode === 'source' && ['html', 'tsx', 'jsx'].includes(file.language)) {
      const internalAttrRegex = /\b(?:href|to|src)\s*=\s*['"]([^'"`${}]+)['"]/gi;
      for (const m of findRegexMatches(content, internalAttrRegex)) {
        const rawTarget = (m.groups[0] ?? '').trim();
        if (
          !rawTarget ||
          rawTarget.startsWith('#') ||
          rawTarget.startsWith('http://') ||
          rawTarget.startsWith('https://') ||
          rawTarget.startsWith('//') ||
          rawTarget.startsWith('mailto:') ||
          rawTarget.startsWith('tel:') ||
          rawTarget.startsWith('javascript:') ||
          rawTarget.startsWith('data:') ||
          rawTarget.startsWith('blob:')
        ) {
          continue;
        }

        const cleanTarget = stripQueryAndHash(rawTarget);
        if (!cleanTarget || cleanTarget === '/') {
          continue;
        }

        totalLinksChecked++;

        const isRelative = cleanTarget.startsWith('./') || cleanTarget.startsWith('../');
        const isRootRelative = cleanTarget.startsWith('/');
        const hasExt = hasFileExtension(cleanTarget);

        // Skip API endpoints without file extensions (e.g. /api/users)
        if (isRootRelative && !hasExt && cleanTarget.startsWith('/api/')) {
          continue;
        }

        let exists = false;
        if (isRelative || (!isRootRelative && hasExt)) {
          const resolved = resolveRelativePath(file.path, cleanTarget).toLowerCase();
          exists =
            filePathSet.has(resolved) ||
            filePathSet.has(`${resolved}.html`) ||
            filePathSet.has(`${resolved}/index.html`);
        } else if (isRootRelative) {
          if (declaredRoutes.has(cleanTarget.toLowerCase())) {
            exists = true;
          } else {
            const candidates = ROUTE_FILE_CANDIDATES(cleanTarget);
            exists = candidates.some((c) => filePathSet.has(c.toLowerCase()));
          }
        } else {
          // Bare relative path without extension (e.g. to="dashboard") - skip unless it has an extension
          continue;
        }

        if (!exists) {
          brokenInternalLinks++;
          const { line, column } = getLineAndColumn(content, m.index);
          findings.push({
            id: nextId('broken-link'),
            ruleId: 'LINK-001',
            unitName: 'Link Graph Checker',
            title: `Broken internal reference: "${rawTarget}"`,
            severity: 'LOW',
            owaspAsvs: 'V14.4.1',
            euStandard: 'NIS2',
            category: 'link-graph',
            filePath: file.path,
            line,
            column,
            snippet: getSnippet(file.content, line),
            exploitScenario:
              'Broken internal links or missing local assets degrade service availability and can lead users to unhandled error states.',
            fixCode: `Ensure "${cleanTarget}" exists in the project or update the reference to a valid path.`,
            remediationSummary: `Verify that "${cleanTarget}" exists or correct the path.`,
          });
        }
      }
    }
  }

  if (mode === 'live-url') {
    const brokenLinks =
      options.liveBrokenLinks ?? options.liveAudit?.probedBrokenLinkDetails ?? [];
    totalLinksChecked += Math.max(options.liveAudit?.probedLinks ?? 0, brokenLinks.length);
    for (const detail of brokenLinks) {
      brokenInternalLinks++;
      findings.push({
        id: nextId('live-broken-link'),
        ruleId: 'LINK-001',
        unitName: 'Link Graph Checker',
        title: `Broken live link (HTTP ${detail.status}): "${detail.url}"`,
        severity: 'LOW',
        owaspAsvs: 'V14.4.1',
        euStandard: 'NIS2',
        category: 'link-graph',
        filePath: detail.filePath,
        line: detail.line,
        snippet: detail.snippet,
        exploitScenario:
          'Broken links degrade service availability and can lead users to unhandled error states or stale endpoints.',
        fixCode: `<!-- Verify or replace broken link target: ${detail.url} -->`,
        remediationSummary: `Verify that "${detail.url}" resolves cleanly (returned HTTP ${detail.status}).`,
      });
    }
  }

  return {
    findings,
    summary: {
      totalLinksChecked,
      brokenInternalLinks,
      mixedContentLinks,
      insecureExternalLinks,
    },
  };
}
