import type {
  LiveAuditMetadata,
  LiveBrokenLinkDetail,
  LiveCorsStatus,
  LiveHeaderInspection,
  ScannedFile,
} from '../types/audit';
import { extractHtmlAssetUrls, extractHtmlLinks } from './astParser';

export interface LiveUrlLoaderOptions {
  fetchFn?: typeof fetch;
  timeoutMs?: number;
  maxAssets?: number;
  maxLinkProbes?: number;
  maxAssetBytes?: number;
}

export interface LiveUrlLoadResult {
  files: ScannedFile[];
  sourceLabel: string;
  liveAudit: LiveAuditMetadata;
}

const DEFAULT_TIMEOUT_MS = 8000;
const DEFAULT_MAX_ASSETS = 10;
const DEFAULT_MAX_LINK_PROBES = 12;
const DEFAULT_MAX_ASSET_BYTES = 500_000;

const INSPECTED_RESPONSE_HEADERS: Array<{ headerKey: string; label: string }> = [
  { headerKey: 'content-security-policy', label: 'Content-Security-Policy' },
  { headerKey: 'strict-transport-security', label: 'Strict-Transport-Security' },
  { headerKey: 'x-frame-options', label: 'X-Frame-Options' },
  { headerKey: 'x-content-type-options', label: 'X-Content-Type-Options' },
  { headerKey: 'referrer-policy', label: 'Referrer-Policy' },
  { headerKey: 'permissions-policy', label: 'Permissions-Policy' },
  { headerKey: 'access-control-allow-origin', label: 'Access-Control-Allow-Origin' },
];

const CORS_BLOCKED_RESTRICTED_HEADERS = [
  'Content-Security-Policy',
  'Strict-Transport-Security',
  'X-Frame-Options',
  'X-Content-Type-Options',
  'Referrer-Policy',
  'Permissions-Policy',
  'Set-Cookie',
];

function normalizeLiveUrl(rawUrl: string): URL {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    throw new Error('Please enter a website URL (e.g. https://example.com).');
  }

  const hasExplicitScheme =
    /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed) ||
    /^(?:javascript|data|file|vbscript|about|blob|mailto|tel):/i.test(trimmed);
  const candidate = hasExplicitScheme ? trimmed : `https://${trimmed}`;

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new Error(`Invalid website URL: "${rawUrl}".`);
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(
      `Unsupported URL protocol "${parsed.protocol}". Only http:// and https:// URLs are allowed.`,
    );
  }

  return parsed;
}

function isAbortError(err: unknown): boolean {
  return (
    typeof err === 'object' &&
    err !== null &&
    'name' in err &&
    (err as { name?: unknown }).name === 'AbortError'
  );
}

async function fetchWithTimeout(
  fetchFn: typeof fetch,
  input: string,
  init: RequestInit,
  timeoutMs: number,
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetchFn(input, {
      ...init,
      signal: controller.signal,
    });
  } finally {
    clearTimeout(timer);
  }
}

type ContentKind =
  | { kind: 'html'; language: 'html' }
  | { kind: 'json'; language: 'json' }
  | { kind: 'js'; language: 'js' }
  | { kind: 'css'; language: 'css' }
  | { kind: 'other'; language: 'other' }
  | { kind: 'binary' };

function classifyContentType(rawContentType: string | null): ContentKind {
  const mime = (rawContentType ?? '').split(';')[0].trim().toLowerCase();
  if (!mime) {
    return { kind: 'other', language: 'other' };
  }

  if (mime === 'text/html' || mime === 'application/xhtml+xml') {
    return { kind: 'html', language: 'html' };
  }
  if (
    mime === 'application/json' ||
    mime === 'application/manifest+json' ||
    mime.endsWith('+json')
  ) {
    return { kind: 'json', language: 'json' };
  }
  if (
    mime === 'text/javascript' ||
    mime === 'application/javascript' ||
    mime === 'application/x-javascript' ||
    mime === 'text/ecmascript' ||
    mime === 'application/ecmascript'
  ) {
    return { kind: 'js', language: 'js' };
  }
  if (mime === 'text/css') {
    return { kind: 'css', language: 'css' };
  }
  if (
    mime.startsWith('text/') ||
    mime === 'application/xml' ||
    mime === 'text/xml' ||
    mime === 'image/svg+xml'
  ) {
    return { kind: 'other', language: 'other' };
  }

  if (
    mime.startsWith('image/') ||
    mime.startsWith('audio/') ||
    mime.startsWith('video/') ||
    mime.startsWith('font/') ||
    mime === 'application/pdf' ||
    mime === 'application/octet-stream' ||
    mime === 'application/zip' ||
    mime === 'application/gzip' ||
    mime === 'application/wasm'
  ) {
    return { kind: 'binary' };
  }

  return { kind: 'binary' };
}

function derivePrimaryFilePath(targetUrl: URL, kind: ContentKind['kind']): string {
  const cleanPath = targetUrl.pathname.replace(/^\/+|\/+$/g, '');
  if (kind === 'html') {
    if (!cleanPath) return 'index.html';
    if (/\.(html?|xhtml)$/i.test(cleanPath)) return cleanPath;
    return `${cleanPath}/index.html`;
  }
  if (kind === 'json') {
    if (!cleanPath) return 'response.json';
    return /\.jsonc?$/i.test(cleanPath) ? cleanPath : `${cleanPath}.json`;
  }
  if (kind === 'js') {
    if (!cleanPath) return 'script.js';
    return /\.[cm]?js$/i.test(cleanPath) ? cleanPath : `${cleanPath}.js`;
  }
  if (kind === 'css') {
    if (!cleanPath) return 'styles.css';
    return /\.css$/i.test(cleanPath) ? cleanPath : `${cleanPath}.css`;
  }
  return cleanPath || 'response.txt';
}

function deriveAssetFilePath(
  assetUrl: URL,
  baseOrigin: string,
  expectedKind: 'script' | 'stylesheet' | 'manifest',
  usedPaths: Set<string>,
): string {
  const prefix = assetUrl.origin === baseOrigin ? '' : `external/${assetUrl.hostname}/`;
  let rawPath = assetUrl.pathname.replace(/^\/+/, '');
  if (!rawPath) {
    rawPath =
      expectedKind === 'script'
        ? 'asset.js'
        : expectedKind === 'stylesheet'
          ? 'asset.css'
          : 'manifest.json';
  } else if (expectedKind === 'script' && !/\.(?:[cm]?js|tsx?|jsx)$/i.test(rawPath)) {
    rawPath = `${rawPath}.js`;
  } else if (expectedKind === 'stylesheet' && !/\.(?:css|scss|less)$/i.test(rawPath)) {
    rawPath = `${rawPath}.css`;
  } else if (expectedKind === 'manifest' && !/\.(?:jsonc?|webmanifest)$/i.test(rawPath)) {
    rawPath = `${rawPath}.json`;
  }

  const candidate = `${prefix}${rawPath}`;
  if (!usedPaths.has(candidate)) {
    usedPaths.add(candidate);
    return candidate;
  }

  const dotIdx = candidate.lastIndexOf('.');
  const base = dotIdx > 0 ? candidate.slice(0, dotIdx) : candidate;
  const ext = dotIdx > 0 ? candidate.slice(dotIdx) : '';
  let suffix = 2;
  while (usedPaths.has(`${base}.${suffix}${ext}`)) {
    suffix++;
  }
  const unique = `${base}.${suffix}${ext}`;
  usedPaths.add(unique);
  return unique;
}

function inspectResponseHeaders(headers: Headers): {
  accessibleHeaders: LiveHeaderInspection[];
  corsRestrictedHeaders: string[];
} {
  const accessibleHeaders: LiveHeaderInspection[] = [];
  const corsRestrictedHeaders: string[] = [];

  for (const { headerKey, label } of INSPECTED_RESPONSE_HEADERS) {
    const val = headers.get(headerKey);
    if (val !== null) {
      accessibleHeaders.push({
        name: label,
        value: val,
        status: 'present',
      });
    } else {
      accessibleHeaders.push({
        name: label,
        value: null,
        status: 'missing-or-cors-hidden',
      });
      if (label !== 'Access-Control-Allow-Origin') {
        corsRestrictedHeaders.push(label);
      }
    }
  }

  const setCookie = headers.get('set-cookie');
  if (setCookie !== null) {
    accessibleHeaders.push({
      name: 'Set-Cookie',
      value: setCookie,
      status: 'present',
    });
  } else {
    accessibleHeaders.push({
      name: 'Set-Cookie',
      value: null,
      status: 'cors-hidden',
    });
    corsRestrictedHeaders.push('Set-Cookie');
  }

  return { accessibleHeaders, corsRestrictedHeaders };
}

async function runNoCorsProbe(
  fetchFn: typeof fetch,
  url: string,
  timeoutMs: number,
): Promise<{ reachable: boolean; opaque: boolean; timedOut: boolean }> {
  try {
    const headRes = await fetchWithTimeout(
      fetchFn,
      url,
      {
        method: 'HEAD',
        mode: 'no-cors',
        credentials: 'omit',
        redirect: 'follow',
      },
      timeoutMs,
    );
    return {
      reachable: true,
      opaque: headRes.type === 'opaque' || headRes.status === 0 || headRes.ok,
      timedOut: false,
    };
  } catch (headErr) {
    if (isAbortError(headErr)) {
      return { reachable: false, opaque: false, timedOut: true };
    }
    try {
      const getRes = await fetchWithTimeout(
        fetchFn,
        url,
        {
          method: 'GET',
          mode: 'no-cors',
          credentials: 'omit',
          redirect: 'follow',
        },
        timeoutMs,
      );
      return {
        reachable: true,
        opaque: getRes.type === 'opaque' || getRes.status === 0 || getRes.ok,
        timedOut: false,
      };
    } catch (getErr) {
      return {
        reachable: false,
        opaque: false,
        timedOut: isAbortError(getErr),
      };
    }
  }
}

/**
 * Deterministically inspects a live website URL using browser `fetch` (zero AI, zero API keys,
 * zero external proxies). Captures accessible HTML, scripts, stylesheets, response headers,
 * and same-origin link status while explicitly reporting browser CORS or network restrictions.
 */
export async function loadFromLiveUrl(
  rawUrl: string,
  options: LiveUrlLoaderOptions = {},
): Promise<LiveUrlLoadResult> {
  const parsedUrl = normalizeLiveUrl(rawUrl);
  const normalizedUrl = parsedUrl.toString();
  const sourceLabel = `url:${normalizedUrl}`;

  const fetchFn = options.fetchFn ?? fetch;
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const maxAssets = options.maxAssets ?? DEFAULT_MAX_ASSETS;
  const maxLinkProbes = options.maxLinkProbes ?? DEFAULT_MAX_LINK_PROBES;
  const maxAssetBytes = options.maxAssetBytes ?? DEFAULT_MAX_ASSET_BYTES;

  let primaryRes: Response;
  try {
    primaryRes = await fetchWithTimeout(
      fetchFn,
      normalizedUrl,
      {
        method: 'GET',
        mode: 'cors',
        credentials: 'omit',
        redirect: 'follow',
      },
      timeoutMs,
    );
  } catch (primaryErr) {
    if (isAbortError(primaryErr)) {
      return {
        files: [],
        sourceLabel,
        liveAudit: {
          targetUrl: normalizedUrl,
          finalUrl: normalizedUrl,
          corsStatus: 'network-error',
          corsBlocked: true,
          summaryMessage: `Request to ${normalizedUrl} timed out after ${timeoutMs} ms. The target server may be unreachable or slow to respond.`,
          accessibleHeaders: [],
          corsRestrictedHeaders: [],
          blockedAssets: [],
          probedLinks: 0,
          probedBrokenLinks: 0,
          corsBlockedLinks: 0,
          probedBrokenLinkDetails: [],
        },
      };
    }

    const probe = await runNoCorsProbe(fetchFn, normalizedUrl, timeoutMs);
    if (probe.reachable && probe.opaque) {
      return {
        files: [],
        sourceLabel,
        liveAudit: {
          targetUrl: normalizedUrl,
          finalUrl: normalizedUrl,
          corsStatus: 'cors-blocked',
          corsBlocked: true,
          summaryMessage: `The server at ${normalizedUrl} responded, but browser CORS (missing Access-Control-Allow-Origin) blocked client-side reading of HTML, scripts, and security headers. Upload a local folder, .zip, or GitHub repo for full deterministic auditing.`,
          accessibleHeaders: CORS_BLOCKED_RESTRICTED_HEADERS.map((name) => ({
            name,
            value: null,
            status: name === 'Set-Cookie' ? 'cors-hidden' : 'missing-or-cors-hidden',
          })),
          corsRestrictedHeaders: [...CORS_BLOCKED_RESTRICTED_HEADERS],
          blockedAssets: [],
          probedLinks: 0,
          probedBrokenLinks: 0,
          corsBlockedLinks: 0,
          probedBrokenLinkDetails: [],
        },
      };
    }

    const mixedHint =
      parsedUrl.protocol === 'http:'
        ? ' This may also be caused by mixed-content blocking of http:// from an https:// origin.'
        : '';
    return {
      files: [],
      sourceLabel,
      liveAudit: {
        targetUrl: normalizedUrl,
        finalUrl: normalizedUrl,
        corsStatus: 'network-error',
        corsBlocked: true,
        summaryMessage: probe.timedOut
          ? `Request to ${normalizedUrl} timed out after ${timeoutMs} ms while probing reachability.`
          : `Unable to reach ${normalizedUrl} due to a network, DNS, TLS, or timeout error.${mixedHint}`,
        accessibleHeaders: [],
        corsRestrictedHeaders: [],
        blockedAssets: [],
        probedLinks: 0,
        probedBrokenLinks: 0,
        corsBlockedLinks: 0,
        probedBrokenLinkDetails: [],
      },
    };
  }

  // Handle opaque response returned directly without throwing
  if (primaryRes.type === 'opaque') {
    return {
      files: [],
      sourceLabel,
      liveAudit: {
        targetUrl: normalizedUrl,
        finalUrl: primaryRes.url || normalizedUrl,
        corsStatus: 'cors-blocked',
        corsBlocked: true,
        summaryMessage: `The server at ${normalizedUrl} returned an opaque response; browser CORS blocked client-side reading of HTML, scripts, and security headers.`,
        accessibleHeaders: CORS_BLOCKED_RESTRICTED_HEADERS.map((name) => ({
          name,
          value: null,
          status: name === 'Set-Cookie' ? 'cors-hidden' : 'missing-or-cors-hidden',
        })),
        corsRestrictedHeaders: [...CORS_BLOCKED_RESTRICTED_HEADERS],
        blockedAssets: [],
        probedLinks: 0,
        probedBrokenLinks: 0,
        corsBlockedLinks: 0,
        probedBrokenLinkDetails: [],
      },
    };
  }

  const finalUrlString = primaryRes.url || normalizedUrl;
  let finalParsedUrl = parsedUrl;
  try {
    finalParsedUrl = new URL(finalUrlString);
  } catch {
    finalParsedUrl = parsedUrl;
  }

  const { accessibleHeaders, corsRestrictedHeaders } = inspectResponseHeaders(primaryRes.headers);

  const rawContentType = primaryRes.headers.get('content-type');
  const contentKind = classifyContentType(rawContentType);

  const files: ScannedFile[] = [];
  const usedPaths = new Set<string>();
  const blockedAssets: string[] = [];
  const probedBrokenLinkDetails: LiveBrokenLinkDetail[] = [];
  let probedLinks = 0;
  let probedBrokenLinks = 0;
  let corsBlockedLinks = 0;

  if (contentKind.kind === 'binary') {
    return {
      files: [],
      sourceLabel,
      liveAudit: {
        targetUrl: normalizedUrl,
        finalUrl: finalUrlString,
        corsStatus: 'accessible',
        corsBlocked: false,
        summaryMessage: `Fetched ${finalUrlString} (HTTP ${primaryRes.status}), which returned non-HTML binary content (${rawContentType || 'binary'}); binary payloads were skipped.`,
        accessibleHeaders,
        corsRestrictedHeaders,
        blockedAssets: [],
        probedLinks: 0,
        probedBrokenLinks: 0,
        corsBlockedLinks: 0,
        probedBrokenLinkDetails: [],
      },
    };
  }

  const contentLengthHeader = primaryRes.headers.get('content-length');
  const declaredBytes = contentLengthHeader ? Number(contentLengthHeader) : NaN;
  const primaryText =
    Number.isFinite(declaredBytes) && declaredBytes > maxAssetBytes * 2
      ? ''
      : await primaryRes.text();

  let htmlContent = '';
  let primaryFilePath = derivePrimaryFilePath(finalParsedUrl, contentKind.kind);

  if (primaryText && primaryText.length <= maxAssetBytes * 2 && !primaryText.includes('\u0000')) {
    if (contentKind.kind === 'html') {
      htmlContent = primaryText;
      usedPaths.add(primaryFilePath);
      files.push({
        path: primaryFilePath,
        content: primaryText,
        language: 'html',
      });
    } else if (
      contentKind.kind === 'json' ||
      contentKind.kind === 'js' ||
      contentKind.kind === 'css'
    ) {
      usedPaths.add(primaryFilePath);
      files.push({
        path: primaryFilePath,
        content: primaryText,
        language: contentKind.language,
      });
    } else {
      // text/plain, xml, or unlabeled response: only treat as HTML if it starts with HTML markup
      const looksHtml = /^\s*(?:<!doctype\s+html|<html\b)/i.test(primaryText);
      if (looksHtml) {
        primaryFilePath = derivePrimaryFilePath(finalParsedUrl, 'html');
        htmlContent = primaryText;
        usedPaths.add(primaryFilePath);
        files.push({
          path: primaryFilePath,
          content: primaryText,
          language: 'html',
        });
      } else {
        usedPaths.add(primaryFilePath);
        files.push({
          path: primaryFilePath,
          content: primaryText,
          language: 'other',
        });
      }
    }
  }

  // Inspect linked HTML assets (<script src>, <link rel="stylesheet" href>, <link rel="manifest" href>)
  if (htmlContent) {
    const rawAssets = extractHtmlAssetUrls(htmlContent);
    const seenAssetUrls = new Set<string>();
    const candidateAssets: Array<{
      resolvedUrl: URL;
      kind: 'script' | 'stylesheet' | 'manifest';
    }> = [];

    for (const asset of rawAssets) {
      if (candidateAssets.length >= maxAssets) break;
      const raw = asset.url.trim();
      if (
        !raw ||
        raw.startsWith('data:') ||
        raw.startsWith('blob:') ||
        raw.startsWith('javascript:')
      ) {
        continue;
      }
      let resolved: URL;
      try {
        resolved = new URL(raw, finalParsedUrl);
      } catch {
        continue;
      }
      if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') {
        continue;
      }
      const key = resolved.toString();
      if (seenAssetUrls.has(key)) continue;
      seenAssetUrls.add(key);
      candidateAssets.push({ resolvedUrl: resolved, kind: asset.kind });
    }

    for (const asset of candidateAssets) {
      const assetHref = asset.resolvedUrl.toString();
      try {
        const assetRes = await fetchWithTimeout(
          fetchFn,
          assetHref,
          {
            method: 'GET',
            mode: 'cors',
            credentials: 'omit',
            redirect: 'follow',
          },
          timeoutMs,
        );
        if (assetRes.type === 'opaque') {
          blockedAssets.push(assetHref);
          continue;
        }
        if (!assetRes.ok) {
          continue;
        }
        const assetKind = classifyContentType(assetRes.headers.get('content-type'));
        if (assetKind.kind === 'binary') {
          continue;
        }
        const lenHeader = assetRes.headers.get('content-length');
        if (lenHeader && Number(lenHeader) > maxAssetBytes) {
          continue;
        }
        const body = await assetRes.text();
        if (body.length > maxAssetBytes || body.includes('\u0000')) {
          continue;
        }

        const language: ScannedFile['language'] =
          asset.kind === 'script'
            ? 'js'
            : asset.kind === 'stylesheet'
              ? 'css'
              : 'json';

        const assetPath = deriveAssetFilePath(
          asset.resolvedUrl,
          finalParsedUrl.origin,
          asset.kind,
          usedPaths,
        );
        files.push({
          path: assetPath,
          content: body,
          language,
        });
      } catch {
        blockedAssets.push(assetHref);
      }
    }

    // Probe same-origin <a href> links with HEAD (fallback GET on 405)
    const htmlLinks = extractHtmlLinks(htmlContent);
    const seenProbeUrls = new Set<string>();
    const probeTargets: Array<{
      resolvedUrl: string;
      line: number;
      snippet: string;
    }> = [];

    for (const link of htmlLinks) {
      if (probeTargets.length >= maxLinkProbes) break;
      if (link.tagName !== 'a' || link.attrName !== 'href') continue;

      const rawHref = link.url.trim();
      if (
        !rawHref ||
        rawHref.startsWith('#') ||
        rawHref.startsWith('mailto:') ||
        rawHref.startsWith('tel:') ||
        rawHref.startsWith('javascript:') ||
        rawHref.startsWith('data:') ||
        rawHref.startsWith('blob:')
      ) {
        continue;
      }

      let resolved: URL;
      try {
        resolved = new URL(rawHref, finalParsedUrl);
      } catch {
        continue;
      }

      if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') {
        continue;
      }
      if (resolved.origin !== finalParsedUrl.origin) {
        continue;
      }

      const resolvedKey = resolved.toString();
      if (seenProbeUrls.has(resolvedKey)) continue;
      seenProbeUrls.add(resolvedKey);

      probeTargets.push({
        resolvedUrl: resolvedKey,
        line: link.line,
        snippet: link.snippet,
      });
    }

    for (const target of probeTargets) {
      probedLinks++;
      try {
        let probeRes = await fetchWithTimeout(
          fetchFn,
          target.resolvedUrl,
          {
            method: 'HEAD',
            mode: 'cors',
            credentials: 'omit',
            redirect: 'follow',
          },
          timeoutMs,
        );

        if (probeRes.status === 405) {
          probeRes = await fetchWithTimeout(
            fetchFn,
            target.resolvedUrl,
            {
              method: 'GET',
              mode: 'cors',
              credentials: 'omit',
              redirect: 'follow',
            },
            timeoutMs,
          );
        }

        if (probeRes.type === 'opaque') {
          corsBlockedLinks++;
          continue;
        }

        if (probeRes.status >= 400) {
          probedBrokenLinks++;
          probedBrokenLinkDetails.push({
            url: target.resolvedUrl,
            status: probeRes.status,
            filePath: primaryFilePath,
            line: target.line,
            snippet: target.snippet,
          });
        }
      } catch {
        corsBlockedLinks++;
      }
    }
  }

  const hasPartialCors = blockedAssets.length > 0;
  const corsStatus: LiveCorsStatus = hasPartialCors ? 'partial-cors' : 'accessible';

  const summaryParts: string[] = [
    `Inspected ${finalUrlString} (HTTP ${primaryRes.status}, ${files.length} accessible file${files.length === 1 ? '' : 's'}).`,
  ];
  if (hasPartialCors) {
    summaryParts.push(
      `Browser CORS blocked reading ${blockedAssets.length} linked asset${blockedAssets.length === 1 ? '' : 's'}.`,
    );
  }
  if (corsRestrictedHeaders.length > 0) {
    summaryParts.push(
      `${corsRestrictedHeaders.length} response header${corsRestrictedHeaders.length === 1 ? ' is' : 's are'} either absent or hidden from client-side Fetch by browser CORS / Access-Control-Expose-Headers rules.`,
    );
  }
  if (probedLinks > 0) {
    summaryParts.push(
      `Probed ${probedLinks} same-origin link${probedLinks === 1 ? '' : 's'} (${probedBrokenLinks} broken, ${corsBlockedLinks} CORS/network blocked).`,
    );
  }

  return {
    files,
    sourceLabel,
    liveAudit: {
      targetUrl: normalizedUrl,
      finalUrl: finalUrlString,
      corsStatus,
      corsBlocked: hasPartialCors,
      summaryMessage: summaryParts.join(' '),
      accessibleHeaders,
      corsRestrictedHeaders,
      blockedAssets,
      probedLinks,
      probedBrokenLinks,
      corsBlockedLinks,
      probedBrokenLinkDetails,
    },
  };
}
