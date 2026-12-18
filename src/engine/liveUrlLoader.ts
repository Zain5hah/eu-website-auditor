import type {
  LiveAuditMetadata,
  LiveBrokenLinkDetail,
  LiveCorsStatus,
  LiveFetchStrategy,
  LiveHeaderInspection,
  LiveSiteContext,
  ScannedFile,
} from '../types/audit';
import { extractHtmlAssetUrls, extractHtmlLinks } from './astParser';

export interface LiveUrlLoaderOptions {
  fetchFn?: typeof fetch;
  timeoutMs?: number;
  maxAssets?: number;
  maxLinkProbes?: number;
  maxAssetBytes?: number;
  enableLocalProxy?: boolean;
  enableCorsRelayFallback?: boolean;
}

export interface LiveUrlLoadResult {
  files: ScannedFile[];
  sourceLabel: string;
  liveAudit: LiveAuditMetadata;
}

const DEFAULT_TIMEOUT_MS = 10000;
const DEFAULT_MAX_ASSETS = 10;
const DEFAULT_MAX_LINK_PROBES = 12;
const DEFAULT_MAX_ASSET_BYTES = 500_000;
const MAX_PRIMARY_TEXT_CHARS = 1_500_000;
const LOCAL_PROXY_ENDPOINT = '/__audit_proxy';
const DEFAULT_RELAY_HOST = 'api.allorigins.win';

type PublicRelayHost = 'api.allorigins.win' | 'api.codetabs.com' | 'r.jina.ai';

interface LocalProxyResponse {
  ok: boolean;
  status: number;
  finalUrl: string;
  contentType: string | null;
  headers: Record<string, string>;
  body?: string;
  error?: string;
}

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

function resolveGitHubBlobToRaw(parsedUrl: URL): { rawUrl: string; filePath: string } | null {
  if (parsedUrl.hostname !== 'github.com' && parsedUrl.hostname !== 'www.github.com') {
    return null;
  }
  const segments = parsedUrl.pathname.split('/').filter(Boolean);
  // /<owner>/<repo>/blob/<branch>/<path...>
  if (segments.length >= 5 && segments[2] === 'blob') {
    const [owner, repo, , branch, ...rest] = segments;
    const filePath = rest.join('/');
    return {
      rawUrl: `https://raw.githubusercontent.com/${owner}/${repo}/${branch}/${filePath}`,
      filePath,
    };
  }
  return null;
}

function detectLanguageFromPath(filePath: string): ScannedFile['language'] {
  const lower = filePath.toLowerCase();
  const baseName = lower.split('/').pop() ?? lower;
  if (baseName === '.env' || baseName.startsWith('.env.') || lower.endsWith('.env')) {
    return 'env';
  }
  if (lower.endsWith('.tsx')) return 'tsx';
  if (lower.endsWith('.ts') || lower.endsWith('.mts') || lower.endsWith('.cts')) return 'ts';
  if (lower.endsWith('.jsx')) return 'jsx';
  if (lower.endsWith('.js') || lower.endsWith('.mjs') || lower.endsWith('.cjs')) return 'js';
  if (lower.endsWith('.html') || lower.endsWith('.htm') || lower.endsWith('.xhtml')) return 'html';
  if (lower.endsWith('.css') || lower.endsWith('.scss')) return 'css';
  if (lower.endsWith('.json') || lower.endsWith('.jsonc')) return 'json';
  if (lower.endsWith('.sql')) return 'sql';
  return 'other';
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

interface RelayFetchPayload {
  body: string;
  finalUrl: string;
  httpStatus: number | null;
  contentType: string | null;
  relayHost: PublicRelayHost;
}

export function isInvalidRelayStub(body: string, status: number | null): boolean {
  const trimmed = body.trim();
  if (!trimmed) {
    return true;
  }
  if (status !== null && status >= 500) {
    return true;
  }

  // Akamai / Edge WAF Access Denied stubs
  if (
    /<title>\s*Access Denied\s*<\/title>/i.test(body) &&
    /You don't have permission to access/i.test(body)
  ) {
    return true;
  }

  // Cloudflare challenge / 521 / 522 error pages
  if (
    /Attention Required!\s*\|\s*Cloudflare/i.test(body) ||
    /\bcf-error-details\b/i.test(body) ||
    /\bError\s+(?:521|522)\b/i.test(body)
  ) {
    return true;
  }

  // Generic proxy 500 / 502 / 503 / 504 HTML error pages
  if (
    /<(?:title|h1)>\s*(?:500 Internal Server Error|502 Bad Gateway|503 Service (?:Temporarily )?Unavailable|504 Gateway Time-?out)\s*<\/(?:title|h1)>/i.test(
      body,
    )
  ) {
    return true;
  }

  // Proxy JSON error payloads ({"error": ...})
  if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
    try {
      const parsed = JSON.parse(trimmed) as Record<string, unknown>;
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed) && parsed.error) {
        return true;
      }
    } catch {
      // Not valid JSON
    }
  }

  return false;
}

async function fetchViaLocalProxy(
  fetchFn: typeof fetch,
  targetUrl: string,
  timeoutMs: number,
  upstreamMethod: 'GET' | 'HEAD' = 'GET',
): Promise<LocalProxyResponse | null> {
  try {
    const methodSuffix = upstreamMethod === 'HEAD' ? '&method=HEAD' : '';
    const endpoint = `${LOCAL_PROXY_ENDPOINT}?url=${encodeURIComponent(targetUrl)}${methodSuffix}`;
    const res = await fetchWithTimeout(
      fetchFn,
      endpoint,
      {
        method: 'GET',
        credentials: 'same-origin',
      },
      timeoutMs,
    );
    if (!res.ok || res.type === 'opaque') {
      return null;
    }
    const contentType = (res.headers.get('content-type') ?? '').toLowerCase();
    if (!contentType.includes('application/json')) {
      return null;
    }
    const payload = (await res.json()) as LocalProxyResponse;
    if (!payload || typeof payload !== 'object' || payload.ok !== true) {
      return null;
    }
    return payload;
  } catch {
    return null;
  }
}

async function fetchViaPublicCorsRelay(
  fetchFn: typeof fetch,
  targetUrl: string,
  timeoutMs: number,
  options: { allowJinaReader?: boolean } = {},
): Promise<RelayFetchPayload | null> {
  const allowJinaReader = options.allowJinaReader ?? true;

  // 1. AllOrigins (MIT open-source): /raw then /get
  try {
    const rawEndpoint = `https://api.allorigins.win/raw?url=${encodeURIComponent(targetUrl)}`;
    const rawRes = await fetchWithTimeout(
      fetchFn,
      rawEndpoint,
      {
        method: 'GET',
        mode: 'cors',
        credentials: 'omit',
        redirect: 'follow',
      },
      timeoutMs,
    );
    if (rawRes.ok && rawRes.type !== 'opaque') {
      const text = await rawRes.text();
      if (!isInvalidRelayStub(text, rawRes.status)) {
        return {
          body: text,
          finalUrl: targetUrl,
          httpStatus: rawRes.status,
          contentType: rawRes.headers.get('content-type'),
          relayHost: 'api.allorigins.win',
        };
      }
    }
  } catch {
    // Fall through to JSON envelope endpoint
  }

  try {
    const getEndpoint = `https://api.allorigins.win/get?url=${encodeURIComponent(targetUrl)}`;
    const getRes = await fetchWithTimeout(
      fetchFn,
      getEndpoint,
      {
        method: 'GET',
        mode: 'cors',
        credentials: 'omit',
        redirect: 'follow',
      },
      timeoutMs,
    );
    if (getRes.ok && getRes.type !== 'opaque') {
      const payload = (await getRes.json()) as {
        contents?: unknown;
        status?: {
          url?: unknown;
          content_type?: unknown;
          http_code?: unknown;
        };
      };
      if (typeof payload?.contents === 'string') {
        const httpStatus =
          typeof payload.status?.http_code === 'number' ? payload.status.http_code : 200;
        if (!isInvalidRelayStub(payload.contents, httpStatus)) {
          const finalUrl =
            typeof payload.status?.url === 'string' && payload.status.url.trim()
              ? payload.status.url
              : targetUrl;
          const contentType =
            typeof payload.status?.content_type === 'string' ? payload.status.content_type : null;
          return {
            body: payload.contents,
            finalUrl,
            httpStatus,
            contentType,
            relayHost: 'api.allorigins.win',
          };
        }
      }
    }
  } catch {
    // Fall through to next relay
  }

  // 2. CodeTabs CORS Proxy (BSD-3 open-source)
  try {
    const codetabsEndpoint = `https://api.codetabs.com/v1/proxy/?quest=${encodeURIComponent(targetUrl)}`;
    const codetabsRes = await fetchWithTimeout(
      fetchFn,
      codetabsEndpoint,
      {
        method: 'GET',
        mode: 'cors',
        credentials: 'omit',
        redirect: 'follow',
      },
      timeoutMs,
    );
    if (codetabsRes.ok && codetabsRes.type !== 'opaque') {
      const text = await codetabsRes.text();
      if (!isInvalidRelayStub(text, codetabsRes.status)) {
        return {
          body: text,
          finalUrl: targetUrl,
          httpStatus: codetabsRes.status,
          contentType: codetabsRes.headers.get('content-type'),
          relayHost: 'api.codetabs.com',
        };
      }
    }
  } catch {
    // Fall through to Jina Reader
  }

  // 3. Jina Reader HTML mode (Apache 2.0 open-source, zero API key; primary HTML only)
  if (allowJinaReader && !/\.(?:[cm]?js|css|json|webmanifest)(?:$|\?)/i.test(targetUrl)) {
    try {
      const jinaEndpoint = `https://r.jina.ai/${targetUrl}`;
      const jinaRes = await fetchWithTimeout(
        fetchFn,
        jinaEndpoint,
        {
          method: 'GET',
          mode: 'cors',
          credentials: 'omit',
          redirect: 'follow',
          headers: {
            'X-Return-Format': 'html',
          },
        },
        timeoutMs,
      );
      if (jinaRes.ok && jinaRes.type !== 'opaque') {
        const text = await jinaRes.text();
        const looksLikeHtml = /<(?:!doctype|html|head|body)\b/i.test(text);
        if (looksLikeHtml && !isInvalidRelayStub(text, jinaRes.status)) {
          return {
            body: text,
            finalUrl: targetUrl,
            httpStatus: jinaRes.status,
            contentType: jinaRes.headers.get('content-type') ?? 'text/html; charset=utf-8',
            relayHost: 'r.jina.ai',
          };
        }
      }
    } catch {
      // Relay unavailable or preflight blocked
    }
  }

  return null;
}

function decodeHtmlEntities(input: string): string {
  return input
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'")
    .replace(/&nbsp;/gi, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

export function extractLiveSiteContext(
  html: string,
  finalUrl: URL,
  httpStatus: number | null,
  fetchStrategy: LiveFetchStrategy,
): LiveSiteContext {
  const titleMatch = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const pageTitle = titleMatch ? decodeHtmlEntities(titleMatch[1]).slice(0, 160) || null : null;

  const metaDescMatch =
    html.match(/<meta\s+[^>]*name\s*=\s*["']description["'][^>]*content\s*=\s*["']([^"']*)["']/i) ??
    html.match(/<meta\s+[^>]*content\s*=\s*["']([^"']*)["'][^>]*name\s*=\s*["']description["']/i);
  const metaDescription = metaDescMatch
    ? decodeHtmlEntities(metaDescMatch[1]).slice(0, 260) || null
    : null;

  const langMatch = html.match(/<html[^>]*\blang\s*=\s*["']([^"']+)["']/i);
  const language = langMatch ? langMatch[1].trim().slice(0, 24) : null;

  const hasMetaCsp = /<meta\s+[^>]*http-equiv\s*=\s*["']Content-Security-Policy["']/i.test(html);
  const hasViewport = /<meta\s+[^>]*name\s*=\s*["']viewport["']/i.test(html);
  const hasCanonical = /<link\s+[^>]*rel\s*=\s*["']canonical["']/i.test(html);

  const scriptTags = html.match(/<script\b[^>]*>/gi) ?? [];
  let inlineScriptCount = 0;
  let externalScriptCount = 0;
  for (const tag of scriptTags) {
    if (/\bsrc\s*=/i.test(tag)) {
      externalScriptCount++;
    } else {
      inlineScriptCount++;
    }
  }

  const stylesheetCount = (
    html.match(/<link\b[^>]*rel\s*=\s*["'][^"']*stylesheet[^"']*["'][^>]*>/gi) ?? []
  ).length;
  const iframeCount = (html.match(/<iframe\b[^>]*>/gi) ?? []).length;

  const formTags = html.match(/<form\b[^>]*>/gi) ?? [];
  const formCount = formTags.length;
  let insecureFormCount = 0;
  for (const tag of formTags) {
    const actionMatch = tag.match(/\baction\s*=\s*["']([^"']*)["']/i);
    if (actionMatch && /^http:\/\//i.test(actionMatch[1].trim())) {
      insecureFormCount++;
    }
  }

  const thirdPartyDomainSet = new Set<string>();
  const recordExternalHost = (rawRef: string) => {
    const trimmed = rawRef.trim();
    if (
      !trimmed ||
      trimmed.startsWith('#') ||
      trimmed.startsWith('data:') ||
      trimmed.startsWith('blob:') ||
      trimmed.startsWith('javascript:') ||
      trimmed.startsWith('mailto:') ||
      trimmed.startsWith('tel:')
    ) {
      return;
    }
    try {
      const resolved = new URL(trimmed, finalUrl);
      if (
        (resolved.protocol === 'http:' || resolved.protocol === 'https:') &&
        resolved.hostname &&
        resolved.hostname !== finalUrl.hostname
      ) {
        thirdPartyDomainSet.add(resolved.hostname);
      }
    } catch {
      // Ignore malformed href/src
    }
  };

  let internalLinkCount = 0;
  let externalLinkCount = 0;
  for (const link of extractHtmlLinks(html)) {
    const raw = link.url.trim();
    if (!raw || raw.startsWith('#') || raw.startsWith('javascript:')) continue;
    try {
      const resolved = new URL(raw, finalUrl);
      if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') continue;
      if (resolved.origin === finalUrl.origin) {
        internalLinkCount++;
      } else {
        externalLinkCount++;
        thirdPartyDomainSet.add(resolved.hostname);
      }
    } catch {
      // Ignore malformed URL
    }
  }

  for (const asset of extractHtmlAssetUrls(html)) {
    recordExternalHost(asset.url);
  }

  const thirdPartyDomains = Array.from(thirdPartyDomainSet).slice(0, 25);

  const stackSignatures: Array<{ label: string; pattern: RegExp }> = [
    { label: 'Next.js', pattern: /__NEXT_DATA__|_next\/static|id=["']__next["']/i },
    { label: 'React', pattern: /data-reactroot|react-dom|__REACT_DEVTOOLS/i },
    { label: 'Nuxt.js', pattern: /__NUXT__|_nuxt\//i },
    { label: 'Vue.js', pattern: /data-v-[0-9a-f]{4,}|vue(?:\.runtime)?(?:\.min)?\.js/i },
    { label: 'Angular', pattern: /ng-version=|ng-app=/i },
    { label: 'Svelte', pattern: /__sveltekit|svelte-[a-z0-9]+/i },
    { label: 'WordPress', pattern: /wp-content\/|wp-includes\/|name=["']generator["'][^>]*WordPress/i },
    { label: 'Shopify', pattern: /cdn\.shopify\.com|Shopify\.theme/i },
    { label: 'Tailwind CSS', pattern: /tailwindcss|class=["'][^"']*(?:bg-slate-|text-slate-|rounded-2xl|backdrop-blur)/i },
    { label: 'Bootstrap', pattern: /bootstrap(?:\.min)?\.(?:css|js)/i },
    { label: 'jQuery', pattern: /jquery(?:-[0-9.]+)?(?:\.min)?\.js/i },
    { label: 'Stripe', pattern: /js\.stripe\.com/i },
    { label: 'PayPal', pattern: /paypal\.com\/sdk/i },
    { label: 'Cloudflare', pattern: /challenges\.cloudflare\.com|cdn-cgi\//i },
    { label: 'OneTrust CMP', pattern: /onetrust|optanon/i },
    { label: 'Cookiebot CMP', pattern: /consent\.cookiebot\.com/i },
    { label: 'Usercentrics CMP', pattern: /usercentrics\.eu/i },
  ];

  const detectedStack = stackSignatures
    .filter((sig) => sig.pattern.test(html))
    .map((sig) => sig.label);

  const trackerSignatures: Array<{ label: string; pattern: RegExp }> = [
    { label: 'Google Tag Manager', pattern: /googletagmanager\.com\/gtm\.js/i },
    { label: 'Google Analytics', pattern: /google-analytics\.com|googletagmanager\.com\/gtag/i },
    { label: 'Meta Pixel', pattern: /connect\.facebook\.net|fbq\s*\(/i },
    { label: 'TikTok Pixel', pattern: /analytics\.tiktok\.com/i },
    { label: 'LinkedIn Insight', pattern: /snap\.licdn\.com/i },
    { label: 'Hotjar', pattern: /static\.hotjar\.com/i },
    { label: 'Matomo', pattern: /matomo\.js|piwik\.js/i },
    { label: 'DoubleClick / Google Ads', pattern: /doubleclick\.net|googleadservices\.com/i },
  ];

  const trackingSignals = trackerSignatures
    .filter((sig) => sig.pattern.test(html))
    .map((sig) => sig.label);

  const protocol: 'HTTPS' | 'HTTP' = finalUrl.protocol === 'https:' ? 'HTTPS' : 'HTTP';
  const strategyText =
    fetchStrategy === 'public-cors-relay'
      ? 'Fetched via zero-API public CORS relay after the site blocked direct browser cross-origin reads.'
      : fetchStrategy === 'local-proxy'
        ? 'Fetched via local Node audit proxy with full origin response headers and HTML.'
        : fetchStrategy === 'github-raw'
          ? 'Fetched raw source directly from GitHub.'
          : 'Fetched directly from the browser.';

  const stackNote =
    detectedStack.length > 0
      ? `Detected technologies: ${detectedStack.slice(0, 5).join(', ')}.`
      : 'No common frontend framework signatures were exposed in the initial HTML.';

  const trackerNote =
    trackingSignals.length > 0
      ? `Found ${trackingSignals.length} tracking/analytics integration${trackingSignals.length === 1 ? '' : 's'} (${trackingSignals.join(', ')}), which require GDPR opt-in consent before firing.`
      : 'No obvious third-party ad/analytics tracker tags were found in the initial HTML.';

  const contextSummary = `${pageTitle ? `"${pageTitle}" (${finalUrl.hostname})` : finalUrl.hostname} runs over ${protocol} with ${externalScriptCount + inlineScriptCount} script tags, ${formCount} form${formCount === 1 ? '' : 's'}, and ${thirdPartyDomains.length} external domain${thirdPartyDomains.length === 1 ? '' : 's'}. ${strategyText} ${stackNote} ${trackerNote}`;

  return {
    pageTitle,
    metaDescription,
    language,
    protocol,
    httpStatus,
    htmlBytes: html.length,
    detectedStack,
    trackingSignals,
    inlineScriptCount,
    externalScriptCount,
    stylesheetCount,
    formCount,
    insecureFormCount,
    iframeCount,
    internalLinkCount,
    externalLinkCount,
    thirdPartyDomains,
    hasMetaCsp,
    hasViewport,
    hasCanonical,
    contextSummary,
  };
}

/**
 * Deterministically inspects a live website URL (or GitHub file blob URL) using browser `fetch`
 * (zero AI, zero API keys). Falls back to a zero-API public CORS relay when a live website blocks
 * direct browser cross-origin reads, and captures accessible HTML, scripts, stylesheets, response
 * headers, rich website context, and link status.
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
  const enableLocalProxy = options.enableLocalProxy ?? true;
  const enableCorsRelayFallback = options.enableCorsRelayFallback ?? true;

  // Auto-resolve GitHub /blob/ file URLs directly to CORS-friendly raw.githubusercontent.com
  const githubRaw = resolveGitHubBlobToRaw(parsedUrl);
  const effectiveFetchUrl = githubRaw ? githubRaw.rawUrl : normalizedUrl;

  let fetchStrategy: LiveFetchStrategy = githubRaw ? 'github-raw' : 'direct';
  let relayHost: string | undefined;
  let primaryText = '';
  let finalUrlString = effectiveFetchUrl;
  let rawContentType: string | null = null;
  let primaryStatus: number | null = null;
  let accessibleHeaders: LiveHeaderInspection[] = [];
  let corsRestrictedHeaders: string[] = [];

  let directBlockedOrFailed = false;
  let primaryTimedOut = false;

  try {
    const primaryRes = await fetchWithTimeout(
      fetchFn,
      effectiveFetchUrl,
      {
        method: 'GET',
        mode: 'cors',
        credentials: 'omit',
        redirect: 'follow',
      },
      timeoutMs,
    );

    if (primaryRes.type === 'opaque') {
      directBlockedOrFailed = true;
    } else {
      finalUrlString = primaryRes.url || effectiveFetchUrl;
      rawContentType = primaryRes.headers.get('content-type');
      primaryStatus = primaryRes.status;
      const headerResult = inspectResponseHeaders(primaryRes.headers);
      accessibleHeaders = headerResult.accessibleHeaders;
      corsRestrictedHeaders = headerResult.corsRestrictedHeaders;

      const contentKind = classifyContentType(rawContentType);
      if (contentKind.kind === 'binary') {
        return {
          files: [],
          sourceLabel,
          liveAudit: {
            targetUrl: normalizedUrl,
            finalUrl: finalUrlString,
            corsStatus: 'accessible',
            corsBlocked: false,
            fetchStrategy,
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
      if (!Number.isFinite(declaredBytes) || declaredBytes <= 2_500_000) {
        primaryText = await primaryRes.text();
      }
    }
  } catch (primaryErr) {
    if (isAbortError(primaryErr)) {
      primaryTimedOut = true;
    } else {
      directBlockedOrFailed = true;
    }
  }

  if (primaryTimedOut) {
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

  if (directBlockedOrFailed) {
    if (enableLocalProxy && !githubRaw) {
      const proxyResult = await fetchViaLocalProxy(fetchFn, normalizedUrl, timeoutMs);
      if (proxyResult) {
        const proxyHeaders = new Headers(proxyResult.headers ?? {});
        const headerResult = inspectResponseHeaders(proxyHeaders);
        const proxyContentKind = classifyContentType(proxyResult.contentType);

        if (proxyContentKind.kind === 'binary') {
          return {
            files: [],
            sourceLabel,
            liveAudit: {
              targetUrl: normalizedUrl,
              finalUrl: proxyResult.finalUrl || normalizedUrl,
              corsStatus: 'accessible',
              corsBlocked: false,
              fetchStrategy: 'local-proxy',
              summaryMessage: `Fetched ${proxyResult.finalUrl || normalizedUrl} via local audit proxy (HTTP ${proxyResult.status}), which returned non-HTML binary content (${proxyResult.contentType || 'binary'}); binary payloads were skipped.`,
              accessibleHeaders: headerResult.accessibleHeaders,
              corsRestrictedHeaders: headerResult.corsRestrictedHeaders,
              blockedAssets: [],
              probedLinks: 0,
              probedBrokenLinks: 0,
              corsBlockedLinks: 0,
              probedBrokenLinkDetails: [],
            },
          };
        }

        const proxyBody = proxyResult.body ?? '';
        if (!isInvalidRelayStub(proxyBody, proxyResult.status)) {
          fetchStrategy = 'local-proxy';
          primaryText = proxyBody;
          finalUrlString = proxyResult.finalUrl || normalizedUrl;
          primaryStatus = proxyResult.status;
          rawContentType = proxyResult.contentType ?? 'text/html';
          accessibleHeaders = headerResult.accessibleHeaders;
          corsRestrictedHeaders = headerResult.corsRestrictedHeaders;
        }
      }
    }

    if (fetchStrategy !== 'local-proxy' && enableCorsRelayFallback && !githubRaw) {
      const relayResult = await fetchViaPublicCorsRelay(fetchFn, normalizedUrl, timeoutMs, {
        allowJinaReader: true,
      });
      if (relayResult) {
        fetchStrategy = 'public-cors-relay';
        relayHost = relayResult.relayHost;
        primaryText = relayResult.body;
        finalUrlString = relayResult.finalUrl || normalizedUrl;
        primaryStatus = relayResult.httpStatus;
        rawContentType = relayResult.contentType ?? 'text/html';
        accessibleHeaders = [];
        corsRestrictedHeaders = [...CORS_BLOCKED_RESTRICTED_HEADERS];
      }
    }

    if (fetchStrategy !== 'local-proxy' && fetchStrategy !== 'public-cors-relay') {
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
  }

  let finalParsedUrl = parsedUrl;
  try {
    finalParsedUrl = new URL(finalUrlString);
  } catch {
    finalParsedUrl = parsedUrl;
  }

  const contentKind = githubRaw
    ? { kind: 'other' as const, language: detectLanguageFromPath(githubRaw.filePath) }
    : classifyContentType(rawContentType);

  const files: ScannedFile[] = [];
  const usedPaths = new Set<string>();
  const blockedAssets: string[] = [];
  const probedBrokenLinkDetails: LiveBrokenLinkDetail[] = [];
  let probedLinks = 0;
  let probedBrokenLinks = 0;
  let corsBlockedLinks = 0;

  let htmlContent = '';
  let primaryFilePath = githubRaw
    ? githubRaw.filePath
    : derivePrimaryFilePath(finalParsedUrl, contentKind.kind);

  const safePrimaryText =
    primaryText.length > MAX_PRIMARY_TEXT_CHARS
      ? primaryText.slice(0, MAX_PRIMARY_TEXT_CHARS)
      : primaryText;

  if (safePrimaryText && !safePrimaryText.includes('\u0000')) {
    if (githubRaw) {
      usedPaths.add(primaryFilePath);
      files.push({
        path: primaryFilePath,
        content: safePrimaryText,
        language: detectLanguageFromPath(githubRaw.filePath),
      });
    } else if (contentKind.kind === 'html') {
      htmlContent = safePrimaryText;
      usedPaths.add(primaryFilePath);
      files.push({
        path: primaryFilePath,
        content: safePrimaryText,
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
        content: safePrimaryText,
        language: contentKind.language,
      });
    } else {
      const looksHtml = /^\s*(?:<!doctype\s+html|<html\b)/i.test(safePrimaryText);
      if (looksHtml) {
        primaryFilePath = derivePrimaryFilePath(finalParsedUrl, 'html');
        htmlContent = safePrimaryText;
        usedPaths.add(primaryFilePath);
        files.push({
          path: primaryFilePath,
          content: safePrimaryText,
          language: 'html',
        });
      } else {
        usedPaths.add(primaryFilePath);
        files.push({
          path: primaryFilePath,
          content: safePrimaryText,
          language: 'other',
        });
      }
    }
  }

  let siteContext: LiveSiteContext | undefined;

  if (htmlContent) {
    siteContext = extractLiveSiteContext(
      htmlContent,
      finalParsedUrl,
      primaryStatus,
      fetchStrategy,
    );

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

    let relayAssetFetches = 0;
    for (const asset of candidateAssets) {
      const assetHref = asset.resolvedUrl.toString();
      let assetFetched = false;

      if (fetchStrategy === 'local-proxy') {
        const proxyAsset = await fetchViaLocalProxy(
          fetchFn,
          assetHref,
          Math.min(timeoutMs, 5000),
        );
        if (proxyAsset && proxyAsset.status >= 200 && proxyAsset.status < 300) {
          const assetKind = classifyContentType(proxyAsset.contentType);
          if (assetKind.kind !== 'binary') {
            const body = proxyAsset.body ?? '';
            if (body.length <= maxAssetBytes && !body.includes('\u0000')) {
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
              files.push({ path: assetPath, content: body, language });
              assetFetched = true;
            }
          } else {
            assetFetched = true;
          }
        }
      } else {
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
            Math.min(timeoutMs, 5000),
          );
          if (assetRes.type !== 'opaque' && assetRes.ok) {
            const assetKind = classifyContentType(assetRes.headers.get('content-type'));
            if (assetKind.kind !== 'binary') {
              const lenHeader = assetRes.headers.get('content-length');
              if (!lenHeader || Number(lenHeader) <= maxAssetBytes) {
                const body = await assetRes.text();
                if (body.length <= maxAssetBytes && !body.includes('\u0000')) {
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
                  files.push({ path: assetPath, content: body, language });
                  assetFetched = true;
                }
              }
            } else {
              assetFetched = true;
            }
          }
        } catch {
          // Direct asset fetch failed (CORS)
        }

        if (
          !assetFetched &&
          fetchStrategy === 'public-cors-relay' &&
          asset.kind === 'script' &&
          asset.resolvedUrl.origin === finalParsedUrl.origin &&
          relayAssetFetches < 4
        ) {
          relayAssetFetches++;
          const relayAsset = await fetchViaPublicCorsRelay(
            fetchFn,
            assetHref,
            Math.min(timeoutMs, 5000),
            { allowJinaReader: false },
          );
          if (
            relayAsset &&
            relayAsset.body.length <= maxAssetBytes &&
            !relayAsset.body.includes('\u0000')
          ) {
            const assetPath = deriveAssetFilePath(
              asset.resolvedUrl,
              finalParsedUrl.origin,
              asset.kind,
              usedPaths,
            );
            files.push({ path: assetPath, content: relayAsset.body, language: 'js' });
            assetFetched = true;
          }
        }
      }

      if (!assetFetched) {
        blockedAssets.push(assetHref);
      }
    }

    // Probe same-origin <a href> links directly or via local audit proxy
    if (fetchStrategy === 'direct' || fetchStrategy === 'local-proxy') {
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
        if (fetchStrategy === 'local-proxy') {
          let probePayload = await fetchViaLocalProxy(
            fetchFn,
            target.resolvedUrl,
            Math.min(timeoutMs, 5000),
            'HEAD',
          );
          if (probePayload && probePayload.status === 405) {
            probePayload = await fetchViaLocalProxy(
              fetchFn,
              target.resolvedUrl,
              Math.min(timeoutMs, 5000),
              'GET',
            );
          }
          if (!probePayload) {
            corsBlockedLinks++;
          } else if (probePayload.status >= 400) {
            probedBrokenLinks++;
            probedBrokenLinkDetails.push({
              url: target.resolvedUrl,
              status: probePayload.status,
              filePath: primaryFilePath,
              line: target.line,
              snippet: target.snippet,
            });
          }
        } else {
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
    }
  }

  const hasPartialCors = blockedAssets.length > 0 && fetchStrategy === 'direct';
  const corsStatus: LiveCorsStatus = hasPartialCors ? 'partial-cors' : 'accessible';

  const summaryParts: string[] = [
    fetchStrategy === 'public-cors-relay'
      ? `Inspected ${finalUrlString} via public CORS relay (${relayHost ?? DEFAULT_RELAY_HOST}, ${files.length} file${files.length === 1 ? '' : 's'}).`
      : fetchStrategy === 'local-proxy'
        ? `Inspected ${finalUrlString} via local audit proxy (HTTP ${primaryStatus ?? 200}, ${files.length} accessible file${files.length === 1 ? '' : 's'}).`
        : fetchStrategy === 'github-raw'
          ? `Inspected raw GitHub file ${primaryFilePath} (${files.length} file).`
          : `Inspected ${finalUrlString} (HTTP ${primaryStatus ?? 200}, ${files.length} accessible file${files.length === 1 ? '' : 's'}).`,
  ];

  if (fetchStrategy === 'public-cors-relay') {
    summaryParts.push(
      'Direct browser Fetch was blocked by origin CORS, so HTML and same-origin scripts were retrieved via the public relay; origin-only response headers remain unexposed.',
    );
  } else if (fetchStrategy === 'local-proxy') {
    summaryParts.push(
      'Direct browser Fetch was blocked by origin CORS, so the local Node audit proxy retrieved full HTML, linked assets, and origin HTTP security headers.',
    );
  } else if (hasPartialCors) {
    summaryParts.push(
      `Browser CORS blocked reading ${blockedAssets.length} linked asset${blockedAssets.length === 1 ? '' : 's'}.`,
    );
  }

  if (fetchStrategy === 'direct' && corsRestrictedHeaders.length > 0) {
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
      fetchStrategy,
      relayHost,
      siteContext,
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
