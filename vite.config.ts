import { lookup } from 'node:dns/promises';
import { isIP, isIPv4, isIPv6 } from 'node:net';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { defineConfig, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';

interface LocalProxyResponse {
  ok: boolean;
  status: number;
  finalUrl: string;
  contentType: string | null;
  headers: Record<string, string>;
  body?: string;
  error?: string;
}

const PROXY_ROUTE = '/__audit_proxy';
const PROXY_TIMEOUT_MS = 12_000;
const MAX_REDIRECTS = 5;
const MAX_BODY_BYTES = 2_500_000;

function isBlockedIpv4(ip: string): boolean {
  const parts = ip.split('.');
  if (parts.length !== 4) return true;
  const octets = parts.map((p) => Number(p));
  if (octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;

  const [a, b] = octets;
  if (a === 0) return true; // 0.0.0.0/8 unspecified
  if (a === 10) return true; // 10.0.0.0/8 private
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 private
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 private
  if (a >= 224) return true; // 224.0.0.0/4 multicast & 240.0.0.0/4 reserved
  return false;
}

function parseIpv6Hextets(rawIp: string): number[] | null {
  const clean = rawIp.replace(/^\[|\]$/g, '').split('%')[0].toLowerCase();
  if (!isIPv6(clean)) return null;

  let working = clean;
  // Convert trailing dotted IPv4 (e.g., ::ffff:127.0.0.1) into two hex groups
  const lastColon = working.lastIndexOf(':');
  const tail = lastColon >= 0 ? working.slice(lastColon + 1) : '';
  if (tail.includes('.')) {
    if (!isIPv4(tail)) return null;
    const octets = tail.split('.').map((n) => Number(n));
    const hi = ((octets[0] << 8) | octets[1]).toString(16);
    const lo = ((octets[2] << 8) | octets[3]).toString(16);
    working = `${working.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const doubleColonParts = working.split('::');
  if (doubleColonParts.length > 2) return null;

  let groups: string[];
  if (doubleColonParts.length === 2) {
    const left = doubleColonParts[0] ? doubleColonParts[0].split(':') : [];
    const right = doubleColonParts[1] ? doubleColonParts[1].split(':') : [];
    const missing = 8 - (left.length + right.length);
    if (missing < 0) return null;
    groups = [...left, ...Array<string>(missing).fill('0'), ...right];
  } else {
    groups = working.split(':');
  }

  if (groups.length !== 8) return null;
  const hextets = groups.map((g) => parseInt(g || '0', 16));
  if (hextets.some((h) => !Number.isInteger(h) || h < 0 || h > 0xffff)) return null;
  return hextets;
}

function isBlockedIp(rawIp: string): boolean {
  const clean = rawIp.replace(/^\[|\]$/g, '').split('%')[0];
  if (isIPv4(clean)) {
    return isBlockedIpv4(clean);
  }
  const h = parseIpv6Hextets(clean);
  if (!h) return true;

  // :: unspecified
  if (h.every((v) => v === 0)) return true;
  // ::1 loopback
  if (h.slice(0, 7).every((v) => v === 0) && h[7] === 1) return true;
  // fc00::/7 unique local / private
  if ((h[0] & 0xfe00) === 0xfc00) return true;
  // fe80::/10 link-local
  if ((h[0] & 0xffc0) === 0xfe80) return true;
  // ff00::/8 multicast
  if ((h[0] & 0xff00) === 0xff00) return true;
  // 64:ff9b::/96 NAT64
  if (h[0] === 0x0064 && h[1] === 0xff9b && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0) {
    return true;
  }

  const ipv4FromLow32 = `${(h[6] >> 8) & 0xff}.${h[6] & 0xff}.${(h[7] >> 8) & 0xff}.${h[7] & 0xff}`;
  // ::ffff:0:0/96 IPv4-mapped IPv6 (dotted or hex)
  if (h.slice(0, 5).every((v) => v === 0) && h[5] === 0xffff) {
    return isBlockedIpv4(ipv4FromLow32);
  }
  // ::/96 IPv4-compatible IPv6
  if (h.slice(0, 6).every((v) => v === 0) && (h[6] !== 0 || h[7] > 1)) {
    return isBlockedIpv4(ipv4FromLow32);
  }
  // 2002::/16 6to4 carrying embedded IPv4
  if (h[0] === 0x2002) {
    const ipv4From6to4 = `${(h[1] >> 8) & 0xff}.${h[1] & 0xff}.${(h[2] >> 8) & 0xff}.${h[2] & 0xff}`;
    return isBlockedIpv4(ipv4From6to4);
  }

  return false;
}

function hasNonCanonicalIpv4Literal(rawUrl: string): boolean {
  const match = rawUrl.match(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/([^/?#]+)/);
  if (!match) return false;
  let authority = match[1];
  if (authority.includes('@')) {
    return true; // userinfo rejected separately too
  }
  if (authority.startsWith('[')) {
    return false;
  }
  const colonIdx = authority.lastIndexOf(':');
  if (colonIdx > 0) {
    authority = authority.slice(0, colonIdx);
  }
  const host = authority.replace(/\.+$/, '');
  if (!host) return false;

  // Detect integer, hex, octal, or shorthand IPv4 representations (e.g. 2130706433, 0x7f000001, 0177.0.0.1, 127.1)
  if (/^(?:0x[0-9a-f]+|0[0-7]+|\d+)(?:\.(?:0x[0-9a-f]+|0[0-7]+|\d+))*$/i.test(host)) {
    const parts = host.split('.');
    if (parts.length !== 4) return true;
    for (const part of parts) {
      if (/^0x/i.test(part)) return true;
      if (part.length > 1 && part.startsWith('0')) return true;
      const num = Number(part);
      if (!Number.isInteger(num) || num < 0 || num > 255) return true;
    }
  }
  return false;
}

async function validateProxyTargetUrl(rawUrl: string): Promise<URL> {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    throw new Error('Missing target URL.');
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error('Invalid target URL.');
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Only http:// and https:// URLs are allowed.');
  }

  if (parsed.username || parsed.password) {
    throw new Error('URLs containing userinfo credentials are not allowed.');
  }

  if (hasNonCanonicalIpv4Literal(trimmed)) {
    throw new Error('Non-canonical numeric or hex/octal IPv4 hostnames are not allowed.');
  }

  const host = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase().replace(/\.+$/, '');
  if (
    !host ||
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal')
  ) {
    throw new Error('Local and internal hostnames are blocked.');
  }

  if (isIP(host) !== 0) {
    if (isBlockedIp(host)) {
      throw new Error('Target IP address is in a blocked private, loopback, or reserved range.');
    }
    return parsed;
  }

  let resolvedAddresses: Array<{ address: string; family: number }>;
  try {
    resolvedAddresses = await lookup(host, { all: true });
  } catch {
    throw new Error(`DNS resolution failed for host "${host}".`);
  }

  if (!resolvedAddresses || resolvedAddresses.length === 0) {
    throw new Error(`No DNS records resolved for host "${host}".`);
  }

  for (const entry of resolvedAddresses) {
    if (isBlockedIp(entry.address)) {
      throw new Error('Target hostname resolves to a blocked private, loopback, or reserved IP.');
    }
  }

  return parsed;
}

function isBinaryMime(rawContentType: string | null): boolean {
  const mime = (rawContentType ?? '').split(';')[0].trim().toLowerCase();
  if (!mime) return false;
  return (
    mime.startsWith('image/') ||
    mime.startsWith('audio/') ||
    mime.startsWith('video/') ||
    mime.startsWith('font/') ||
    mime === 'application/pdf' ||
    mime === 'application/octet-stream' ||
    mime === 'application/zip' ||
    mime === 'application/gzip' ||
    mime === 'application/wasm'
  );
}

async function readBodyWithByteCap(res: Response, maxBytes: number): Promise<string> {
  if (!res.body) {
    return '';
  }
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;

      const remaining = maxBytes - totalBytes;
      if (remaining <= 0) {
        await reader.cancel().catch(() => {});
        break;
      }

      if (value.byteLength > remaining) {
        chunks.push(value.subarray(0, remaining));
        totalBytes += remaining;
        await reader.cancel().catch(() => {});
        break;
      }

      chunks.push(value);
      totalBytes += value.byteLength;
    }
  } finally {
    reader.releaseLock();
  }

  if (totalBytes === 0) return '';
  const merged = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder('utf-8', { fatal: false }).decode(merged);
}

function extractLowercasedHeaders(resHeaders: Headers): Record<string, string> {
  const out: Record<string, string> = {};
  resHeaders.forEach((value, key) => {
    out[key.toLowerCase()] = value;
  });
  const maybeGetSetCookie = (resHeaders as Headers & { getSetCookie?: () => string[] }).getSetCookie;
  if (typeof maybeGetSetCookie === 'function') {
    const cookies = maybeGetSetCookie.call(resHeaders);
    if (cookies.length > 0) {
      out['set-cookie'] = cookies.join('; ');
    }
  }
  return out;
}

function sendJson(res: ServerResponse, payload: LocalProxyResponse): void {
  res.statusCode = 200;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify(payload));
}

async function handleAuditProxyRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const method = (req.method ?? 'GET').toUpperCase();
  if (method !== 'GET') {
    sendJson(res, {
      ok: false,
      status: 405,
      finalUrl: '',
      contentType: null,
      headers: {},
      error: 'Method not allowed.',
    });
    return;
  }

  const reqUrl = new URL(req.url ?? PROXY_ROUTE, 'http://localhost');
  const rawTarget = reqUrl.searchParams.get('url') ?? '';
  const upstreamMethodParam = (reqUrl.searchParams.get('method') ?? 'GET').toUpperCase();
  const upstreamMethod = upstreamMethodParam === 'HEAD' ? 'HEAD' : 'GET';

  let currentUrl: URL;
  try {
    currentUrl = await validateProxyTargetUrl(rawTarget);
  } catch (err) {
    sendJson(res, {
      ok: false,
      status: 400,
      finalUrl: rawTarget,
      contentType: null,
      headers: {},
      error: err instanceof Error ? err.message : 'Invalid or blocked target URL.',
    });
    return;
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), PROXY_TIMEOUT_MS);

  try {
    let hops = 0;
    let upstreamRes: Response | null = null;

    while (true) {
      upstreamRes = await fetch(currentUrl.toString(), {
        method: upstreamMethod,
        redirect: 'manual',
        signal: controller.signal,
        headers: {
          Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
          'Accept-Language': 'en-US,en;q=0.9,de;q=0.8',
          'User-Agent':
            'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
        },
      });

      const isRedirect =
        upstreamRes.status === 301 ||
        upstreamRes.status === 302 ||
        upstreamRes.status === 303 ||
        upstreamRes.status === 307 ||
        upstreamRes.status === 308;
      const locationHeader = upstreamRes.headers.get('location');

      if (isRedirect && locationHeader) {
        await upstreamRes.body?.cancel().catch(() => {});
        hops++;
        if (hops > MAX_REDIRECTS) {
          sendJson(res, {
            ok: false,
            status: 508,
            finalUrl: currentUrl.toString(),
            contentType: null,
            headers: {},
            error: `Exceeded maximum of ${MAX_REDIRECTS} HTTP redirects.`,
          });
          return;
        }

        let nextCandidate: string;
        try {
          nextCandidate = new URL(locationHeader, currentUrl).toString();
        } catch {
          sendJson(res, {
            ok: false,
            status: 502,
            finalUrl: currentUrl.toString(),
            contentType: null,
            headers: {},
            error: 'Invalid redirect Location header.',
          });
          return;
        }

        try {
          currentUrl = await validateProxyTargetUrl(nextCandidate);
        } catch (err) {
          sendJson(res, {
            ok: false,
            status: 400,
            finalUrl: currentUrl.toString(),
            contentType: null,
            headers: {},
            error: err instanceof Error ? err.message : 'Redirect target blocked by SSRF guard.',
          });
          return;
        }

        continue;
      }

      break;
    }

    const contentType = upstreamRes.headers.get('content-type');
    const headers = extractLowercasedHeaders(upstreamRes.headers);
    const finalUrl = currentUrl.toString();

    let body = '';
    if (upstreamMethod === 'HEAD' || isBinaryMime(contentType)) {
      await upstreamRes.body?.cancel().catch(() => {});
    } else {
      body = await readBodyWithByteCap(upstreamRes, MAX_BODY_BYTES);
    }

    sendJson(res, {
      ok: true,
      status: upstreamRes.status,
      finalUrl,
      contentType,
      headers,
      body,
    });
  } catch (err) {
    const isAbort =
      typeof err === 'object' && err !== null && 'name' in err && (err as { name?: unknown }).name === 'AbortError';
    sendJson(res, {
      ok: false,
      status: isAbort ? 504 : 502,
      finalUrl: currentUrl.toString(),
      contentType: null,
      headers: {},
      error: isAbort
        ? `Upstream request timed out after ${PROXY_TIMEOUT_MS} ms.`
        : err instanceof Error
          ? err.message
          : 'Upstream fetch failed.',
    });
  } finally {
    clearTimeout(timeout);
  }
}

function attachAuditProxyMiddleware(
  middlewares: { use: (route: string, fn: (req: IncomingMessage, res: ServerResponse, next: () => void) => void) => void },
): void {
  middlewares.use(PROXY_ROUTE, (req, res, next) => {
    const pathOnly = (req.url ?? '').split('?')[0];
    if (pathOnly && pathOnly !== '/' && pathOnly !== PROXY_ROUTE) {
      next();
      return;
    }
    void handleAuditProxyRequest(req, res).catch(() => {
      if (!res.writableEnded) {
        sendJson(res, {
          ok: false,
          status: 500,
          finalUrl: '',
          contentType: null,
          headers: {},
          error: 'Internal audit proxy error.',
        });
      }
    });
  });
}

function euAuditorProxyPlugin(): Plugin {
  return {
    name: 'eu-auditor-local-proxy',
    configureServer(server) {
      attachAuditProxyMiddleware(server.middlewares);
    },
    configurePreviewServer(server) {
      attachAuditProxyMiddleware(server.middlewares);
    },
  };
}

export default defineConfig({
  base: './',
  plugins: [react(), euAuditorProxyPlugin()],
  test: {
    environment: 'node',
    include: ['tests/**/*.test.ts'],
  },
});
