import type { AuditFinding, AuditRule, ScannedFile } from '../../types/audit.ts';
import {
  createFinding,
  extractEnclosingBlock,
  getLineAndColumn,
  isCodeFile,
  stripCommentsPreserveLines,
} from '../shared.ts';

const RULE_META = {
  ruleId: 'missing-rate-limit',
  unitName: 'missing-rate-limit',
  severity: 'HIGH' as const,
  owaspAsvs: 'V2.2 / V11.1 Brute-Force & Abuse Prevention',
  euStandard: 'NIS2' as const,
  category: 'access-control' as const,
};

const SENSITIVE_ROUTE_RE =
  /(?:router|app|server)\.(?:post|put|patch|all)\s*\(\s*(['"`])([^'"`]*\/(?:login|signin|auth|register|signup|reset-password|forgot-password|checkout|payment|pay|token|mfa|otp|2fa|transfer|refund|api\/admin(?:\/[^'"`]*)?)[^'"`]*)\1|(?:router|app|server)\.(?:get|delete)\s*\(\s*(['"`])([^'"`]*\/api\/admin(?:\/[^'"`]*)?)\3/gi;

const RATE_LIMIT_TOKEN_RE =
  /\b(?:rateLimit|rateLimiter|express-rate-limit|Ratelimit|throttle|limitRequests|\w*Limiter|\w*RateLimiter)\b/;

const GLOBAL_USE_RE =
  /(?:app|router|server)\.use\s*\(\s*(?:(['"`])([^'"`]+)\1\s*,\s*)?([^)]+)\)/g;

function getGlobalRateLimitPrefixes(cleaned: string): {
  hasUnscopedGlobal: boolean;
  prefixes: string[];
} {
  let hasUnscopedGlobal = false;
  const prefixes: string[] = [];

  const re = new RegExp(GLOBAL_USE_RE.source, GLOBAL_USE_RE.flags);
  let match: RegExpExecArray | null;
  while ((match = re.exec(cleaned)) !== null) {
    const prefix = match[2];
    const middlewareExpr = match[3] ?? '';
    if (!RATE_LIMIT_TOKEN_RE.test(middlewareExpr)) {
      continue;
    }
    if (!prefix || prefix === '/' || prefix === '*') {
      hasUnscopedGlobal = true;
    } else {
      prefixes.push(prefix);
    }
  }

  return { hasUnscopedGlobal, prefixes };
}

export const missingRateLimitRule: AuditRule = {
  id: RULE_META.ruleId,
  unitName: RULE_META.unitName,
  name: 'Auth, Admin & Payment Endpoint Rate-Limiting Check',
  description:
    'Detects authentication, MFA/OTP, password-reset, payment/checkout/refund/transfer, and /api/admin routes that lack per-route or global rate-limiting middleware.',
  category: RULE_META.category,
  severity: RULE_META.severity,
  owaspAsvs: RULE_META.owaspAsvs,
  euStandard: RULE_META.euStandard,
  supportedExtensions: ['.ts', '.tsx', '.js', '.jsx', '.mts', '.cts', '.mjs', '.cjs'],
  scan(file: ScannedFile): AuditFinding[] {
    if (!isCodeFile(file)) return [];
    const cleaned = stripCommentsPreserveLines(file.content);

    const { hasUnscopedGlobal, prefixes } = getGlobalRateLimitPrefixes(cleaned);
    if (hasUnscopedGlobal) {
      return [];
    }

    const findings: AuditFinding[] = [];
    const seenLines = new Set<number>();
    const re = new RegExp(SENSITIVE_ROUTE_RE.source, SENSITIVE_ROUTE_RE.flags);
    let match: RegExpExecArray | null;
    while ((match = re.exec(cleaned)) !== null) {
      const routePath = match[2] ?? match[4] ?? '';
      if (prefixes.some((p) => routePath.startsWith(p))) {
        continue;
      }

      const routeBlock = extractEnclosingBlock(cleaned, match.index);
      if (RATE_LIMIT_TOKEN_RE.test(routeBlock)) {
        continue;
      }

      const { line, column } = getLineAndColumn(cleaned, match.index);
      if (seenLines.has(line)) continue;
      seenLines.add(line);

      findings.push(
        createFinding({
          ...RULE_META,
          file,
          line,
          column,
          title: 'Sensitive auth, admin, or payment route missing rate-limiting middleware',
          exploitScenario:
            'Without per-route or global rate limiting on login, MFA/OTP, password-reset, checkout/transfer/refund, or /api/admin endpoints, attackers can run credential stuffing, OTP brute-force, or card-testing attacks.',
          fixCode: `import rateLimit from 'express-rate-limit';

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
});

router.post('/login', authLimiter, loginHandler);`,
          remediationSummary:
            'Attach strict per-IP/per-account rate-limiting middleware to every authentication, MFA, admin, and payment endpoint.',
          index: findings.length,
        }),
      );
    }

    return findings;
  },
};
