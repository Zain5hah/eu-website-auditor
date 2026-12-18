import type { AuditFinding, AuditRule, ScannedFile } from '../../types/audit.ts';
import {
  createFinding,
  extractEnclosingBlock,
  getLineAndColumn,
  isCodeFile,
  maskHtmlToInlineScriptsPreserveLines,
  scanPatterns,
  stripCommentsPreserveLines,
  type PatternSpec,
} from '../shared.ts';

const RULE_META = {
  ruleId: 'auth-session-security',
  unitName: 'auth-session-security',
  severity: 'CRITICAL' as const,
  owaspAsvs: 'V2.4 / V3.4 / V9.1 Auth, Session & TLS Security',
  euStandard: 'NIS2' as const,
  category: 'access-control' as const,
};

const PATTERNS: PatternSpec[] = [
  {
    regex:
      /\balgorithms\s*:\s*\[[^\]]*['"`]none['"`][^\]]*\]|\bignoreExpiration\s*:\s*true\b/g,
    title: 'JWT verification weakened with alg: "none" or ignoreExpiration: true',
    severity: 'CRITICAL',
    owaspAsvs: 'V3.5 Token Verification',
    euStandard: 'NIS2',
    exploitScenario:
      'Allowing the "none" algorithm or ignoring token expiration lets attackers forge unsigned JWTs or replay expired session tokens indefinitely.',
    fixCode: `const payload = jwt.verify(token, publicKey, {
  algorithms: ['EdDSA', 'RS256'],
  ignoreExpiration: false,
});`,
    remediationSummary:
      'Pin strong asymmetric/HMAC JWT algorithms and never set ignoreExpiration: true in production.',
  },
  {
    regex:
      /\b(?:password|passwd|pwd)\s*(?:===|==|!==|!=)\s*(?:user|account|admin|record|dbUser)\.(?:password|passwd|pwd)\b|\b(?:user|account|admin|record|dbUser)\.(?:password|passwd|pwd)\s*(?:===|==|!==|!=)\s*(?:password|passwd|pwd)\b|\bcrypto\.createHash\s*\(\s*['"`](?:md5|sha1)['"`]\s*\)\s*\.\s*update\s*\([^)]*(?:password|passwd|pwd|secret)/gi,
    title: 'Plaintext password comparison or weak MD5/SHA-1 password hashing',
    severity: 'CRITICAL',
    owaspAsvs: 'V2.4 Credential Storage',
    euStandard: 'GDPR Art. 25/32',
    exploitScenario:
      'Storing plaintext passwords or unsalted MD5/SHA-1 hashes lets an attacker crack dumped credentials instantaneously and allows timing side-channel leaks.',
    fixCode: `import argon2 from 'argon2';
const valid = await argon2.verify(user.passwordHash, submittedPassword);`,
    remediationSummary:
      'Hash passwords exclusively with Argon2id, scrypt, or bcrypt and verify using constant-time hash comparison.',
  },
  {
    regex:
      /\b(?:auth|session|token|reset|otp|code|apiKey|csrf|nonce|verify|verification|invite|secret)\w*\s*[:=]\s*[^;\n]*\bMath\.random\s*\(\s*\)/gi,
    title: 'Predictable Math.random() used for security token, OTP, or session generation',
    severity: 'HIGH',
    owaspAsvs: 'V2.6 / V6.3 Cryptographic Randomness',
    euStandard: 'NIS2',
    exploitScenario:
      'Math.random() is not cryptographically secure; attackers observing a few outputs can predict password-reset tokens, OTPs, or session IDs.',
    fixCode: `import { randomBytes, randomInt } from 'node:crypto';
const resetToken = randomBytes(32).toString('hex');
const otp = String(randomInt(100000, 1000000));`,
    remediationSummary:
      'Replace Math.random() with crypto.randomBytes() or crypto.randomInt() for all security-sensitive tokens and OTPs.',
  },
  {
    regex: /\bhttpOnly\s*:\s*false\b|\bsecure\s*:\s*false\b/g,
    title: 'Session cookie missing HttpOnly or Secure protection',
    severity: 'HIGH',
    owaspAsvs: 'V3.4 Cookie-based Session Management',
    euStandard: 'NIS2',
    exploitScenario:
      'Cookies with httpOnly: false can be exfiltrated via XSS via document.cookie; cookies with secure: false can be intercepted over cleartext HTTP.',
    fixCode: `res.cookie('sid', sessionId, {
  httpOnly: true,
  secure: true,
  sameSite: 'lax',
  path: '/',
});`,
    remediationSummary:
      'Set httpOnly: true, secure: true, and sameSite: "lax" or "strict" on all session and auth cookies.',
  },
  {
    regex:
      /NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"`]?0['"`]?|\brejectUnauthorized\s*:\s*false\b/g,
    title: 'TLS certificate verification disabled (MITM exposure)',
    severity: 'CRITICAL',
    owaspAsvs: 'V9.1 Communications Security',
    euStandard: 'NIS2',
    exploitScenario:
      'Disabling TLS certificate validation allows active network attackers to intercept API keys, payment payloads, and user credentials via trivial man-in-the-middle attacks.',
    fixCode: `// Always enforce full TLS certificate validation in production
const agent = new https.Agent({ rejectUnauthorized: true });`,
    remediationSummary:
      'Remove NODE_TLS_REJECT_UNAUTHORIZED="0" and rejectUnauthorized: false; configure proper CA certificates instead.',
  },
  {
    regex:
      /(?:localStorage|sessionStorage)\.setItem\s*\(\s*(?:['"`][^'"`\n]*(?:password|passwd|token|jwt|secret|api[_-]?key|bearer|\bauth\b|auth[_-]|[_-]auth|userauth)[^'"`\n]*['"`]\s*,|[^,)\n]+,\s*[^;\n]*\b(?:password|passwd|token|jwt|secret|authToken|accessToken|refreshToken|idToken|apiKey|bearer)\b)/gi,
    title: 'Sensitive credential or auth token stored in browser localStorage/sessionStorage',
    severity: 'HIGH',
    owaspAsvs: 'V8.2 / V3.4 Client Credential Storage',
    euStandard: 'GDPR Art. 25/32',
    exploitScenario:
      'Credentials, JWTs, API keys, or session secrets saved in localStorage or sessionStorage can be stolen by any XSS payload or third-party script running on the page.',
    fixCode: `// Store authentication tokens exclusively in HttpOnly, Secure, SameSite cookies set by the server
await fetch('/api/auth/session', { method: 'POST', credentials: 'include' });`,
    remediationSummary:
      'Never store passwords, JWTs, auth tokens, or secrets in localStorage or sessionStorage; use HttpOnly Secure server cookies.',
  },
];

const JWT_DECODE_RE = /\bjwt\.decode\s*\(/g;
const JWT_VERIFY_RE = /\bjwt\.verify\s*\(/;
const SAMESITE_NONE_RE = /\bsameSite\s*:\s*['"`]none['"`]/gi;

export const authSessionSecurityRule: AuditRule = {
  id: RULE_META.ruleId,
  unitName: RULE_META.unitName,
  name: 'Authentication, JWT, Session & TLS Security',
  description:
    'Detects unverified jwt.decode(), alg:none/ignoreExpiration JWT flaws, plaintext/MD5/SHA1 passwords, Math.random() tokens, insecure cookie flags, and disabled TLS verification.',
  category: RULE_META.category,
  severity: RULE_META.severity,
  owaspAsvs: RULE_META.owaspAsvs,
  euStandard: RULE_META.euStandard,
  supportedExtensions: ['.ts', '.tsx', '.js', '.jsx', '.mts', '.cts', '.mjs', '.cjs', '.html', '.htm'],
  scan(file: ScannedFile): AuditFinding[] {
    if (!isCodeFile(file) && file.language !== 'html') return [];
    const cleaned = isCodeFile(file)
      ? stripCommentsPreserveLines(file.content)
      : maskHtmlToInlineScriptsPreserveLines(file.content);
    const findings = scanPatterns(file, cleaned, PATTERNS, RULE_META);
    const seenKeys = new Set<string>(findings.map((f) => `${f.title}:${f.line}`));

    // jwt.decode() without jwt.verify() in the enclosing handler/function
    const decodeRe = new RegExp(JWT_DECODE_RE.source, JWT_DECODE_RE.flags);
    let match: RegExpExecArray | null;
    while ((match = decodeRe.exec(cleaned)) !== null) {
      const block = extractEnclosingBlock(cleaned, match.index);
      if (JWT_VERIFY_RE.test(block)) continue;

      const { line, column } = getLineAndColumn(cleaned, match.index);
      const title = 'Unverified jwt.decode() used for authentication/claims without jwt.verify()';
      const key = `${title}:${line}`;
      if (seenKeys.has(key)) continue;
      seenKeys.add(key);

      findings.push(
        createFinding({
          ...RULE_META,
          file,
          line,
          column,
          severity: 'CRITICAL',
          owaspAsvs: 'V3.5 Token Verification',
          euStandard: 'NIS2',
          title,
          exploitScenario:
            'jwt.decode() parses the base64 payload without checking the cryptographic signature, allowing an attacker to forge any userId or role.',
          fixCode: `const claims = jwt.verify(token, process.env.JWT_PUBLIC_KEY!, {
  algorithms: ['RS256'],
});`,
          remediationSummary:
            'Always verify JWT signatures and claims with jwt.verify() using pinned algorithms instead of jwt.decode().',
          index: findings.length,
        }),
      );
    }

    // sameSite: 'none' without secure: true in the enclosing block/options object
    const sameSiteRe = new RegExp(SAMESITE_NONE_RE.source, SAMESITE_NONE_RE.flags);
    while ((match = sameSiteRe.exec(cleaned)) !== null) {
      const block = extractEnclosingBlock(cleaned, match.index);
      if (/\bsecure\s*:\s*true\b/.test(block)) continue;

      const { line, column } = getLineAndColumn(cleaned, match.index);
      const title = 'Cookie configured with sameSite: "none" without secure: true';
      const key = `${title}:${line}`;
      if (seenKeys.has(key)) continue;
      seenKeys.add(key);

      findings.push(
        createFinding({
          ...RULE_META,
          file,
          line,
          column,
          severity: 'HIGH',
          owaspAsvs: 'V3.4 Cookie-based Session Management',
          euStandard: 'NIS2',
          title,
          exploitScenario:
            'Using sameSite: "none" without secure: true permits cross-site cookie transmission without HTTPS transport protection.',
          fixCode: `res.cookie('sid', sessionId, {
  httpOnly: true,
  secure: true,
  sameSite: 'lax',
});`,
          remediationSummary:
            'Prefer sameSite: "lax"/"strict", or pair sameSite: "none" with secure: true.',
          index: findings.length,
        }),
      );
    }

    return findings;
  },
};
