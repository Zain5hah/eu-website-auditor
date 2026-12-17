import type { AuditFinding, AuditRule, ScannedFile } from '../../types/audit.ts';
import {
  createFinding,
  extractEnclosingBlock,
  getLineAndColumn,
  isCodeFile,
  scanPatterns,
  stripCommentsPreserveLines,
  type PatternSpec,
} from '../shared.ts';

const RULE_META = {
  ruleId: 'single-admin-rbac',
  unitName: 'single-admin-rbac',
  severity: 'CRITICAL' as const,
  owaspAsvs: 'V4.1 Access Control Design',
  euStandard: 'NIS2' as const,
  category: 'access-control' as const,
};

const ALWAYS_FLAG_PATTERNS: PatternSpec[] = [
  {
    regex:
      /(?:const|let|var)\s+\{\s*[^}]*\b(?:role|isAdmin|isSuperAdmin|permissions)\b[^}]*\}\s*=\s*req\.(?:body|query)\b|\breq\.(?:body|query)\.(?:role|isAdmin|isSuperAdmin|permissions)\b/g,
    title: 'Client-supplied privilege field (role/isAdmin) trusted from request input',
    severity: 'CRITICAL',
    exploitScenario:
      'An attacker registers or updates their profile with {"role": "admin", "isAdmin": true} or ?role=admin, escalating privileges to full administrator.',
    fixCode: `// Strip privilege fields and enforce single-admin server-side policy
const { email, displayName } = validateProfileInput(req.body);
// Never read role, isAdmin, or permissions from req.body or req.query`,
    remediationSummary:
      'Reject or strip role/isAdmin/permissions from client payloads and query parameters; derive authorization strictly from server-side session state.',
  },
  {
    regex:
      /(?:Object\.assign\s*\(\s*\w+\s*,\s*req\.body\s*\)|(?:\.create|\.update|\.findByIdAndUpdate|\.upsert)\s*\(\s*(?:\{[^}]*\.\.\.req\.body[^}]*\}|req\.body\s*)\))/g,
    title: 'Mass assignment of request body into user/account persistence',
    severity: 'CRITICAL',
    exploitScenario:
      'Spreading req.body directly into a database create/update call lets any user overwrite protected columns such as role, isAdmin, or verified.',
    fixCode: `// Explicitly pick allowlisted fields only
const safeUpdate = { displayName: parsed.displayName, locale: parsed.locale };
await userRepo.update(userId, safeUpdate);`,
    remediationSummary:
      'Use an explicit field allowlist (DTO/Zod schema) before persisting user records.',
  },
  {
    regex:
      /(?:localStorage|sessionStorage)\.getItem\s*\(\s*['"`](?:role|isAdmin|userRole|admin)['"`]\s*\)|req\.headers\[['"`]x-(?:user-)?(?:role|admin)['"`]\]/gi,
    title: 'Client-controlled storage or header used for RBAC decision',
    severity: 'HIGH',
    exploitScenario:
      'A user modifies localStorage or sends a forged x-user-role: admin HTTP header in DevTools or curl to bypass access controls.',
    fixCode: `// Verify signed server session / JWT claims issued by the backend
const session = await verifySessionCookie(req);
if (!session || session.userId !== SINGLE_ADMIN_USER_ID) {
  return res.status(403).json({ error: 'Forbidden' });
}`,
    remediationSummary:
      'Never trust browser storage or unverified client headers for authorization.',
  },
  {
    regex:
      /(?:email\s*===\s*['"`][^'"`]*admin[^'"`]*['"`]|password\s*===\s*['"`][^'"`]{4,}['"`]|['"`]x-(?:admin|master)-(?:secret|key)['"`]\s*\]\s*===)/gi,
    title: 'Hardcoded admin backdoor check detected',
    severity: 'CRITICAL',
    exploitScenario:
      'Anyone who inspects the bundle or guesses the hardcoded admin email/secret gains instant unauthenticated administrative access.',
    fixCode: `// Authenticate via hashed credentials and enforce single-admin lock in DB
const isValid = await verifyPasswordHash(password, adminRecord.passwordHash);`,
    remediationSummary:
      'Remove all hardcoded admin emails, passwords, and backdoor headers.',
  },
  {
    regex:
      /\b(?:ADMIN_EMAILS|ADMIN_IDS|ADMIN_USERS|SUPER_ADMINS|adminEmails|adminIds|adminUsers|superAdmins)\s*(?:=\s*\[|\.\s*(?:includes|has)\s*\()/g,
    title: 'Multi-admin allowlist array violates single-admin access control',
    severity: 'HIGH',
    exploitScenario:
      'Maintaining an array of multiple admin emails or user IDs enables shared/multi-admin privilege sprawl and bypasses strict single-administrator accountability.',
    fixCode: `// Enforce a single immutable administrator ID bound at bootstrap
const SINGLE_ADMIN_USER_ID = process.env.SINGLE_ADMIN_USER_ID;
if (!session || session.userId !== SINGLE_ADMIN_USER_ID) {
  return res.status(403).json({ error: 'Forbidden' });
}`,
    remediationSummary:
      'Replace multi-admin allowlist arrays with a single-administrator identity invariant enforced in the database and session check.',
  },
  {
    regex: /\bpermissions\s*:\s*\[\s*['"`]\*['"`]\s*\]/g,
    title: 'Wildcard permission grant (permissions: ["*"]) detected',
    severity: 'CRITICAL',
    exploitScenario:
      'Granting wildcard "*" permissions disables least-privilege boundaries and exposes every administrative and destructive operation to that principal.',
    fixCode: `// Grant explicit least-privilege scopes instead of wildcard '*'
const permissions = ['orders:read', 'profile:update'] as const;`,
    remediationSummary:
      'Replace wildcard "*" permissions with explicit, minimal least-privilege scopes.',
  },
];

const ADMIN_PROVISION_RE =
  /(?:createAdmin|seedAdmin|promoteToAdmin|addAdmin|inviteAdmin|grantAdmin)\s*\([^)]*\)|\bsetRole\s*\([^)]*['"`](?:admin|superadmin)['"`][^)]*\)|(?:role\s*:\s*['"`](?:admin|superadmin)['"`]|isAdmin\s*:\s*true)/g;

const ADMIN_ROUTE_RE =
  /(?:app|router|server|fastify)\.(?:get|post|put|patch|delete|all)\s*\(\s*['"`][^'"`]*\/api\/admin(?:\/[^'"`]*)?['"`]/gi;

const ADMIN_ROUTE_AUTH_GUARD_RE =
  /(?:require(?:Auth|Admin|SingleAdmin)|ensureAdmin|verify(?:Admin|Session|Jwt|Token)|authenticate|authMiddleware|isAdminMiddleware|SINGLE_ADMIN|singleAdmin|req\.user\b|session\.)/i;

function hasSingleAdminLockGuard(blockContent: string): boolean {
  return /existingAdmin|adminCount\s*(?:===|>=|>|<=|<)\s*[01]|SINGLE_ADMIN|singleAdminLock|count\s*\(\s*\{\s*where\s*:\s*\{\s*role\s*:\s*['"`]admin['"`]/i.test(
    blockContent,
  );
}

export const singleAdminRbacRule: AuditRule = {
  id: RULE_META.ruleId,
  unitName: RULE_META.unitName,
  name: 'Single-Admin Access Control & Privilege Escalation Lock',
  description:
    'Detects dual/multiple admin creation without per-handler single-admin lock, multi-admin allowlists, wildcard permissions, unprotected /api/admin routes, hardcoded admin backdoors, client-side role checks, and mass assignment.',
  category: RULE_META.category,
  severity: RULE_META.severity,
  owaspAsvs: RULE_META.owaspAsvs,
  euStandard: RULE_META.euStandard,
  supportedExtensions: ['.ts', '.tsx', '.js', '.jsx', '.mts', '.cts', '.mjs', '.cjs'],
  scan(file: ScannedFile): AuditFinding[] {
    if (!isCodeFile(file)) return [];
    const cleaned = stripCommentsPreserveLines(file.content);
    const findings = scanPatterns(file, cleaned, ALWAYS_FLAG_PATTERNS, RULE_META);
    const seenKeys = new Set<string>(findings.map((f) => `${f.title}:${f.line}`));

    // Per-handler single-admin lock check via extractEnclosingBlock()
    const provRe = new RegExp(ADMIN_PROVISION_RE.source, ADMIN_PROVISION_RE.flags);
    let match: RegExpExecArray | null;
    while ((match = provRe.exec(cleaned)) !== null) {
      const block = extractEnclosingBlock(cleaned, match.index);
      const isSuperAdmin = /superadmin/i.test(match[0]);
      if (!isSuperAdmin && hasSingleAdminLockGuard(block)) {
        continue;
      }
      const { line, column } = getLineAndColumn(cleaned, match.index);
      const title = isSuperAdmin
        ? 'Superadmin role assignment bypasses single-admin privilege boundary'
        : 'Admin creation/promotion without verifiable single-admin lock';
      const dedupeKey = `${title}:${line}`;
      if (seenKeys.has(dedupeKey)) continue;
      seenKeys.add(dedupeKey);

      findings.push(
        createFinding({
          ...RULE_META,
          file,
          line,
          column,
          severity: isSuperAdmin ? 'CRITICAL' : 'HIGH',
          title,
          exploitScenario:
            'Without a strict per-handler single-admin invariant (e.g. checking existingAdminCount === 0 inside a unique DB constraint/transaction), an attacker or secondary endpoint can mint additional admin or superadmin accounts.',
          fixCode: `// Enforce single-admin invariant inside a serialized DB transaction
const existingAdminCount = await db.users.count({ where: { role: 'admin' } });
if (existingAdminCount >= 1) {
  throw new Error('Single-admin lock violated: an administrator already exists');
}`,
          remediationSummary:
            'Enforce a strict single-admin invariant (DB unique partial index + count === 0 guard) inside every admin provisioning handler and remove superadmin elevation paths.',
          index: findings.length,
        }),
      );
    }

    // Per-route check for unprotected /api/admin endpoints
    const adminRouteRe = new RegExp(ADMIN_ROUTE_RE.source, ADMIN_ROUTE_RE.flags);
    while ((match = adminRouteRe.exec(cleaned)) !== null) {
      const block = extractEnclosingBlock(cleaned, match.index);
      if (ADMIN_ROUTE_AUTH_GUARD_RE.test(block)) {
        continue;
      }
      const { line, column } = getLineAndColumn(cleaned, match.index);
      const title = 'Admin route (/api/admin) missing authentication and single-admin enforcement';
      const dedupeKey = `${title}:${line}`;
      if (seenKeys.has(dedupeKey)) continue;
      seenKeys.add(dedupeKey);

      findings.push(
        createFinding({
          ...RULE_META,
          file,
          line,
          column,
          severity: 'CRITICAL',
          title,
          exploitScenario:
            'Exposing an /api/admin endpoint without verified authentication and single-admin enforcement lets unauthenticated or standard users invoke privileged administrative actions.',
          fixCode: `router.post('/api/admin/action', requireAuth, requireSingleAdmin, async (req, res) => {
  // Authorized single-admin handler
});`,
          remediationSummary:
            'Attach authentication and single-admin authorization middleware to every /api/admin route.',
          index: findings.length,
        }),
      );
    }

    return findings;
  },
};
