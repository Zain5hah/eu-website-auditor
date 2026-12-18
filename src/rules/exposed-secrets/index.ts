import type { AuditFinding, AuditRule, ScannedFile } from '../../types/audit.ts';
import {
  createFinding,
  getLineAndColumn,
  isCodeFile,
  isExampleEnvPath,
  scanPatterns,
  stripCommentsInsideHtmlScriptsPreserveLines,
  stripCommentsPreserveLines,
  type PatternSpec,
} from '../shared.ts';

const RULE_META = {
  ruleId: 'exposed-secrets',
  unitName: 'exposed-secrets',
  severity: 'CRITICAL' as const,
  owaspAsvs: 'V2.10 / V6.4 Secret Management',
  euStandard: 'EU Cyber Resilience Act' as const,
  category: 'gdpr-cra-hygiene' as const,
};

const CODE_SECRET_PATTERNS: PatternSpec[] = [
  {
    regex: /\b(?:sk_live|rk_live|sk_test|pk_live|whsec)_[0-9a-zA-Z]{16,}\b/g,
    title: 'Hardcoded Stripe API or webhook signing key detected in source code',
    severity: 'CRITICAL',
    exploitScenario:
      'Anyone with read access to the repository or client bundle can use the Stripe secret or webhook signing key (sk_*/rk_*/whsec_*) to issue refunds, forge webhook events, or exfiltrate customer data.',
    fixCode: `const stripeSecretKey = process.env.STRIPE_SECRET_KEY;
if (!stripeSecretKey) throw new Error('Missing STRIPE_SECRET_KEY');`,
    remediationSummary:
      'Move Stripe keys and webhook secrets into server-only environment variables and rotate the exposed key immediately.',
  },
  {
    regex:
      /\b(?:ghp_[0-9a-zA-Z]{20,}|github_pat_[0-9a-zA-Z_]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|xox[baprs]-[0-9a-zA-Z-]{10,}|SG\.[0-9a-zA-Z_-]{16,}\.[0-9a-zA-Z_-]{16,}|sk-(?:proj-|ant-|svcacct-)?[0-9a-zA-Z_-]{20,})\b/g,
    title: 'Hardcoded third-party cloud/API token detected',
    severity: 'CRITICAL',
    exploitScenario:
      'Exposed cloud, SendGrid (SG.*), OpenAI (sk-*), Slack, or GitHub tokens allow unauthorized lateral movement, data exfiltration, and billing abuse.',
    fixCode: `const apiToken = process.env.SERVICE_API_TOKEN;
if (!apiToken) throw new Error('Missing SERVICE_API_TOKEN');`,
    remediationSummary:
      'Store all API tokens in a secret manager or server-side environment variables and revoke the leaked token.',
  },
  {
    regex:
      /['"`]Bearer\s+eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}['"`]/g,
    title: 'Hardcoded Bearer JWT token detected in source code',
    severity: 'CRITICAL',
    exploitScenario:
      'Embedding a live Bearer JWT literal lets anyone extract the token from source or client bundles and replay authenticated API requests.',
    fixCode: `const authHeader = \`Bearer \${await getRuntimeAccessToken()}\`;`,
    remediationSummary:
      'Remove hardcoded Bearer JWT literals and obtain short-lived tokens dynamically at runtime.',
  },
  {
    regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g,
    title: 'Embedded cryptographic private key detected',
    severity: 'CRITICAL',
    exploitScenario:
      'An embedded private key allows attackers to forge JWTs, decrypt TLS/traffic, or impersonate the service.',
    fixCode: `const privateKey = process.env.SIGNING_PRIVATE_KEY;`,
    remediationSummary:
      'Never commit private keys; load them from a KMS or secure runtime secret mount.',
  },
  {
    regex:
      /(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s'"`]+:[^@\s'"`]{3,}@[^\s'"`]+/gi,
    title: 'Database connection string with embedded credentials',
    severity: 'CRITICAL',
    exploitScenario:
      'Hardcoded database credentials in source or config grant full read/write access to production customer tables.',
    fixCode: `const databaseUrl = process.env.DATABASE_URL;
if (!databaseUrl) throw new Error('Missing DATABASE_URL');`,
    remediationSummary:
      'Load database connection strings from runtime environment variables or IAM database authentication.',
  },
  {
    regex:
      /\b(?:JWT_SECRET|jwtSecret|AUTH_SECRET|API_SECRET|ENCRYPTION_KEY|SECRET_KEY|DB_PASSWORD|WEBHOOK_SECRET)\s*[:=]\s*['"`][^'"`\s]{8,}['"`]/g,
    title: 'Hardcoded application secret or JWT signing key',
    severity: 'CRITICAL',
    exploitScenario:
      'With a hardcoded JWT_SECRET or encryption key, an attacker can mint valid admin session tokens offline.',
    fixCode: `const jwtSecret = process.env.JWT_SECRET;
if (!jwtSecret) throw new Error('JWT_SECRET environment variable is required');`,
    remediationSummary:
      'Inject JWT and encryption secrets exclusively via runtime environment configuration.',
  },
  {
    regex:
      /\b(?:VITE|NEXT_PUBLIC|REACT_APP)_[A-Z0-9_]*(?:SECRET|PRIVATE_KEY|API_SECRET|JWT_SECRET|DB_PASSWORD|SIGNING_KEY)\b/g,
    title: 'Server secret prefixed with client-bundle public env prefix (VITE_/NEXT_PUBLIC_/REACT_APP_)',
    severity: 'CRITICAL',
    exploitScenario:
      'Bundlers inline VITE_*, NEXT_PUBLIC_*, and REACT_APP_* variables directly into public browser JavaScript, exposing sensitive secrets to every visitor.',
    fixCode: `// Keep secrets strictly server-side without public client prefixes
const apiSecret = process.env.API_SECRET;`,
    remediationSummary:
      'Rename secret environment variables to remove VITE_, NEXT_PUBLIC_, or REACT_APP_ prefixes and access them only on the server.',
  },
];

const CONFIG_SECRET_LINE_RE =
  /^\s*(?!#)(?:[a-zA-Z0-9_]*(?:secret|api_key|private_key|token|password|passwd|database_url|dsn|jwt_secret|webhook_secret)[a-zA-Z0-9_]*)\s*[:=]\s*(?!\s*$)(?!['"]?(?:changeme|example|placeholder|<[^>]+>|\$\{[^}]+\}|\$[A-Z0-9_]+)[^'"\s]*['"]?\s*$)(.+)$/gim;

const ENV_SECRET_LINE_RE =
  /^\s*(?!#)(?:[A-Z0-9_]*(?:SECRET|KEY|TOKEN|PASSWORD|PASS|PRIVATE|DATABASE_URL|DSN)[A-Z0-9_]*)\s*=\s*(?!\s*$)(?!['"]?(?:changeme|example|placeholder|<[^>]+>)['"]?\s*$)(.+)$/gm;

function isConfigFile(filePath: string): boolean {
  const lower = filePath.toLowerCase();
  return lower.endsWith('.yml') || lower.endsWith('.yaml') || lower.endsWith('.toml');
}

export const exposedSecretsRule: AuditRule = {
  id: RULE_META.ruleId,
  unitName: RULE_META.unitName,
  name: 'Exposed Secrets & Credentials Detection',
  description:
    'Detects exposed .env secrets (skipping .env.example templates), client-exposed VITE_/NEXT_PUBLIC_/REACT_APP_ secrets, hardcoded API/Stripe/SendGrid/OpenAI keys, Bearer JWTs, private keys, and DB credentials.',
  category: RULE_META.category,
  severity: RULE_META.severity,
  owaspAsvs: RULE_META.owaspAsvs,
  euStandard: RULE_META.euStandard,
  supportedExtensions: [
    '.ts',
    '.tsx',
    '.js',
    '.jsx',
    '.mts',
    '.cts',
    '.mjs',
    '.cjs',
    '.env',
    '.json',
    '.html',
    '.htm',
    '.yml',
    '.yaml',
    '.toml',
    '.other',
  ],
  scan(file: ScannedFile): AuditFinding[] {
    if (isExampleEnvPath(file.path)) {
      return [];
    }

    const lowerPath = file.path.toLowerCase();
    const isEnvFile =
      file.language === 'env' || /(?:^|\/)\.env(?:\.[^/]+)?$/i.test(lowerPath);

    if (isEnvFile) {
      const findings: AuditFinding[] = [];
      const seenLines = new Set<number>();
      let match: RegExpExecArray | null;
      const re = new RegExp(ENV_SECRET_LINE_RE.source, ENV_SECRET_LINE_RE.flags);
      while ((match = re.exec(file.content)) !== null) {
        const { line, column } = getLineAndColumn(file.content, match.index);
        if (seenLines.has(line)) continue;
        seenLines.add(line);
        findings.push(
          createFinding({
            ...RULE_META,
            file,
            line,
            column,
            title: 'Exposed secret in committed .env file',
            exploitScenario:
              'Committing or bundling .env files exposes live production secrets, database passwords, and signing keys to anyone who can view the repo or static assets.',
            fixCode: `# Add .env to .gitignore and only commit .env.example with empty placeholders:
JWT_SECRET=
DATABASE_URL=`,
            remediationSummary:
              'Remove .env from source control/bundles, add .env to .gitignore, and rotate all exposed secrets.',
            index: findings.length,
          }),
        );
      }
      return findings;
    }

    const content = isCodeFile(file)
      ? stripCommentsPreserveLines(file.content)
      : file.language === 'html'
        ? stripCommentsInsideHtmlScriptsPreserveLines(file.content)
        : file.content;

    const findings = scanPatterns(file, content, CODE_SECRET_PATTERNS, RULE_META);

    if (isConfigFile(lowerPath)) {
      const seenLines = new Set<number>(findings.map((f) => f.line));
      const cfgRe = new RegExp(CONFIG_SECRET_LINE_RE.source, CONFIG_SECRET_LINE_RE.flags);
      let match: RegExpExecArray | null;
      while ((match = cfgRe.exec(content)) !== null) {
        const rawVal = (match[1] ?? '').trim();
        if (!rawVal || rawVal === '{}' || rawVal === '[]' || rawVal.startsWith('${{')) {
          continue;
        }
        const { line, column } = getLineAndColumn(content, match.index);
        if (seenLines.has(line)) continue;
        seenLines.add(line);
        findings.push(
          createFinding({
            ...RULE_META,
            file,
            line,
            column,
            title: 'Hardcoded secret or credential in YAML/TOML configuration file',
            exploitScenario:
              'Storing plaintext secrets or passwords in YAML/TOML config files exposes credentials to anyone with repository or artifact access.',
            fixCode: `# Reference runtime environment or secret manager placeholders instead of plaintext values
jwt_secret: \${JWT_SECRET}`,
            remediationSummary:
              'Replace plaintext secrets in YAML/TOML configs with environment variable or secret manager references.',
            index: findings.length,
          }),
        );
      }
    }

    return findings;
  },
};
