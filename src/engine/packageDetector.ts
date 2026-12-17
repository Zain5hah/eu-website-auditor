import type { AuditFinding, PackageAuditSummary, ScannedFile } from '../types/audit';
import { extractImports, findRegexMatches, getSnippet } from './astParser';

const POPULAR_NPM_PACKAGES = [
  'react',
  'react-dom',
  'next',
  'vite',
  'typescript',
  'express',
  'fastify',
  'koa',
  'axios',
  'lodash',
  'zod',
  'yup',
  'joi',
  'jsonwebtoken',
  'bcryptjs',
  'bcrypt',
  'argon2',
  'helmet',
  'cors',
  'dotenv',
  'mongoose',
  'prisma',
  'sequelize',
  'pg',
  'mysql2',
  'redis',
  'ioredis',
  'stripe',
  'chalk',
  'commander',
  'yargs',
  'inquirer',
  'winston',
  'pino',
  'uuid',
  'nanoid',
  'dayjs',
  'date-fns',
  'moment',
  'jszip',
  'acorn',
  'esbuild',
  'webpack',
  'rollup',
  'vitest',
  'jest',
  'mocha',
  'eslint',
  'prettier',
  'tailwindcss',
  'lucide-react',
  'zustand',
  'redux',
  'clsx',
  'cross-env',
  'nodemon',
  'tsx',
  'ts-node',
  'multer',
  'cookie-parser',
  'express-rate-limit',
  'csurf',
  'dompurify',
  'validator',
  'node-fetch',
  'cheerio',
  'puppeteer',
  'playwright',
];

const POPULAR_SET = new Set(POPULAR_NPM_PACKAGES);

const KNOWN_TYPOSQUATS: Record<string, string> = {
  lodahs: 'lodash',
  l0dash: 'lodash',
  axois: 'axios',
  axio: 'axios',
  expres: 'express',
  expresss: 'express',
  reac: 'react',
  raect: 'react',
  'react-domm': 'react-dom',
  crossenv: 'cross-env',
  'cross_env': 'cross-env',
  mongose: 'mongoose',
  mongoos: 'mongoose',
  chalks: 'chalk',
  babelcli: '@babel/cli',
  'eslint-scope-fix': 'eslint-scope',
  'jsonwebtoken-js': 'jsonwebtoken',
  'bcrypt-nodejs': 'bcryptjs',
  typesript: 'typescript',
  typscript: 'typescript',
  dotenvs: 'dotenv',
  'dot-env': 'dotenv',
  strip: 'stripe',
  stripes: 'stripe',
  helmt: 'helmet',
  zodd: 'zod',
};

const HALLUCINATED_PACKAGES = new Set([
  'react-auth-guard',
  'react-super-auth',
  'express-security-middleware',
  'gdpr-compliance-checker',
  'stripe-payment-validator',
  'jwt-auto-verify',
  'nextjs-rbac-helper',
  'tailwind-dark-mode-auto',
  'openai-free-tier',
  'node-crypto-aes256',
  'sql-injection-shield',
  'auto-csrf-protect',
  'express-rate-limiter-pro',
  'react-secure-storage-pro',
  'npm-audit-fix-all',
  'eu-gdpr-cookie-auto',
  'psd2-sca-validator',
]);

const INSTALL_LIFECYCLE_SCRIPTS = new Set([
  'preinstall',
  'install',
  'postinstall',
  'prepare',
]);

const SUSPICIOUS_INSTALL_CMD_RE =
  /\b(?:curl|wget|powershell|pwsh|cmd\.exe|certutil)\b|(?:bash|sh)\s+-c\b|\bnode\s+-e\b|\bpython\s+-c\b/i;

const NODE_BUILTINS = new Set([
  'assert',
  'async_hooks',
  'buffer',
  'child_process',
  'cluster',
  'console',
  'constants',
  'crypto',
  'dgram',
  'diagnostics_channel',
  'dns',
  'domain',
  'events',
  'fs',
  'http',
  'http2',
  'https',
  'inspector',
  'module',
  'net',
  'os',
  'path',
  'perf_hooks',
  'process',
  'punycode',
  'querystring',
  'readline',
  'repl',
  'stream',
  'string_decoder',
  'sys',
  'timers',
  'tls',
  'trace_events',
  'tty',
  'url',
  'util',
  'v8',
  'vm',
  'wasi',
  'worker_threads',
  'zlib',
]);

function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, () => Array(n + 1).fill(0));

  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;

  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(
        dp[i - 1][j] + 1,
        dp[i][j - 1] + 1,
        dp[i - 1][j - 1] + cost,
      );
    }
  }
  return dp[m][n];
}

function findTyposquatTarget(pkgName: string): string | null {
  const lower = pkgName.toLowerCase();
  if (KNOWN_TYPOSQUATS[lower]) {
    return KNOWN_TYPOSQUATS[lower];
  }
  if (POPULAR_SET.has(lower) || lower.startsWith('@types/')) {
    return null;
  }

  const maxDist = lower.length <= 4 ? 1 : 2;
  for (const popular of POPULAR_NPM_PACKAGES) {
    if (Math.abs(lower.length - popular.length) > maxDist) continue;
    const dist = levenshtein(lower, popular);
    if (dist > 0 && dist <= maxDist) {
      return popular;
    }
  }
  return null;
}

function extractPackageName(specifier: string): string | null {
  if (
    !specifier ||
    specifier.startsWith('.') ||
    specifier.startsWith('/') ||
    specifier.startsWith('@/') ||
    specifier.startsWith('~/') ||
    specifier.startsWith('#') ||
    specifier.startsWith('node:') ||
    specifier.startsWith('http://') ||
    specifier.startsWith('https://')
  ) {
    return null;
  }

  if (specifier.startsWith('@')) {
    const parts = specifier.split('/');
    return parts.length >= 2 ? `${parts[0]}/${parts[1]}` : specifier;
  }
  return specifier.split('/')[0] ?? null;
}

function isUnpinnedVersion(version: string): boolean {
  const trimmed = version.trim().toLowerCase();
  return (
    trimmed === '*' ||
    trimmed === 'latest' ||
    trimmed === 'next' ||
    trimmed === 'canary' ||
    trimmed === 'x' ||
    trimmed.startsWith('>=') ||
    trimmed.startsWith('http://') ||
    trimmed.startsWith('git+http://')
  );
}

/**
 * Detects AI-hallucinated, typosquatted, suspicious, and unpinned npm packages
 * in `package.json` and JS/TS `import`/`require` statements (zero network calls).
 */
export function detectPackages(files: ScannedFile[]): {
  findings: AuditFinding[];
  summary: PackageAuditSummary;
} {
  const findings: AuditFinding[] = [];
  const declaredDeps = new Set<string>();
  const checkedPackages = new Set<string>();
  let suspiciousPackages = 0;
  let typosquattedPackages = 0;
  let unpinnedVersions = 0;
  let counter = 0;

  const nextId = (suffix: string) => `pkg-${++counter}-${suffix}`;

  const packageJsonFiles = files.filter((f) =>
    f.path.toLowerCase().endsWith('package.json'),
  );
  const hasPackageJson = packageJsonFiles.length > 0;

  for (const pkgFile of packageJsonFiles) {
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(pkgFile.content) as Record<string, unknown>;
    } catch {
      continue;
    }

    const depSections = [
      'dependencies',
      'devDependencies',
      'peerDependencies',
      'optionalDependencies',
    ];

    for (const section of depSections) {
      const deps = parsed[section];
      if (!deps || typeof deps !== 'object' || Array.isArray(deps)) continue;

      for (const [pkgName, rawVersion] of Object.entries(deps as Record<string, unknown>)) {
        if (typeof rawVersion !== 'string') continue;
        declaredDeps.add(pkgName);
        checkedPackages.add(pkgName);

        const escapedName = pkgName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const lineMatch = findRegexMatches(
          pkgFile.content,
          new RegExp(`"${escapedName}"\\s*:\\s*"[^"]*"`, 'g'),
        )[0];
        const line = lineMatch?.line ?? 1;
        const snippet = lineMatch?.snippet ?? getSnippet(pkgFile.content, line);

        // 1. Typosquatting check
        const typoTarget = findTyposquatTarget(pkgName);
        if (typoTarget) {
          typosquattedPackages++;
          findings.push({
            id: nextId('typosquat'),
            ruleId: 'PKG-001',
            unitName: 'Package Integrity Detector',
            title: `Potential typosquatted npm package "${pkgName}" (did you mean "${typoTarget}"?)`,
            severity: 'CRITICAL',
            owaspAsvs: 'V14.2.1',
            euStandard: 'EU Cyber Resilience Act',
            category: 'package-integrity',
            filePath: pkgFile.path,
            line,
            snippet,
            exploitScenario: `Attackers publish malicious packages with names similar to "${typoTarget}" to execute arbitrary code during npm install (supply-chain attack).`,
            fixCode: `"${typoTarget}": "^..."`,
            remediationSummary: `Replace "${pkgName}" with the legitimate package "${typoTarget}" and verify its publisher.`,
          });
          continue;
        }

        // 2. AI-hallucinated / suspicious package check
        if (
          HALLUCINATED_PACKAGES.has(pkgName.toLowerCase()) ||
          /(?:free-api|password-stealer|credential-harvester|bypass-auth|auto-crack)/i.test(pkgName)
        ) {
          suspiciousPackages++;
          findings.push({
            id: nextId('hallucinated'),
            ruleId: 'PKG-002',
            unitName: 'Package Integrity Detector',
            title: `Suspicious or AI-hallucinated package "${pkgName}"`,
            severity: 'HIGH',
            owaspAsvs: 'V14.2.1',
            euStandard: 'EU Cyber Resilience Act',
            category: 'package-integrity',
            filePath: pkgFile.path,
            line,
            snippet,
            exploitScenario:
              'AI-hallucinated package names can be claimed by attackers (slopsquatting) to distribute malware to developers installing suggested dependencies.',
            fixCode: `Remove "${pkgName}" and use an audited, well-known library.`,
            remediationSummary: `Verify that "${pkgName}" is an authentic, maintained package before installing.`,
          });
        }

        // 3. Unpinned / insecure version specifier check
        if (rawVersion.trim().toLowerCase().startsWith('git://')) {
          suspiciousPackages++;
          findings.push({
            id: nextId('git-unencrypted'),
            ruleId: 'PKG-005',
            unitName: 'Package Integrity Detector',
            title: `Unencrypted git:// dependency source "${rawVersion}" for "${pkgName}"`,
            severity: 'HIGH',
            owaspAsvs: 'V14.2.1',
            euStandard: 'NIS2',
            category: 'package-integrity',
            filePath: pkgFile.path,
            line,
            snippet,
            exploitScenario:
              'Unencrypted git:// URLs lack TLS authentication and integrity checks, allowing MITM attackers to serve tampered dependency code.',
            fixCode: `"${pkgName}": "^1.0.0" // Pin to a verified npm semver range or HTTPS commit SHA`,
            remediationSummary: `Replace git:// dependency source for "${pkgName}" with a pinned npm registry version.`,
          });
        } else if (isUnpinnedVersion(rawVersion)) {
          unpinnedVersions++;
          findings.push({
            id: nextId('unpinned'),
            ruleId: 'PKG-003',
            unitName: 'Package Integrity Detector',
            title: `Unpinned or insecure version "${rawVersion}" for "${pkgName}"`,
            severity: rawVersion.toLowerCase().includes('http://') ? 'HIGH' : 'MEDIUM',
            owaspAsvs: 'V14.2.2',
            euStandard: 'NIS2',
            category: 'package-integrity',
            filePath: pkgFile.path,
            line,
            snippet,
            exploitScenario:
              'Using "*", "latest", ">=", or unencrypted http:// sources allows unverified or compromised versions to be pulled into builds.',
            fixCode: `"${pkgName}": "^1.0.0" // Pin to a specific semver version + commit lockfile`,
            remediationSummary: `Pin "${pkgName}" to a specific semver range and avoid unencrypted http:// tarballs.`,
          });
        }
      }
    }

    // 3b. Check suspicious install lifecycle scripts (preinstall / install / postinstall / prepare)
    const scripts = parsed.scripts;
    if (scripts && typeof scripts === 'object' && !Array.isArray(scripts)) {
      for (const [scriptName, rawCmd] of Object.entries(scripts as Record<string, unknown>)) {
        if (typeof rawCmd !== 'string') continue;
        if (!INSTALL_LIFECYCLE_SCRIPTS.has(scriptName.toLowerCase())) continue;
        if (!SUSPICIOUS_INSTALL_CMD_RE.test(rawCmd)) continue;

        const escapedScript = scriptName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const lineMatch = findRegexMatches(
          pkgFile.content,
          new RegExp(`"${escapedScript}"\\s*:\\s*"[^"]*"`, 'g'),
        )[0];
        const line = lineMatch?.line ?? 1;
        const snippet = lineMatch?.snippet ?? getSnippet(pkgFile.content, line);

        suspiciousPackages++;
        findings.push({
          id: nextId('install-script'),
          ruleId: 'PKG-005',
          unitName: 'Package Integrity Detector',
          title: `Suspicious npm "${scriptName}" lifecycle script executes external download or inline shell`,
          severity: 'HIGH',
          owaspAsvs: 'V14.2.1',
          euStandard: 'NIS2',
          category: 'package-integrity',
          filePath: pkgFile.path,
          line,
          snippet,
          exploitScenario:
            'Malicious or compromised packages abuse preinstall/postinstall lifecycle hooks (curl, wget, powershell, bash -c, node -e) to achieve remote code execution during npm install.',
          fixCode: `// Remove remote download/shell execution from "${scriptName}" and run npm ci --ignore-scripts in CI`,
          remediationSummary: `Audit and remove external download or inline shell commands from the "${scriptName}" script.`,
        });
      }
    }
  }

  // 4. Check JS/TS imports for typosquats, hallucinated packages, or undeclared phantom dependencies
  const codeFiles = files.filter((f) =>
    ['ts', 'tsx', 'js', 'jsx'].includes(f.language),
  );

  for (const file of codeFiles) {
    const imports = extractImports(file.content);
    for (const imp of imports) {
      const pkgName = extractPackageName(imp.source);
      if (!pkgName) continue;

      const baseName = pkgName.split('/')[0];
      if (NODE_BUILTINS.has(baseName)) continue;

      checkedPackages.add(pkgName);

      // Skip if already flagged via package.json
      if (declaredDeps.has(pkgName)) {
        continue;
      }

      const typoTarget = findTyposquatTarget(pkgName);
      if (typoTarget) {
        typosquattedPackages++;
        findings.push({
          id: nextId('import-typo'),
          ruleId: 'PKG-001',
          unitName: 'Package Integrity Detector',
          title: `Import of potential typosquatted package "${pkgName}" (did you mean "${typoTarget}"?)`,
          severity: 'CRITICAL',
          owaspAsvs: 'V14.2.1',
          euStandard: 'EU Cyber Resilience Act',
          category: 'package-integrity',
          filePath: file.path,
          line: imp.line,
          column: imp.column,
          snippet: imp.snippet,
          exploitScenario: `Importing "${pkgName}" instead of "${typoTarget}" exposes the build to supply-chain compromise.`,
          fixCode: imp.snippet.replace(pkgName, typoTarget),
          remediationSummary: `Change the import from "${pkgName}" to "${typoTarget}".`,
        });
        continue;
      }

      if (HALLUCINATED_PACKAGES.has(pkgName.toLowerCase())) {
        suspiciousPackages++;
        findings.push({
          id: nextId('import-hallucinated'),
          ruleId: 'PKG-002',
          unitName: 'Package Integrity Detector',
          title: `Import of suspected AI-hallucinated package "${pkgName}"`,
          severity: 'HIGH',
          owaspAsvs: 'V14.2.1',
          euStandard: 'EU Cyber Resilience Act',
          category: 'package-integrity',
          filePath: file.path,
          line: imp.line,
          column: imp.column,
          snippet: imp.snippet,
          exploitScenario:
            'Installing AI-hallucinated packages risks slopsquatting attacks where malicious actors register the invented package name.',
          fixCode: `// Replace "${pkgName}" with a verified standard package`,
          remediationSummary: `Remove the hallucinated import "${pkgName}" and replace with a vetted dependency.`,
        });
        continue;
      }

      if (hasPackageJson && !declaredDeps.has(pkgName)) {
        suspiciousPackages++;
        findings.push({
          id: nextId('undeclared'),
          ruleId: 'PKG-004',
          unitName: 'Package Integrity Detector',
          title: `Undeclared dependency "${pkgName}" imported without package.json entry`,
          severity: 'MEDIUM',
          owaspAsvs: 'V14.2.1',
          euStandard: 'EU Cyber Resilience Act',
          category: 'package-integrity',
          filePath: file.path,
          line: imp.line,
          column: imp.column,
          snippet: imp.snippet,
          exploitScenario:
            'Undeclared or phantom dependencies bypass SBOM tracking and can resolve unexpectedly across environments.',
          fixCode: `// Declare "${pkgName}" explicitly in package.json or remove unused import`,
          remediationSummary: `Add "${pkgName}" to package.json dependencies or remove the import.`,
        });
      }
    }
  }

  return {
    findings,
    summary: {
      packagesChecked: checkedPackages.size,
      suspiciousPackages,
      typosquattedPackages,
      unpinnedVersions,
    },
  };
}
