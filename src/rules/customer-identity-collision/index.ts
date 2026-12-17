import type { AuditFinding, AuditRule, ScannedFile } from '../../types/audit.ts';
import {
  createFinding,
  extractEnclosingBlock,
  getLineAndColumn,
  isCodeFile,
  scanPatterns,
  stripCommentsPreserveLines,
  stripSqlCommentsPreserveLines,
  type PatternSpec,
} from '../shared.ts';

const RULE_META = {
  ruleId: 'customer-identity-collision',
  unitName: 'customer-identity-collision',
  severity: 'HIGH' as const,
  owaspAsvs: 'V2.1 / V4.2 Identity & Data Integrity',
  euStandard: 'GDPR Art. 25/32' as const,
  category: 'payment-integrity' as const,
};

const COLLISION_FIELDS_PATTERN =
  'name|fullName|full_name|firstName|first_name|lastName|last_name|address|street|streetAddress|street_address|shippingAddress|shipping_address|billingAddress|billing_address|phone|phoneNumber|phone_number|postalCode|postal_code|zipCode|zip_code|dob|dateOfBirth|date_of_birth';

const COLLISION_KEY_RE = new RegExp(
  `\\b(?:${COLLISION_FIELDS_PATTERN})\\b\\s*(?::|,|\\})`,
);

const ORM_CALL_RE =
  /\b(?:findOne|findFirst|findUnique|findMany|findOneAndUpdate|upsert|update|updateMany|delete|deleteMany|mergeCustomer|findCustomer)\s*\(/g;

const CODE_PATTERNS: PatternSpec[] = [
  {
    regex: new RegExp(
      `\\.(?:where|andWhere|orWhere)\\s*\\(\\s*['"\`](?:${COLLISION_FIELDS_PATTERN})['"\`]\\s*,`,
      'gi',
    ),
    title: 'ORM/Knex customer query keyed by mutable non-unique field',
    severity: 'HIGH',
    exploitScenario:
      'Filtering customers via .where("name", ...) or .where("phone", ...) collides across household members or people with identical names, leaking orders or PII.',
    fixCode: `// Query strictly by immutable unique customer_id
const customer = await db('customers').where('customer_id', verifiedSession.customerId).first();`,
    remediationSummary:
      'Replace name, address, phone, postalCode, or dateOfBirth Knex filters with immutable unique customer_id.',
  },
  {
    regex: new RegExp(
      `(?:SELECT|UPDATE|DELETE)\\s+[^\`"'\\n;]*\\b(?:customers|users|orders|invoices|accounts|clients)\\b[^\`"'\\n;]*\\bWHERE\\b[^\`"'\\n;]*\\b(?:${COLLISION_FIELDS_PATTERN})\\b(?:\\s*=|\\s+I?LIKE\\b)`,
      'gi',
    ),
    title: 'SQL customer query filtering by non-unique name, address, phone, or DOB',
    severity: 'HIGH',
    exploitScenario:
      'Querying customer or order tables by name, street address, phone, or LIKE/ILIKE pattern causes cross-account data leakage whenever customers share attributes.',
    fixCode: `// Query by immutable primary key / UUID customer_id
const rows = await db.query(
  'SELECT id, customer_id, plan FROM customers WHERE customer_id = $1',
  [customerId],
);`,
    remediationSummary:
      'Filter customer SQL queries by immutable customer_id instead of name, address, phone, or fuzzy LIKE/ILIKE matches.',
  },
  {
    regex: new RegExp(
      `\\b(?:customers|users|accounts|clients|records)\\.(?:find|filter|findIndex|some)\\s*\\(\\s*(?:\\(\\s*\\w+(?:\\s*:[^)]+)?\\s*\\)|\\w+)\\s*=>\\s*[^;\\n]*\\.(?:${COLLISION_FIELDS_PATTERN})(?:\\s*\\.\\s*to(?:Lower|Upper)Case\\s*\\(\\s*\\))?\\s*(?:===|==)`,
      'g',
    ),
    title: 'In-memory customer matching by mutable non-unique attribute',
    severity: 'MEDIUM',
    exploitScenario:
      'Matching in-memory customer/account records by name, address, or phone (including case-insensitive .toLowerCase() checks) merges or exposes records for distinct people.',
    fixCode: `// Match strictly on immutable customerId
const match = customers.find((c) => c.customerId === targetCustomerId);`,
    remediationSummary:
      'Match customer records strictly by immutable customerId.',
  },
];

const SQL_FILE_PATTERN = new RegExp(
  `\\b(?:SELECT|UPDATE|DELETE)\\b[\\s\\S]*?\\b(?:customers|users|orders|invoices|accounts|clients)\\b[\\s\\S]*?\\bWHERE\\b[\\s\\S]*?\\b(?:${COLLISION_FIELDS_PATTERN})\\b(?:\\s*=|\\s+I?LIKE\\b)`,
  'gi',
);

const SPOOFED_CUSTOMER_ID_RE =
  /(?:const|let|var)\s+\{[^}]*\b(?:customerId|tenantId)\b[^}]*\}\s*=\s*req\.(?:body|query)\b|\breq\.(?:body|query)\.(?:customerId|tenantId)\b/g;

const SESSION_IDENTITY_CHECK_RE =
  /(?:===|!==|==|!=)\s*(?:req\.user|session|authUser|verifiedSession)\.|(?:req\.user|session|authUser|verifiedSession)\.(?:customerId|tenantId|id)\s*(?:===|!==)|authorizeOwnership|assertOwner/i;

function extractBalancedGroup(
  text: string,
  openIndex: number,
  openChar: string,
  closeChar: string,
  maxLen = 3000,
): string | null {
  if (text[openIndex] !== openChar) return null;
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  let inTemplate = false;
  const limit = Math.min(text.length, openIndex + maxLen);

  for (let i = openIndex; i < limit; i++) {
    const ch = text[i];
    if (inSingle) {
      if (ch === '\\') { i++; continue; }
      if (ch === "'") inSingle = false;
      continue;
    }
    if (inDouble) {
      if (ch === '\\') { i++; continue; }
      if (ch === '"') inDouble = false;
      continue;
    }
    if (inTemplate) {
      if (ch === '\\') { i++; continue; }
      if (ch === '`') inTemplate = false;
      continue;
    }
    if (ch === "'") { inSingle = true; continue; }
    if (ch === '"') { inDouble = true; continue; }
    if (ch === '`') { inTemplate = true; continue; }
    if (ch === openChar) depth++;
    else if (ch === closeChar) {
      depth--;
      if (depth === 0) {
        return text.slice(openIndex, i + 1);
      }
    }
  }
  return null;
}

/**
 * Finds the balanced `{ ... }` value for a top-level property (braceDepth === 1)
 * inside an object literal string `{ ... }`, ignoring nested properties like
 * `include: { orders: { where: { active: true } } }`.
 */
function findTopLevelObjectProperty(objText: string, propName: string): string | null {
  let braceDepth = 0;
  let parenDepth = 0;
  let bracketDepth = 0;
  let inSingle = false;
  let inDouble = false;
  let inTemplate = false;

  for (let i = 0; i < objText.length; i++) {
    const ch = objText[i];
    if (inSingle) {
      if (ch === '\\') { i++; continue; }
      if (ch === "'") inSingle = false;
      continue;
    }
    if (inDouble) {
      if (ch === '\\') { i++; continue; }
      if (ch === '"') inDouble = false;
      continue;
    }
    if (inTemplate) {
      if (ch === '\\') { i++; continue; }
      if (ch === '`') inTemplate = false;
      continue;
    }
    if (ch === "'") { inSingle = true; continue; }
    if (ch === '"') { inDouble = true; continue; }
    if (ch === '`') { inTemplate = true; continue; }

    if (ch === '{') braceDepth++;
    else if (ch === '}') braceDepth = Math.max(0, braceDepth - 1);
    else if (ch === '(') parenDepth++;
    else if (ch === ')') parenDepth = Math.max(0, parenDepth - 1);
    else if (ch === '[') bracketDepth++;
    else if (ch === ']') bracketDepth = Math.max(0, bracketDepth - 1);

    if (braceDepth === 1 && parenDepth === 0 && bracketDepth === 0) {
      const rest = objText.slice(i);
      const propRe = new RegExp(`^\\b${propName}\\s*:\\s*\\{`);
      const m = propRe.exec(rest);
      if (m) {
        const braceIdx = i + m[0].length - 1;
        return extractBalancedGroup(objText, braceIdx, '{', '}');
      }
    }
  }
  return null;
}

function extractFilterScope(argsText: string): string {
  const firstBrace = argsText.indexOf('{');
  if (firstBrace < 0) return argsText;
  const topObj = extractBalancedGroup(argsText, firstBrace, '{', '}');
  if (!topObj) return argsText;

  const topWhere = findTopLevelObjectProperty(topObj, 'where');
  if (topWhere) {
    return topWhere;
  }

  return topObj;
}

function scanSqlStatements(
  file: ScannedFile,
  cleanedSql: string,
  baseOffset = 0,
  fullText = cleanedSql,
  seenLines = new Set<number>(),
): AuditFinding[] {
  const findings: AuditFinding[] = [];
  let offset = 0;
  const statements = cleanedSql.split(';');

  for (const stmt of statements) {
    const re = new RegExp(SQL_FILE_PATTERN.source, SQL_FILE_PATTERN.flags);
    const match = re.exec(stmt);
    if (match) {
      const { line, column } = getLineAndColumn(fullText, baseOffset + offset + match.index);
      if (!seenLines.has(line)) {
        seenLines.add(line);
        findings.push(
          createFinding({
            ...RULE_META,
            file,
            line,
            column,
            title: 'SQL customer query filtering by non-unique name, address, phone, or DOB',
            exploitScenario:
              'Querying customer or order tables in SQL by name, street address, phone, postal code, or LIKE/ILIKE collides across distinct customers who share attributes.',
            fixCode: `SELECT id, customer_id, plan
FROM customers
WHERE customer_id = $1;`,
            remediationSummary:
              'Filter SQL customer queries strictly by immutable customer_id.',
            index: findings.length,
          }),
        );
      }
    }
    offset += stmt.length + 1;
  }

  return findings;
}

function scanTemplateSqlLiterals(
  file: ScannedFile,
  cleanedCode: string,
  findings: AuditFinding[],
  seenKeys: Set<string>,
): void {
  let i = 0;
  while (i < cleanedCode.length) {
    const ch = cleanedCode[i];
    if (ch === "'" || ch === '"') {
      const q = ch;
      i++;
      while (i < cleanedCode.length) {
        if (cleanedCode[i] === '\\') { i += 2; continue; }
        if (cleanedCode[i] === q || cleanedCode[i] === '\n') { i++; break; }
        i++;
      }
      continue;
    }
    if (ch === '`') {
      const start = i + 1;
      i++;
      while (i < cleanedCode.length) {
        if (cleanedCode[i] === '\\') { i += 2; continue; }
        if (cleanedCode[i] === '`') break;
        i++;
      }
      const end = i;
      const tplContent = cleanedCode.slice(start, end);
      if (tplContent.includes('\n')) {
        const sqlFindings = scanSqlStatements(
          file,
          tplContent,
          start,
          cleanedCode,
          new Set<number>(),
        );
        for (const f of sqlFindings) {
          const key = `${f.title}:${f.line}`;
          if (!seenKeys.has(key)) {
            seenKeys.add(key);
            findings.push({ ...f, id: `${RULE_META.ruleId}:${file.path}:${f.line}:${findings.length}` });
          }
        }
      }
      i++;
      continue;
    }
    i++;
  }
}

export const customerIdentityCollisionRule: AuditRule = {
  id: RULE_META.ruleId,
  unitName: RULE_META.unitName,
  name: 'Customer Identity Collision Prevention',
  description:
    'Detects querying, merging, or upserting customers by shared non-unique fields (name, address, phone, postalCode, dob) or client-spoofed customerId/tenantId instead of verified immutable identity.',
  category: RULE_META.category,
  severity: RULE_META.severity,
  owaspAsvs: RULE_META.owaspAsvs,
  euStandard: RULE_META.euStandard,
  supportedExtensions: ['.ts', '.tsx', '.js', '.jsx', '.mts', '.cts', '.mjs', '.cjs', '.sql'],
  scan(file: ScannedFile): AuditFinding[] {
    if (file.language === 'sql') {
      const cleanedSql = stripSqlCommentsPreserveLines(file.content);
      return scanSqlStatements(file, cleanedSql);
    }

    if (!isCodeFile(file)) return [];
    const cleaned = stripCommentsPreserveLines(file.content);
    const findings = scanPatterns(file, cleaned, CODE_PATTERNS, RULE_META);
    const seenKeys = new Set<string>(findings.map((f) => `${f.title}:${f.line}`));

    // Multi-line SQL template literals in TS/JS
    scanTemplateSqlLiterals(file, cleaned, findings, seenKeys);

    // Balanced ORM query check (handles nested objects like `include: { orders: { where: ... } }` before top-level `where`)
    const ormRe = new RegExp(ORM_CALL_RE.source, ORM_CALL_RE.flags);
    let match: RegExpExecArray | null;
    while ((match = ormRe.exec(cleaned)) !== null) {
      const openParenIdx = match.index + match[0].length - 1;
      const argsText = extractBalancedGroup(cleaned, openParenIdx, '(', ')');
      if (!argsText) continue;

      const filterScope = extractFilterScope(argsText);
      if (!COLLISION_KEY_RE.test(filterScope)) continue;

      const { line, column } = getLineAndColumn(cleaned, match.index);
      const title = 'Customer lookup/upsert keyed by mutable non-unique field (name/address/phone/DOB)';
      const dedupeKey = `${title}:${line}`;
      if (seenKeys.has(dedupeKey)) continue;
      seenKeys.add(dedupeKey);

      findings.push(
        createFinding({
          ...RULE_META,
          file,
          line,
          column,
          title,
          exploitScenario:
            'Two customers sharing a household address, phone number, postal code, or common name collide in the lookup/upsert, exposing one customer’s orders, invoices, or payment methods to another.',
          fixCode: `// Always key customer lookups on immutable unique customerId from verified session
const customer = await db.customers.findUnique({
  where: { customerId: verifiedSession.customerId },
});`,
          remediationSummary:
            'Replace name/address/phone/DOB-based customer lookups and upserts with immutable unique customerId from verified session state.',
          index: findings.length,
        }),
      );
    }

    // Client-supplied customerId / tenantId spoofing check
    const spoofRe = new RegExp(SPOOFED_CUSTOMER_ID_RE.source, SPOOFED_CUSTOMER_ID_RE.flags);
    while ((match = spoofRe.exec(cleaned)) !== null) {
      const block = extractEnclosingBlock(cleaned, match.index);
      if (SESSION_IDENTITY_CHECK_RE.test(block)) continue;

      const { line, column } = getLineAndColumn(cleaned, match.index);
      const title = 'Client-supplied customerId/tenantId trusted without session identity binding';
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
            'An attacker supplies another user’s customerId or tenantId in req.body or req.query to read, update, or merge someone else’s customer account.',
          fixCode: `// Derive customerId and tenantId strictly from the authenticated server session
const customerId = req.user.customerId;
const tenantId = req.user.tenantId;`,
          remediationSummary:
            'Bind customerId and tenantId from the authenticated session instead of trusting req.body or req.query.',
          index: findings.length,
        }),
      );
    }

    return findings;
  },
};
