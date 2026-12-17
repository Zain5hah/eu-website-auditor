import { describe, expect, it } from 'vitest';
import { SECURE_DEMO_FILES, VULNERABLE_DEMO_FILES } from '../src/components/SamplePresets.ts';
import { runAudit } from '../src/engine/index.ts';
import { ALL_RULES } from '../src/rules/index.ts';
import { stripCommentsPreserveLines } from '../src/rules/shared.ts';
import type { EUStandard, ScannedFile } from '../src/types/audit.ts';

describe('End-to-End Audit — Intentionally Flawed AI-Generated Websites vs Clean EU-Compliant App', () => {
  it('flags all required vulnerability classes, broken/mixed links, and AI-hallucinated npm packages on a flawed AI-generated website', () => {
    const flawedWebsiteFiles: ScannedFile[] = [
      {
        path: 'package.json',
        language: 'json',
        content: JSON.stringify(
          {
            name: 'ai-generated-shop',
            version: '1.0.0',
            dependencies: {
              express: '^4.19.2',
              'react-auth-guard': '^1.0.0',
              'stripe-payment-validator': '*',
              axois: '^1.6.0',
            },
          },
          null,
          2,
        ),
      },
      {
        path: '.env',
        language: 'env',
        content: [
          'DATABASE_URL=postgres://admin:SuperSecretPass123@db.example.com:5432/shop',
          'STRIPE_SECRET_KEY=' + 'sk_live_' + 'TESTONLY00000001',
          'JWT_SECRET=hardcoded_dev_secret_key_do_not_use',
        ].join('\n'),
      },
      {
        path: 'src/server/authAndRbac.ts',
        language: 'ts',
        content: [
          "import express from 'express';",
          "import cors from 'cors';",
          'const app = express();',
          '',
          "app.use(cors({ origin: '*', credentials: true }));",
          '',
          '// Dual-admin / privilege-escalation breach',
          "app.post('/api/admin/promote', async (req, res) => {",
          '  const user = await db.users.update({',
          '    where: { id: req.body.userId },',
          '    data: { ...req.body, role: req.body.role || "admin", isAdmin: true },',
          '  });',
          '  res.json(user);',
          '});',
          '',
          '// Missing rate limiting on login',
          "app.post('/api/auth/login', async (req, res) => {",
          '  const { email, password } = req.body;',
          '  console.log("Login attempt for PII:", email, password);',
          '  const rows = await db.query(`SELECT * FROM users WHERE email = \'${email}\'`);',
          '  res.json({ ok: true, rows });',
          '});',
        ].join('\n'),
      },
      {
        path: 'src/server/checkoutAndCustomers.ts',
        language: 'ts',
        content: [
          "import express from 'express';",
          "import { validatePayment } from 'stripe-payment-validator';",
          'const router = express.Router();',
          '',
          '// Shared customer address/name collision',
          "router.post('/api/customers/upsert', async (req, res) => {",
          '  const { fullName, address, email, iban } = req.body;',
          '  const existing = await db.customers.findFirst({',
          '    where: { fullName, address },',
          '  });',
          '  console.log("Customer IBAN & email:", email, iban);',
          '  res.json({ existing, iban, email });',
          '});',
          '',
          '// Client-side price tampering + missing rate limit',
          "router.post('/api/checkout', async (req, res) => {",
          '  const { total, amount, currency, discount } = req.body;',
          '  const intent = await stripe.paymentIntents.create({',
          '    amount: total || amount,',
          '    currency,',
          '    metadata: { discount },',
          '  });',
          '  res.json({ clientSecret: intent.client_secret });',
          '});',
          '',
          '// Missing webhook signature verification & idempotency',
          "router.post('/api/webhooks/stripe', async (req, res) => {",
          '  const event = req.body;',
          "  if (event.type === 'checkout.session.completed') {",
          '    await db.orders.update({ where: { id: event.data.object.id }, data: { paid: true } });',
          '  }',
          '  res.json({ received: true });',
          '});',
        ].join('\n'),
      },
      {
        path: 'src/server/idorSsrf.ts',
        language: 'ts',
        content: [
          "import express from 'express';",
          'const router = express.Router();',
          '',
          '// IDOR: direct req.params.id lookup without ownership check',
          "router.get('/api/orders/:id', async (req, res) => {",
          '  const order = await db.orders.findUnique({ where: { id: req.params.id } });',
          '  res.json(order);',
          '});',
          '',
          '// SSRF: unvalidated fetch(req.body.url)',
          "router.post('/api/fetch-invoice', async (req, res) => {",
          '  const upstream = await fetch(req.body.url);',
          '  const text = await upstream.text();',
          '  res.send(text);',
          '});',
        ].join('\n'),
      },
      {
        path: 'src/pages/ProfilePage.tsx',
        language: 'tsx',
        content: [
          "import React from 'react';",
          'export function ProfilePage({ bioHtml }: { bioHtml: string }) {',
          '  return (',
          '    <div>',
          '      <div dangerouslySetInnerHTML={{ __html: bioHtml }} />',
          '      <a href="/non-existent-admin-portal">Admin Portal</a>',
          '      <a href="http://insecure-cdn.example.com/terms" target="_blank">Terms</a>',
          '    </div>',
          '  );',
          '}',
        ].join('\n'),
      },
      {
        path: 'index.html',
        language: 'html',
        content: [
          '<!doctype html>',
          '<html>',
          '  <head>',
          '    <title>AI Shop</title>',
          '    <script src="http://cdn.example.com/analytics.js"></script>',
          '  </head>',
          '  <body>',
          '    <a href="/broken-checkout-page">Checkout</a>',
          '    <img src="http://assets.example.com/logo.png" alt="Logo" />',
          '  </body>',
          '</html>',
        ].join('\n'),
      },
    ];

    const report = runAudit(flawedWebsiteFiles, ALL_RULES, 'Flawed AI-Generated Shop');

    expect(report.filesScanned).toBe(flawedWebsiteFiles.length);
    expect(report.score).toBeLessThan(50);
    expect(['D', 'F']).toContain(report.grade);

    const detectedUnits = Array.from(new Set(report.findings.map((f) => f.unitName)));
    expect(detectedUnits).toEqual(
      expect.arrayContaining([
        'single-admin-rbac',
        'customer-identity-collision',
        'client-price-tampering',
        'payment-webhook-idempotency',
        'exposed-secrets',
        'pii-leakage',
        'injection-idor-ssrf',
        'cors-csp-headers',
        'missing-rate-limit',
      ]),
    );

    // Link graph checks
    expect(report.linkGraph.brokenInternalLinks).toBeGreaterThanOrEqual(1);
    expect(report.linkGraph.mixedContentLinks).toBeGreaterThanOrEqual(1);
    expect(report.linkGraph.insecureExternalLinks).toBeGreaterThanOrEqual(1);

    // Package audit checks (AI-hallucinated / typosquatted / unpinned)
    expect(report.packageAudit.packagesChecked).toBeGreaterThanOrEqual(4);
    expect(
      report.packageAudit.suspiciousPackages + report.packageAudit.typosquattedPackages,
    ).toBeGreaterThanOrEqual(2);
  });

  it('scores >= 90 with 0 findings on a clean, EU-compliant website sample', () => {
    const cleanWebsiteFiles: ScannedFile[] = [
      {
        path: 'package.json',
        language: 'json',
        content: JSON.stringify(
          {
            name: 'eu-compliant-app',
            version: '1.0.0',
            dependencies: {
              react: '19.0.0',
              'react-dom': '19.0.0',
              express: '4.19.2',
              helmet: '8.0.0',
              zod: '3.23.8',
              stripe: '16.0.0',
            },
          },
          null,
          2,
        ),
      },
      {
        path: 'src/pages/HomePage.tsx',
        language: 'tsx',
        content: [
          "import React from 'react';",
          'export function HomePage() {',
          '  return (',
          '    <main>',
          '      <h1>EU-Compliant Portal</h1>',
          '      <a href="/privacy">Privacy Policy</a>',
          '      <a href="https://eur-lex.europa.eu/" target="_blank" rel="noopener noreferrer">EUR-Lex</a>',
          '    </main>',
          '  );',
          '}',
        ].join('\n'),
      },
      {
        path: 'src/pages/privacy.tsx',
        language: 'tsx',
        content: [
          "import React from 'react';",
          'export function PrivacyPage() {',
          '  return <main><h1>GDPR Art. 25/32 Privacy Notice</h1></main>;',
          '}',
        ].join('\n'),
      },
      {
        path: 'src/server/app.ts',
        language: 'ts',
        content: [
          "import express from 'express';",
          "import helmet from 'helmet';",
          "import { z } from 'zod';",
          'const app = express();',
          '',
          'app.use(',
          '  helmet({',
          '    contentSecurityPolicy: {',
          '      directives: {',
          "        defaultSrc: [\"'self'\"],",
          "        scriptSrc: [\"'self'\"],",
          '      },',
          '    },',
          '  }),',
          ');',
          '',
          'export const CheckoutSchema = z.object({',
          '  sku: z.string().min(1),',
          '  quantity: z.number().int().positive(),',
          '});',
        ].join('\n'),
      },
    ];

    const report = runAudit(cleanWebsiteFiles, ALL_RULES, 'EU-Compliant Clean App');

    expect(report.findings).toEqual([]);
    expect(report.score).toBeGreaterThanOrEqual(90);
    expect(report.grade).toBe('A');
    expect(report.linkGraph.brokenInternalLinks).toBe(0);
    expect(report.linkGraph.mixedContentLinks).toBe(0);
    expect(report.linkGraph.insecureExternalLinks).toBe(0);
    expect(report.packageAudit.suspiciousPackages).toBe(0);
    expect(report.packageAudit.typosquattedPackages).toBe(0);
  });
});

describe('Hardened Rule Coverage — RBAC, Identity Collision, Payment Integrity & Enterprise Breach Controls', () => {
  it('enforces single-admin RBAC: multi-admin allowlists, superadmin, wildcard permissions, unprotected /api/admin, and per-handler lock bypass', () => {
    const vulnerableRbacFile: ScannedFile = {
      path: 'src/server/adminRbac.ts',
      language: 'ts',
      content: [
        'const ADMIN_EMAILS = ["alice@example.eu", "bob@example.eu"];',
        'export function isAllowlistedAdmin(email: string, adminIds: string[], userId: string) {',
        '  return ADMIN_EMAILS.includes(email) || adminIds.includes(userId);',
        '}',
        '',
        'export async function bootstrapSingleAdmin(db: any, id: string) {',
        '  const existingAdminCount = await db.users.count({ where: { role: "admin" } });',
        '  if (existingAdminCount >= 1) throw new Error("Single-admin lock");',
        '  return db.users.create({ data: { id, role: "admin" } });',
        '}',
        '',
        'export function registerAdminRoutes(router: any, db: any) {',
        '  // Second unguarded admin creation in same file must NOT be masked by bootstrapSingleAdmin',
        '  router.post("/api/internal/promote", async (req: any, res: any) => {',
        '    const requestedRole = req.query.role;',
        '    await promoteToAdmin(req.body.targetId);',
        '    const created = await db.users.create({',
        '      data: { role: "superadmin", permissions: ["*"], requestedRole },',
        '    });',
        '    res.json({ id: created.id });',
        '  });',
        '',
        '  router.get("/api/admin/audit-logs", async (_req: any, res: any) => {',
        '    const rows = await db.auditLogs.findMany();',
        '    res.json({ rows });',
        '  });',
        '}',
      ].join('\n'),
    };

    const report = runAudit([vulnerableRbacFile], ALL_RULES, 'RBAC Breach Suite');
    const rbacFindings = report.findings.filter((f) => f.unitName === 'single-admin-rbac');

    expect(rbacFindings.some((f) => /Multi-admin allowlist/i.test(f.title))).toBe(true);
    expect(rbacFindings.some((f) => /req\.query|privilege field/i.test(f.title))).toBe(true);
    expect(rbacFindings.some((f) => /Wildcard permission/i.test(f.title))).toBe(true);
    expect(rbacFindings.some((f) => /Superadmin role assignment/i.test(f.title))).toBe(true);
    expect(rbacFindings.some((f) => /Admin creation\/promotion without verifiable single-admin lock/i.test(f.title))).toBe(true);
    expect(rbacFindings.some((f) => /\/api\/admin.*missing authentication/i.test(f.title))).toBe(true);

    const secureRbacFile: ScannedFile = {
      path: 'src/server/adminRbacSecure.ts',
      language: 'ts',
      content: [
        'export async function bootstrapSingleAdmin(db: any, accountId: string, passwordHash: string) {',
        '  const existingAdminCount = await db.users.count({ where: { role: "admin" } });',
        '  if (existingAdminCount >= 1) throw new Error("Single-admin lock");',
        '  return db.users.create({ data: { accountId, passwordHash, role: "admin" } });',
        '}',
        '',
        'export function registerProtectedAdminRoutes(router: any, adminLimiter: any, requireAuth: any, requireSingleAdmin: any, db: any) {',
        '  router.get("/api/admin/audit-logs", adminLimiter, requireAuth, requireSingleAdmin, async (_req: any, res: any) => {',
        '    const rows = await db.auditLogs.findMany({ select: { id: true, action: true } });',
        '    res.json({ rows });',
        '  });',
        '}',
      ].join('\n'),
    };

    const secureReport = runAudit([secureRbacFile], ALL_RULES, 'Secure Single-Admin RBAC');
    expect(secureReport.findings).toEqual([]);
  });

  it('detects customer identity collisions across nested ORM queries, SQL files, in-memory lookups, and customerId spoofing while passing secure queries', () => {
    const vulnerableFiles: ScannedFile[] = [
      {
        path: 'src/services/customerLookup.ts',
        language: 'ts',
        content: [
          'export async function findNestedByName(db: any, fullName: string) {',
          '  return db.customers.findFirst({',
          '    include: { orders: { select: { id: true } } },',
          '    where: { fullName },',
          '  });',
          '}',
          '',
          'export async function findByPhoneOrDob(db: any, phoneNumber: string, dob: string, postalCode: string) {',
          '  return db.customers.updateMany({',
          '    where: { phoneNumber, dob, postalCode },',
          '    data: { tier: "vip" },',
          '  });',
          '}',
          '',
          'export function findInMemoryCaseInsensitive(customers: Array<{ name: string }>, inputName: string) {',
          '  return customers.find((c) => c.name.toLowerCase() === inputName.toLowerCase());',
          '}',
          '',
          'export async function spoofedCustomerEndpoint(req: any, res: any, db: any) {',
          '  const { customerId } = req.body;',
          '  const tenant = req.query.tenantId;',
          '  const record = await db.customers.findUnique({ where: { id: customerId, tenant } });',
          '  res.json({ id: record?.id });',
          '}',
        ].join('\n'),
      },
      {
        path: 'db/queries/customers.sql',
        language: 'sql',
        content: [
          '-- Customer lookup by non-unique name/address',
          'SELECT id, account_status FROM customers WHERE full_name ILIKE $1;',
          'SELECT id, total_cents FROM orders WHERE shipping_address = $1;',
        ].join('\n'),
      },
    ];

    const report = runAudit(vulnerableFiles, ALL_RULES, 'Customer Identity Collision Suite');
    const idFindings = report.findings.filter((f) => f.unitName === 'customer-identity-collision');

    expect(idFindings.some((f) => f.filePath === 'src/services/customerLookup.ts' && f.line === 2)).toBe(true);
    expect(idFindings.some((f) => f.filePath === 'src/services/customerLookup.ts' && f.line === 9)).toBe(true);
    expect(idFindings.some((f) => /In-memory customer matching/i.test(f.title))).toBe(true);
    expect(idFindings.some((f) => /customerId\/tenantId trusted/i.test(f.title))).toBe(true);
    expect(idFindings.filter((f) => f.filePath === 'db/queries/customers.sql').length).toBeGreaterThanOrEqual(2);

    const secureFiles: ScannedFile[] = [
      {
        path: 'src/services/customerLookupSecure.ts',
        language: 'ts',
        content: [
          'export async function getVerifiedCustomer(req: any, res: any, db: any) {',
          '  const customerId = req.user.customerId;',
          '  const record = await db.customers.findUnique({',
          '    include: { orders: { select: { id: true } } },',
          '    where: { customerId },',
          '  });',
          '  res.json({ id: record?.id });',
          '}',
        ].join('\n'),
      },
      {
        path: 'db/queries/customersSecure.sql',
        language: 'sql',
        content: 'SELECT id, account_status FROM customers WHERE customer_id = $1;',
      },
    ];

    const secureReport = runAudit(secureFiles, ALL_RULES, 'Secure Customer Identity');
    expect(secureReport.findings).toEqual([]);
  });

  it('detects payment & transaction tampering: negative/fractional quantities, req.query prices, hidden HTML inputs, per-handler webhook bypass, and req.body.paid spoofing', () => {
    const vulnerablePaymentFiles: ScannedFile[] = [
      {
        path: 'src/routes/payments.ts',
        language: 'ts',
        content: [
          'export function registerPaymentRoutes(router: any, checkoutLimiter: any, db: any, stripe: any) {',
          '  router.post("/api/checkout/qty", checkoutLimiter, async (req: any, res: any) => {',
          '    const product = await db.catalog.findUnique({ where: { id: req.body.productId } });',
          '    const totalCents = product.unitPriceCents * req.body.quantity;',
          '    const queryDiscount = req.query.discount;',
          '    res.json({ totalCents, queryDiscount });',
          '  });',
          '',
          '  router.post("/api/checkout/confirm", checkoutLimiter, async (req: any, res: any) => {',
          '    if (req.body.paid === true) {',
          '      await db.orders.update({ where: { id: req.user.orderId }, data: { status: "paid" } });',
          '    }',
          '    res.json({ ok: true });',
          '  });',
          '',
          '  // Handler 1 is verified and idempotent',
          '  router.post("/api/webhooks/stripe", async (req: any, res: any) => {',
          '    const event = stripe.webhooks.constructEvent(req.rawBody, req.headers["stripe-signature"], "wh_env");',
          '    const seen = await db.processedWebhookEvents.findUnique({ where: { eventId: event.id } });',
          '    if (seen) return res.json({ deduplicated: true });',
          '    res.json({ received: true });',
          '  });',
          '',
          '  // Handler 2 in the same file omits BOTH signature verification and idempotency',
          '  router.post("/api/webhooks/paypal", async (req: any, res: any) => {',
          '    const payload = req.body;',
          '    await db.orders.update({ where: { id: payload.resource.orderId }, data: { status: "paid" } });',
          '    res.json({ received: true });',
          '  });',
          '}',
        ].join('\n'),
      },
      {
        path: 'checkout.html',
        language: 'html',
        content: [
          '<!doctype html>',
          '<html>',
          '  <head>',
          '    <meta http-equiv="Content-Security-Policy" content="default-src \'self\'" />',
          '  </head>',
          '  <body>',
          '    <form method="POST" action="/api/checkout">',
          '      <input type="hidden" name="price" value="1999" />',
          '      <button type="submit">Pay</button>',
          '    </form>',
          '  </body>',
          '</html>',
        ].join('\n'),
      },
    ];

    const report = runAudit(vulnerablePaymentFiles, ALL_RULES, 'Payment Integrity Suite');
    const priceFindings = report.findings.filter((f) => f.unitName === 'client-price-tampering');
    const webhookFindings = report.findings.filter((f) => f.unitName === 'payment-webhook-idempotency');

    expect(priceFindings.some((f) => /Unvalidated client quantity/i.test(f.title))).toBe(true);
    expect(priceFindings.some((f) => /Client-supplied price, amount, discount/i.test(f.title))).toBe(true);
    expect(priceFindings.some((f) => /Hidden HTML\/JSX form input/i.test(f.title))).toBe(true);

    expect(webhookFindings.some((f) => /Client-supplied payment status trusted/i.test(f.title))).toBe(true);
    expect(webhookFindings.some((f) => /missing cryptographic signature/i.test(f.title) && f.line >= 25)).toBe(true);
    expect(webhookFindings.some((f) => /missing idempotency/i.test(f.title) && f.line >= 25)).toBe(true);

    const securePaymentFile: ScannedFile = {
      path: 'src/routes/paymentsSecure.ts',
      language: 'ts',
      content: [
        'export function registerSecurePayments(router: any, checkoutLimiter: any, db: any, stripe: any, webhookSecret: string) {',
        '  router.post("/api/checkout", checkoutLimiter, async (req: any, res: any) => {',
        '    const productId = String(req.body.productId ?? "");',
        '    const qty = Number(req.body.quantity);',
        '    if (!Number.isInteger(qty) || qty < 1) return res.status(400).json({ error: "Invalid qty" });',
        '    const product = await db.catalog.findUnique({ where: { id: productId } });',
        '    const totalCents = product.unitPriceCents * qty;',
        '    res.json({ totalCents });',
        '  });',
        '  router.post("/api/webhooks/stripe", async (req: any, res: any) => {',
        '    const event = stripe.webhooks.constructEvent(req.rawBody, req.headers["stripe-signature"], webhookSecret);',
        '    const alreadyProcessed = await db.processedWebhookEvents.findUnique({ where: { eventId: event.id } });',
        '    if (alreadyProcessed) return res.json({ received: true });',
        '    res.json({ received: true });',
        '  });',
        '}',
      ].join('\n'),
    };

    const secureReport = runAudit([securePaymentFile], ALL_RULES, 'Secure Payment Suite');
    expect(secureReport.findings).toEqual([]);
  });

  it('detects enterprise breach controls & auth/session vulnerabilities', () => {
    const enterpriseFlawedFile: ScannedFile = {
      path: 'src/server/enterpriseSecurity.ts',
      language: 'ts',
      content: [
        'export function decodeClaimsOnly(jwt: any, req: any) {',
        '  return jwt.decode(req.headers.authorization);',
        '}',
        '',
        'export function configureUnsafeEnterprise(env: any, jwt: any, yaml: any, app: any, outRes: any, req: any) {',
        '  env.NODE_TLS_REJECT_UNAUTHORIZED = "0";',
        '  const badVerify = jwt.verify(req.headers.authorization, "k", { algorithms: ["none"] });',
        '  const resetToken = Math.random().toString(36).slice(2);',
        '  const exprOut = eval(req.body.formula);',
        '  const parsedYaml = yaml.load(req.body.config);',
        '',
        '  const merge = (target: any, source: any) => {',
        '    for (const key of Object.keys(source)) {',
        '      target[key] = source[key];',
        '    }',
        '    return target;',
        '  };',
        '',
        '  app.get("/api/orders/:id/refund", (_r: any, res: any) => {',
        '    try {',
        '      jwt.verify(req.headers.authorization, "pub");',
        '    } catch (_e) {}',
        '    try {',
        '      throw new Error("boom");',
        '    } catch (err: any) {',
        '      return res.status(500).json({ stack: err.stack });',
        '    }',
        '  });',
        '',
        '  return { badVerify, resetToken, exprOut, parsedYaml, merge, outRes };',
        '}',
      ].join('\n'),
    };

    const report = runAudit([enterpriseFlawedFile], ALL_RULES, 'Enterprise Breach Suite');
    const authFindings = report.findings.filter((f) => f.unitName === 'auth-session-security');
    const breachFindings = report.findings.filter((f) => f.unitName === 'enterprise-breach-controls');

    expect(authFindings.some((f) => /NODE_TLS_REJECT_UNAUTHORIZED|TLS certificate/i.test(f.title))).toBe(true);
    expect(authFindings.some((f) => /jwt\.decode/i.test(f.title))).toBe(true);
    expect(authFindings.some((f) => /alg:\s*"none"/i.test(f.title))).toBe(true);
    expect(authFindings.some((f) => /Math\.random/i.test(f.title))).toBe(true);

    expect(breachFindings.some((f) => /eval|YAML/i.test(f.title))).toBe(true);
    expect(breachFindings.some((f) => /Prototype Pollution/i.test(f.title))).toBe(true);
    expect(breachFindings.some((f) => /stack trace/i.test(f.title))).toBe(true);
    expect(breachFindings.some((f) => /empty catch/i.test(f.title))).toBe(true);
    expect(breachFindings.some((f) => /State-changing operation exposed over HTTP GET/i.test(f.title))).toBe(true);
  });
});

describe('Regression & Benchmark Validation', () => {
  it('ignores .env.example and .env.template placeholders while flagging .env.local secrets', () => {
    const files: ScannedFile[] = [
      {
        path: '.env.example',
        language: 'env',
        content: 'STRIPE_SECRET_KEY=sk_test_example_not_real_1234567890\nDATABASE_URL=postgres://user:pass@localhost:5432/app\n',
      },
      {
        path: '.env.template',
        language: 'env',
        content: 'JWT_SECRET=replace_with_generated_secret_value\n',
      },
      {
        path: '.env.local',
        language: 'env',
        content: 'STRIPE_SECRET_KEY=' + 'sk_live_' + 'TESTONLY00000001\n',
      },
    ];

    const report = runAudit(files, ALL_RULES, 'Env Template Regression');
    const secretFindings = report.findings.filter((f) => f.unitName === 'exposed-secrets');

    expect(secretFindings.some((f) => f.filePath === '.env.example')).toBe(false);
    expect(secretFindings.some((f) => f.filePath === '.env.template')).toBe(false);
    expect(secretFindings.some((f) => f.filePath === '.env.local')).toBe(true);
  });

  it('stripCommentsPreserveLines preserves /https?:\\/\\// regex literals while stripping division trailing comments', () => {
    const source = [
      'const urlRe = /https?:\\/\\//; eval(req.body.expr);',
      'const ratio = totalCount / batchSize; // eval(shouldBeStripped)',
    ].join('\n');

    const stripped = stripCommentsPreserveLines(source);
    const lines = stripped.split('\n');

    expect(lines[0]).toContain('/https?:\\/\\//');
    expect(lines[0]).toContain('eval(req.body.expr)');
    expect(lines[1]).toContain('totalCount / batchSize');
    expect(lines[1]).not.toContain('shouldBeStripped');

    const report = runAudit(
      [{ path: 'src/regexCase.ts', language: 'ts', content: source }],
      ALL_RULES,
      'Regex Stripper Regression',
    );
    const evalFindings = report.findings.filter(
      (f) => f.unitName === 'enterprise-breach-controls' && /Dynamic code execution/i.test(f.title),
    );
    expect(evalFindings.map((f) => f.line)).toEqual([1]);
  });

  it('exempts DOMPurify.sanitize(...) from XSS findings while flagging unsanitized dangerouslySetInnerHTML={raw}', () => {
    const jsxFile: ScannedFile = {
      path: 'src/components/SanitizedVsRaw.tsx',
      language: 'tsx',
      content: [
        'import React from "react";',
        'export function BioView({ bio, rawHtml }: { bio: string; rawHtml: { __html: string } }) {',
        '  const safeMarkup = { __html: DOMPurify.sanitize(bio) };',
        '  return (',
        '    <section>',
        '      <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(bio) }} />',
        '      <div dangerouslySetInnerHTML={safeMarkup} />',
        '      <div dangerouslySetInnerHTML={rawHtml} />',
        '    </section>',
        '  );',
        '}',
      ].join('\n'),
    };

    const report = runAudit([jsxFile], ALL_RULES, 'DOMPurify XSS Regression');
    const xssFindings = report.findings.filter(
      (f) => f.unitName === 'injection-idor-ssrf' && /XSS/i.test(f.title),
    );

    expect(xssFindings).toHaveLength(1);
    expect(xssFindings[0].line).toBe(8);
  });

  it('scopes IDOR and rate-limit checks per handler rather than file-wide', () => {
    const mixedHandlersFile: ScannedFile = {
      path: 'src/routes/scopedHandlers.ts',
      language: 'ts',
      content: [
        'export function mountScopedRoutes(router: any, loginLimiter: any, db: any) {',
        '  router.post("/login", loginLimiter, async (req: any, res: any) => {',
        '    const item = await db.orders.findFirst({ where: { id: req.params.id, userId: req.user.id } });',
        '    res.json({ id: item?.id });',
        '  });',
        '',
        '  // Second route in the same file has neither rate limiter nor ownership check',
        '  router.post("/reset-password", async (req: any, res: any) => {',
        '    const target = await db.orders.findUnique({ where: { id: req.body.orderId } });',
        '    res.json({ id: target?.id });',
        '  });',
        '}',
      ].join('\n'),
    };

    const report = runAudit([mixedHandlersFile], ALL_RULES, 'Per-Handler Scoping Regression');
    const idorFindings = report.findings.filter(
      (f) => f.unitName === 'injection-idor-ssrf' && /IDOR/i.test(f.title),
    );
    const rateFindings = report.findings.filter((f) => f.unitName === 'missing-rate-limit');

    expect(idorFindings).toHaveLength(1);
    expect(idorFindings[0].line).toBe(9);
    expect(rateFindings).toHaveLength(1);
    expect(rateFindings[0].line).toBe(8);
  });

  it('audits an original OWASP Juice Shop / NodeGoat-style Express app across all EU compliance standards', () => {
    const owaspBenchmarkFiles: ScannedFile[] = [
      {
        path: 'src/app.ts',
        language: 'ts',
        content: [
          'import express from "express";',
          'import cors from "cors";',
          'const app = express();',
          'app.use(cors({ credentials: true, origin: "*" }));',
          '',
          '// NodeGoat / Juice-Shop style SQLi login + PII logging + unverified JWT decode',
          'app.post("/rest/user/login", async (req: any, res: any) => {',
          '  const { email, password } = req.body;',
          '  console.log("Login attempt:", email, password);',
          '  const rows = await db.query(`SELECT * FROM users WHERE email = \'${email}\' AND pwd = \'${password}\'`);',
          '  const decoded = jwt.decode(req.headers.authorization);',
          '  res.json({ rows, decoded });',
          '});',
          '',
          '// IDOR + Open Redirect + Command Injection + eval',
          'app.get("/api/basket/:id", async (req: any, res: any) => {',
          '  const basket = await db.baskets.findById(req.params.id);',
          '  res.json(basket);',
          '});',
          'app.get("/redirect", (req: any, res: any) => res.redirect(req.query.to));',
          'app.post("/api/export", (req: any, res: any) => {',
          '  const out = execSync("zip -r out.zip " + req.body.folder);',
          '  const calc = eval(req.body.filter);',
          '  res.send({ out, calc });',
          '});',
          'app.get("/api/orders/:id/delete", async (_req: any, res: any) => res.json({ deleted: true }));',
        ].join('\n'),
      },
      {
        path: 'src/checkout.ts',
        language: 'ts',
        content: [
          'export function registerCheckout(router: any, db: any) {',
          '  router.post("/api/checkout", async (req: any, res: any) => {',
          '    const { price } = req.body;',
          '    res.json({ charged: price * req.body.quantity });',
          '  });',
          '  router.post("/api/webhooks/stripe", async (req: any, res: any) => {',
          '    await db.orders.update({ where: { id: req.body.orderId }, data: { paid: true } });',
          '    res.json({ ok: true });',
          '  });',
          '}',
        ].join('\n'),
      },
    ];

    const report = runAudit(owaspBenchmarkFiles, ALL_RULES, 'OWASP-Style Vulnerable Express App');
    expect(report.score).toBeLessThan(40);
    expect(report.grade).toBe('F');

    const standardsWithFindings = report.complianceBreakdown
      .filter((row) => row.total > 0)
      .map((row) => row.euStandard);
    const expectedStandards: EUStandard[] = [
      'GDPR Art. 25/32',
      'EU Cyber Resilience Act',
      'NIS2',
      'PSD2',
    ];
    expect(standardsWithFindings).toEqual(expect.arrayContaining(expectedStandards));
  });

  it('validates SamplePresets: VULNERABLE_DEMO_FILES triggers all EU standards and SECURE_DEMO_FILES scores 100/100 Grade A with 0 findings', () => {
    const vulnerableReport = runAudit(VULNERABLE_DEMO_FILES, ALL_RULES, 'Vulnerable Demo Preset');
    expect(vulnerableReport.score).toBeLessThan(40);
    expect(vulnerableReport.grade).toBe('F');
    for (const row of vulnerableReport.complianceBreakdown) {
      expect(row.total).toBeGreaterThanOrEqual(1);
    }

    const secureReport = runAudit(SECURE_DEMO_FILES, ALL_RULES, 'Secure Demo Preset');
    expect(secureReport.findings).toEqual([]);
    expect(secureReport.score).toBe(100);
    expect(secureReport.grade).toBe('A');
    expect(secureReport.linkGraph.brokenInternalLinks).toBe(0);
    expect(secureReport.packageAudit.suspiciousPackages).toBe(0);
  });

  it('detects CSP header middleware missing clickjacking protection while passing frame-ancestors and X-Frame-Options', () => {
    const vulnerableExpressFile: ScannedFile = {
      path: 'src/middleware/cspExpress.ts',
      language: 'ts',
      content: [
        'export function cspMiddleware(_req: any, res: any, next: any) {',
        '  res.setHeader("Content-Security-Policy", "default-src \'self\'");',
        '  next();',
        '}',
      ].join('\n'),
    };
    const vulnerableFastifyFile: ScannedFile = {
      path: 'src/middleware/cspFastify.ts',
      language: 'ts',
      content: [
        'export function fastifyHook(_req: any, reply: any, done: any) {',
        '  reply.header("Content-Security-Policy", "default-src \'self\'");',
        '  done();',
        '}',
      ].join('\n'),
    };

    const expressReport = runAudit([vulnerableExpressFile], ALL_RULES, 'Clickjacking Express');
    expect(
      expressReport.findings.some(
        (f) => f.unitName === 'cors-csp-headers' && /clickjacking|frame-ancestors/i.test(f.title),
      ),
    ).toBe(true);

    const fastifyReport = runAudit([vulnerableFastifyFile], ALL_RULES, 'Clickjacking Fastify');
    expect(
      fastifyReport.findings.some(
        (f) => f.unitName === 'cors-csp-headers' && /clickjacking|frame-ancestors/i.test(f.title),
      ),
    ).toBe(true);

    const secureFrameAncestorsFile: ScannedFile = {
      path: 'src/middleware/cspFrameAncestors.ts',
      language: 'ts',
      content: [
        'export function cspMiddleware(_req: any, res: any, next: any) {',
        '  res.setHeader("Content-Security-Policy", "default-src \'self\'; frame-ancestors \'none\'");',
        '  next();',
        '}',
      ].join('\n'),
    };
    const secureXfoFile: ScannedFile = {
      path: 'src/middleware/cspXfo.ts',
      language: 'ts',
      content: [
        'export function cspMiddleware(_req: any, res: any, next: any) {',
        '  res.setHeader("Content-Security-Policy", "default-src \'self\'");',
        '  res.setHeader("X-Frame-Options", "DENY");',
        '  next();',
        '}',
      ].join('\n'),
    };

    expect(runAudit([secureFrameAncestorsFile], ALL_RULES, 'Secure Frame-Ancestors').findings).toEqual([]);
    expect(runAudit([secureXfoFile], ALL_RULES, 'Secure X-Frame-Options').findings).toEqual([]);
  });
});
