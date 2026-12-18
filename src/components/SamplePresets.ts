import type { ScannedFile } from '../types/audit';

const DEMO_STRIPE_PREFIX = ['sk', 'live', ''].join('_');

export const VULNERABLE_DEMO_FILES: ScannedFile[] = [
  {
    path: '.env',
    language: 'env',
    content: `DATABASE_URL=postgres://admin:SuperSecretPass123@db.internal:5432/prod
JWT_SECRET=hardcoded_dev_secret_do_not_use_in_prod
STRIPE_SECRET_KEY=${DEMO_STRIPE_PREFIX}DEMO0000000000000001
`,
  },
  {
    path: 'package.json',
    language: 'json',
    content: `{
  "name": "vulnerable-ai-shop",
  "version": "1.0.0",
  "dependencies": {
    "express": "^4.18.2",
    "lodahs": "^4.17.21",
    "react-super-auth": "*"
  }
}
`,
  },
  {
    path: 'src/routes/admin.ts',
    language: 'ts',
    content: `import express from 'express';
const router = express.Router();

// Dual admin creation & mass assignment vulnerability
router.post('/api/users/register', async (req, res) => {
  const { email, password, role, isAdmin } = req.body;
  const user = await db.users.create({
    data: { email, password, role: role || 'admin', isAdmin: Boolean(isAdmin) }
  });
  res.json(user);
});

router.post('/api/admin/promote', async (req, res) => {
  // Hardcoded backdoor admin bypass
  if (req.headers['x-master-key'] === 'admin-backdoor-999') {
    return db.users.update({ where: { id: req.body.userId }, data: { role: 'admin', isAdmin: true } });
  }
  res.status(403).json({ error: 'Forbidden' });
});
`,
  },
  {
    path: 'src/services/customer.ts',
    language: 'ts',
    content: `// Customer identity collision: looks up & merges customers by shared name or address
export async function findOrCreateCustomer(db: any, fullName: string, address: string) {
  const existing = await db.customers.findFirst({
    where: {
      OR: [{ fullName }, { address }]
    }
  });
  if (existing) {
    return existing;
  }
  return db.customers.create({ data: { fullName, address } });
}
`,
  },
  {
    path: 'src/routes/checkout.ts',
    language: 'ts',
    content: `import express from 'express';
const router = express.Router();

// Trusts client-supplied price & total; missing rate limit
router.post('/api/checkout', async (req, res) => {
  const { items, price, total, currency } = req.body;
  const charge = await stripe.charges.create({
    amount: total * 100,
    currency: currency || 'eur',
    source: req.body.token
  });
  res.json({ paid: true, price, charge });
});

// Missing Stripe webhook signature verification & idempotency
router.post('/api/webhooks/stripe', async (req, res) => {
  const event = req.body;
  if (event.type === 'checkout.session.completed') {
    await fulfillOrder(event.data.object);
  }
  res.json({ received: true });
});
`,
  },
  {
    path: 'src/routes/users.ts',
    language: 'ts',
    content: `import express from 'express';
const router = express.Router();

router.get('/api/orders/:id', async (req, res) => {
  // SQL injection + IDOR (no ownership check) + PII logging
  const sql = "SELECT * FROM orders WHERE id = '" + req.params.id + "'";
  const order = await db.raw(sql);
  console.log('Fetched order for user:', order.email, order.iban, order.ssn);
  res.json(order);
});

router.post('/api/proxy', async (req, res) => {
  // Unvalidated SSRF
  const response = await fetch(req.body.url);
  const text = await response.text();
  res.send(text);
});
`,
  },
  {
    path: 'src/server.ts',
    language: 'ts',
    content: `import express from 'express';
import cors from 'cors';

const app = express();
app.use(cors({ origin: '*', credentials: true }));
app.use((req, res, next) => {
  res.setHeader('Content-Security-Policy', "default-src * 'unsafe-inline' 'unsafe-eval'");
  next();
});
`,
  },
  {
    path: 'src/components/Bio.tsx',
    language: 'tsx',
    content: `import React from 'react';

export function Bio({ htmlBio }: { htmlBio: string }) {
  return <div dangerouslySetInnerHTML={{ __html: htmlBio }} />;
}
`,
  },
  {
    path: 'index.html',
    language: 'html',
    content: `<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <title>Vulnerable AI Shop</title>
    <script src="http://cdn.insecure-example.com/analytics.js"></script>
  </head>
  <body>
    <a href="/nonexistent-privacy-policy">Privacy Policy</a>
    <a href="https://partner.example.com" target="_blank">Partner Portal</a>
  </body>
</html>
`,
  },
];

export const SECURE_DEMO_FILES: ScannedFile[] = [
  {
    path: 'package.json',
    language: 'json',
    content: `{
  "name": "eu-compliant-shop",
  "version": "1.0.0",
  "dependencies": {
    "cors": "2.8.5",
    "express": "4.21.2",
    "express-rate-limit": "7.5.0",
    "lucide-react": "0.468.0",
    "react": "19.0.0"
  }
}
`,
  },
  {
    path: 'src/routes/admin.ts',
    language: 'ts',
    content: `import express from 'express';
import rateLimit from 'express-rate-limit';

const router = express.Router();
const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 20 });

// Single-admin invariant enforced via database unique constraint & explicit DTO
router.post('/api/users/register', authLimiter, async (req, res) => {
  const { email, passwordHash } = req.body;
  const user = await db.users.create({
    data: { email, passwordHash, role: 'customer' }
  });
  res.status(201).json({ id: user.id });
});
`,
  },
  {
    path: 'src/services/customer.ts',
    language: 'ts',
    content: `// Unique immutable customerId lookup prevents household/name collisions
export async function getCustomerById(db: any, customerId: string) {
  return db.customers.findUnique({
    where: { id: customerId },
    select: { id: true, preferredLanguage: true }
  });
}
`,
  },
  {
    path: 'src/routes/checkout.ts',
    language: 'ts',
    content: `import express from 'express';
import rateLimit from 'express-rate-limit';

const router = express.Router();
const checkoutLimiter = rateLimit({ windowMs: 60 * 1000, max: 10 });

// Server-side catalog pricing lookup
router.post('/api/checkout', checkoutLimiter, async (req, res) => {
  const { productId, quantity } = req.body;
  const product = await db.catalog.findUnique({ where: { id: productId } });
  const serverAmountCents = product.unitPriceCents * Math.max(1, Number(quantity));
  const intent = await stripe.paymentIntents.create({
    amount: serverAmountCents,
    currency: 'eur'
  });
  res.json({ clientSecret: intent.client_secret });
});

// Cryptographic Stripe signature verification + idempotency tracking
router.post('/api/webhooks/stripe', async (req, res) => {
  const sig = req.headers['stripe-signature'] as string;
  const event = stripe.webhooks.constructEvent(
    req.body,
    sig,
    process.env.STRIPE_WEBHOOK_SECRET!
  );
  const alreadyProcessed = await db.processedEvents.findUnique({ where: { eventId: event.id } });
  if (alreadyProcessed) {
    return res.json({ received: true, deduplicated: true });
  }
  await db.processedEvents.create({ data: { eventId: event.id } });
  res.json({ received: true });
});
`,
  },
  {
    path: 'src/server.ts',
    language: 'ts',
    content: `import express from 'express';
import cors from 'cors';

const app = express();
const ALLOWED_ORIGINS = ['https://app.eu-compliant-shop.eu'];
app.use(cors({ origin: ALLOWED_ORIGINS, credentials: true }));
app.use((_req, res, next) => {
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
  );
  next();
});
`,
  },
  {
    path: 'index.html',
    language: 'html',
    content: `<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="referrer" content="strict-origin-when-cross-origin" />
    <meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'self'" />
    <title>EU-Compliant Secure App</title>
  </head>
  <body>
    <a href="https://eur-lex.europa.eu" target="_blank" rel="noopener noreferrer">EU Compliance</a>
  </body>
</html>
`,
  },
];
