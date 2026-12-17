import type { AuditFinding, AuditRule, ScannedFile } from '../../types/audit.ts';
import {
  createFinding,
  extractEnclosingBlock,
  getLineAndColumn,
  isCodeFile,
  stripCommentsPreserveLines,
} from '../shared.ts';

const RULE_META = {
  ruleId: 'payment-webhook-idempotency',
  unitName: 'payment-webhook-idempotency',
  severity: 'CRITICAL' as const,
  owaspAsvs: 'V13.2 / V11.1 Webhook & Transaction Integrity',
  euStandard: 'PSD2' as const,
  category: 'payment-integrity' as const,
};

const WEBHOOK_CONTEXT_RE =
  /(?:router|app|server)\.(?:post|put|all)\s*\(\s*['"`][^'"`]*(?:webhook|stripe|paypal|adyen|mollie|payment[-_]?hook)[^'"`]*['"`]|(?:handle|process)(?:Stripe|PayPal|Payment)?Webhook\w*\s*\(|checkout\.session\.completed|payment_intent\.succeeded/g;

const SIGNATURE_VERIFICATION_RE =
  /constructEvent\s*\(|createHmac\s*\(|timingSafeEqual\s*\(|verifyWebhookSignature\s*\(|verifySignature\s*\(/;

const IDEMPOTENCY_RE =
  /idempotency|processedEvent|webhookEvent|alreadyProcessed|event\.id\b|seenEvents|dedupe|processedWebhook/i;

const CLIENT_PAYMENT_SPOOF_RE =
  /(?:const|let|var)\s+\{[^}]*\b(?:paid|isPaid|paymentStatus|payment_status|checkoutStatus)\b[^}]*\}\s*=\s*req\.(?:body|query)\b|\breq\.(?:body|query)\.(?:paid|isPaid|paymentStatus|payment_status|checkoutStatus)\b/g;

const PROVIDER_VERIFICATION_RE =
  /constructEvent\s*\(|checkout\.sessions\.retrieve|paymentIntents\.retrieve|verifyWebhookSignature|createHmac\s*\(|verifyPayment\s*\(/;

export const paymentWebhookIdempotencyRule: AuditRule = {
  id: RULE_META.ruleId,
  unitName: RULE_META.unitName,
  name: 'Payment Webhook Signature & Idempotency Verification',
  description:
    'Detects payment/Stripe webhooks missing per-handler cryptographic signature verification or idempotency protection, and client-side payment status spoofing.',
  category: RULE_META.category,
  severity: RULE_META.severity,
  owaspAsvs: RULE_META.owaspAsvs,
  euStandard: RULE_META.euStandard,
  supportedExtensions: ['.ts', '.tsx', '.js', '.jsx', '.mts', '.cts', '.mjs', '.cjs'],
  scan(file: ScannedFile): AuditFinding[] {
    if (!isCodeFile(file)) return [];
    const cleaned = stripCommentsPreserveLines(file.content);
    const findings: AuditFinding[] = [];
    const checkedHandlerStarts = new Set<number>();
    const seenKeys = new Set<string>();

    const webhookRe = new RegExp(WEBHOOK_CONTEXT_RE.source, WEBHOOK_CONTEXT_RE.flags);
    let match: RegExpExecArray | null;
    while ((match = webhookRe.exec(cleaned)) !== null) {
      const block = extractEnclosingBlock(cleaned, match.index);
      const blockStart = Math.max(0, cleaned.lastIndexOf(block, match.index));
      if (checkedHandlerStarts.has(blockStart)) {
        continue;
      }
      checkedHandlerStarts.add(blockStart);

      const { line, column } = getLineAndColumn(cleaned, match.index);

      if (!SIGNATURE_VERIFICATION_RE.test(block)) {
        const title = 'Payment webhook missing cryptographic signature verification';
        const key = `${title}:${line}`;
        if (!seenKeys.has(key)) {
          seenKeys.add(key);
          findings.push(
            createFinding({
              ...RULE_META,
              file,
              line,
              column,
              title,
              exploitScenario:
                'An attacker sends a forged POST request with {"type": "checkout.session.completed"} to the webhook endpoint, marking unpaid orders as paid without paying.',
              fixCode: `const sig = req.headers['stripe-signature'] as string;
const event = stripe.webhooks.constructEvent(req.rawBody, sig, process.env.STRIPE_WEBHOOK_SECRET!);`,
              remediationSummary:
                'Verify the webhook payload against the raw request body using stripe.webhooks.constructEvent() or HMAC timingSafeEqual inside every webhook handler.',
              index: findings.length,
            }),
          );
        }
      }

      if (!IDEMPOTENCY_RE.test(block)) {
        const title = 'Payment webhook missing idempotency / duplicate-event protection';
        const key = `${title}:${line}`;
        if (!seenKeys.has(key)) {
          seenKeys.add(key);
          findings.push(
            createFinding({
              ...RULE_META,
              file,
              line,
              column,
              severity: 'HIGH',
              title,
              exploitScenario:
                'Payment providers retry webhooks on timeouts. Without tracking processed event.id / idempotency keys per handler, a single payment triggers duplicate fulfillment, credits, or refunds.',
              fixCode: `// Record event.id atomically before fulfilling order
const alreadyProcessed = await db.processedWebhookEvents.findUnique({ where: { eventId: event.id } });
if (alreadyProcessed) return res.status(200).json({ received: true, deduplicated: true });
await db.processedWebhookEvents.create({ data: { eventId: event.id } });`,
              remediationSummary:
                'Persist and check event.id / idempotency keys atomically in every webhook handler so retried or replayed deliveries are safely deduplicated.',
              index: findings.length,
            }),
          );
        }
      }
    }

    // Client-side payment status spoofing check
    const spoofRe = new RegExp(CLIENT_PAYMENT_SPOOF_RE.source, CLIENT_PAYMENT_SPOOF_RE.flags);
    while ((match = spoofRe.exec(cleaned)) !== null) {
      const block = extractEnclosingBlock(cleaned, match.index);
      if (PROVIDER_VERIFICATION_RE.test(block)) {
        continue;
      }
      const { line, column } = getLineAndColumn(cleaned, match.index);
      const title = 'Client-supplied payment status trusted without provider verification';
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
          title,
          exploitScenario:
            'An attacker sends {"paid": true} or ?paymentStatus=paid directly to the checkout confirmation endpoint, bypassing payment completely.',
          fixCode: `// Retrieve authoritative payment status directly from the payment provider
const session = await stripe.checkout.sessions.retrieve(sessionId);
if (session.payment_status !== 'paid') {
  return res.status(402).json({ error: 'Payment not completed' });
}`,
          remediationSummary:
            'Never trust req.body.paid or req.query.paymentStatus; always query the payment provider or verify a signed webhook event.',
          index: findings.length,
        }),
      );
    }

    return findings;
  },
};
