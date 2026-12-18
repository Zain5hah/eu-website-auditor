import type { AuditFinding, AuditRule, ScannedFile } from '../../types/audit.ts';
import {
  createFinding,
  extractEnclosingBlock,
  getLineAndColumn,
  isCodeFile,
  maskHtmlToInlineScriptsPreserveLines,
  scanPatterns,
  stripCommentsPreserveLines,
  stripHtmlCommentsPreserveLines,
  type PatternSpec,
} from '../shared.ts';

const RULE_META = {
  ruleId: 'client-price-tampering',
  unitName: 'client-price-tampering',
  severity: 'CRITICAL' as const,
  owaspAsvs: 'V11.1 Business Logic Security',
  euStandard: 'PSD2' as const,
  category: 'payment-integrity' as const,
};

const CODE_PATTERNS: PatternSpec[] = [
  {
    regex:
      /(?:const|let|var)\s+\{[^}]*\b(?:price|amount|total|unitPrice|discount|currency)\b[^}]*\}\s*=\s*req\.(?:body|query|params)\b|\breq\.(?:body|query|params)\.(?:price|amount|total|unitPrice|discount|currency)\b/g,
    title: 'Client-supplied price, amount, discount, or currency trusted from request input',
    severity: 'CRITICAL',
    exploitScenario:
      'An attacker intercepts the checkout request and sets price: 1 or discount: 9999 in req.body, req.query, or req.params, purchasing high-value items for €0.01.',
    fixCode: `// Only accept productId and validated positive integer quantity; look up price server-side
const { productId, quantity } = validateCheckoutInput(req.body);
const product = await catalogRepo.findById(productId);
const serverTotalCents = product.unitPriceCents * quantity;`,
    remediationSummary:
      'Never read price, amount, total, discount, or currency from req.body, req.query, or req.params; compute totals from the server-side product catalog.',
  },
  {
    regex:
      /(?:unit_amount|amount|totalAmount)\s*:\s*(?:req\.(?:body|query|params)|body|payload|item|cartItem)\.(?:price|amount|total|unitPrice)\b/g,
    title: 'Payment provider amount populated from client-supplied object',
    severity: 'CRITICAL',
    exploitScenario:
      'Passing item.price or payload.amount directly into Stripe/payment intent creation lets any user dictate the charge amount.',
    fixCode: `// Compute unit_amount strictly from authoritative server catalog
const catalogItem = await catalogRepo.findById(item.productId);
const lineItem = {
  price_data: {
    currency: catalogItem.currency,
    unit_amount: catalogItem.unitPriceCents,
    product_data: { name: catalogItem.name },
  },
  quantity: validatedQuantity,
};`,
    remediationSummary:
      'Populate payment provider amounts exclusively from authoritative server-side catalog prices.',
  },
];

const QUANTITY_COMPUTE_RE =
  /\b\w*(?:price|unitPrice|unitPriceCents|amount|total|subtotal|cost)\w*\s*\*\s*(?:(?:req\.(?:body|query)\.)?(?:quantity|qty))\b|\b(?:(?:req\.(?:body|query)\.)?(?:quantity|qty))\b\s*\*\s*\w*(?:price|unitPrice|unitPriceCents|amount|total|subtotal|cost)\w*|\bquantity\s*:\s*req\.(?:body|query)\.(?:quantity|qty)\b/g;

const CLIENT_QUANTITY_SOURCE_RE =
  /\breq\.(?:body|query)\.(?:quantity|qty)\b|(?:const|let|var)\s+\{[^}]*\b(?:quantity|qty)\b[^}]*\}\s*=\s*req\.(?:body|query)\b/;

const QUANTITY_VALIDATION_RE =
  /Math\.max\s*\(\s*1\b|Math\.floor\s*\(|\b(?:quantity|qty)\s*(?:<=?\s*0|<\s*1|>=?\s*1|>\s*0)|Number\.isInteger\s*\(\s*(?:quantity|qty)\b|\.positive\s*\(\s*\)|\.int\s*\(\s*\)|\.min\s*\(\s*1\b/i;

const HIDDEN_INPUT_TAG_RE = /<input\b([^>]+)>/gi;
const HIDDEN_TYPE_ATTR_RE = /\btype\s*=\s*['"`]hidden['"`]/i;
const SENSITIVE_PRICE_NAME_ATTR_RE =
  /\bname\s*=\s*['"`](?:price|total|amount|unitPrice|unit_price|discount|currency)['"`]/i;

function scanHiddenPriceInputs(
  file: ScannedFile,
  cleanedContent: string,
  findings: AuditFinding[],
  seenKeys: Set<string>,
): void {
  const re = new RegExp(HIDDEN_INPUT_TAG_RE.source, HIDDEN_INPUT_TAG_RE.flags);
  let match: RegExpExecArray | null;
  while ((match = re.exec(cleanedContent)) !== null) {
    const attrs = match[1] ?? '';
    if (!HIDDEN_TYPE_ATTR_RE.test(attrs) || !SENSITIVE_PRICE_NAME_ATTR_RE.test(attrs)) {
      continue;
    }
    const { line, column } = getLineAndColumn(cleanedContent, match.index);
    const title = 'Hidden HTML/JSX form input exposes tamperable price, total, or discount field';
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
        title,
        exploitScenario:
          'Any user can open browser DevTools and edit <input type="hidden" name="price" ...> before submitting the checkout form.',
        fixCode: `<!-- Send only productId and positive integer quantity; look up pricing on the server -->
<input type="hidden" name="productId" value="sku_123" />`,
        remediationSummary:
          'Remove hidden price/total/amount/discount inputs from HTML/JSX forms and compute totals exclusively server-side.',
        index: findings.length,
      }),
    );
  }
}

export const clientPriceTamperingRule: AuditRule = {
  id: RULE_META.ruleId,
  unitName: RULE_META.unitName,
  name: 'Client-Side Price Tampering Prevention',
  description:
    'Detects trusting client-supplied price, amount, total, discount, currency, unvalidated quantities, or hidden price form inputs instead of server-side catalog lookup.',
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
    '.html',
    '.htm',
  ],
  scan(file: ScannedFile): AuditFinding[] {
    if (file.language === 'html') {
      const cleanedHtml = stripHtmlCommentsPreserveLines(file.content);
      const inlineScriptCode = maskHtmlToInlineScriptsPreserveLines(file.content);
      const findings = scanPatterns(file, inlineScriptCode, CODE_PATTERNS, RULE_META);
      const seenKeys = new Set<string>(findings.map((f) => `${f.title}:${f.line}`));
      scanHiddenPriceInputs(file, cleanedHtml, findings, seenKeys);
      return findings;
    }

    if (!isCodeFile(file)) return [];
    const cleaned = stripCommentsPreserveLines(file.content);
    const findings = scanPatterns(file, cleaned, CODE_PATTERNS, RULE_META);
    const seenKeys = new Set<string>(findings.map((f) => `${f.title}:${f.line}`));

    // Negative / zero / fractional quantity validation check
    const qtyRe = new RegExp(QUANTITY_COMPUTE_RE.source, QUANTITY_COMPUTE_RE.flags);
    let match: RegExpExecArray | null;
    while ((match = qtyRe.exec(cleaned)) !== null) {
      const block = extractEnclosingBlock(cleaned, match.index);
      if (!CLIENT_QUANTITY_SOURCE_RE.test(block)) continue;
      if (QUANTITY_VALIDATION_RE.test(block)) continue;

      const { line, column } = getLineAndColumn(cleaned, match.index);
      const title = 'Unvalidated client quantity used in price calculation (negative/zero/fractional risk)';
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
          title,
          exploitScenario:
            'Without validating that client quantity is a positive integer (>= 1), an attacker sends quantity: -5 or 0.01 to turn charges negative or pay fractions of a cent.',
          fixCode: `const qty = Number(req.body.quantity);
if (!Number.isInteger(qty) || qty < 1 || qty > 100) {
  return res.status(400).json({ error: 'Invalid quantity' });
}
const totalCents = product.unitPriceCents * qty;`,
          remediationSummary:
            'Validate that client-supplied quantities are finite positive integers (>= 1) before multiplying by unit prices or passing to payment APIs.',
          index: findings.length,
        }),
      );
    }

    // Also scan JSX/TSX for hidden price/discount inputs
    scanHiddenPriceInputs(file, cleaned, findings, seenKeys);

    return findings;
  },
};
