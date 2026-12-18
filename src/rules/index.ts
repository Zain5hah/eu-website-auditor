import type { AuditRule } from '../types/audit.ts';
import { singleAdminRbacRule } from './single-admin-rbac/index.ts';
import { customerIdentityCollisionRule } from './customer-identity-collision/index.ts';
import { clientPriceTamperingRule } from './client-price-tampering/index.ts';
import { paymentWebhookIdempotencyRule } from './payment-webhook-idempotency/index.ts';
import { exposedSecretsRule } from './exposed-secrets/index.ts';
import { piiLeakageRule } from './pii-leakage/index.ts';
import { injectionIdorSsrfRule } from './injection-idor-ssrf/index.ts';
import { corsCspHeadersRule } from './cors-csp-headers/index.ts';
import { missingRateLimitRule } from './missing-rate-limit/index.ts';
import { authSessionSecurityRule } from './auth-session-security/index.ts';
import { enterpriseBreachControlsRule } from './enterprise-breach-controls/index.ts';
import { gdprTrackingConsentRule } from './gdpr-tracking-consent/index.ts';
import { clientSupplyChainHygieneRule } from './client-supply-chain-hygiene/index.ts';
import { euHardeningAccessibilityRule } from './eu-hardening-accessibility/index.ts';

export const ALL_RULES: AuditRule[] = [
  singleAdminRbacRule,
  customerIdentityCollisionRule,
  clientPriceTamperingRule,
  paymentWebhookIdempotencyRule,
  exposedSecretsRule,
  piiLeakageRule,
  injectionIdorSsrfRule,
  corsCspHeadersRule,
  missingRateLimitRule,
  authSessionSecurityRule,
  enterpriseBreachControlsRule,
  gdprTrackingConsentRule,
  clientSupplyChainHygieneRule,
  euHardeningAccessibilityRule,
];

export {
  singleAdminRbacRule,
  customerIdentityCollisionRule,
  clientPriceTamperingRule,
  paymentWebhookIdempotencyRule,
  exposedSecretsRule,
  piiLeakageRule,
  injectionIdorSsrfRule,
  corsCspHeadersRule,
  missingRateLimitRule,
  authSessionSecurityRule,
  enterpriseBreachControlsRule,
  gdprTrackingConsentRule,
  clientSupplyChainHygieneRule,
  euHardeningAccessibilityRule,
};
