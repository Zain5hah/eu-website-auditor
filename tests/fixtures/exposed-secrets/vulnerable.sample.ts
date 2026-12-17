// Vulnerable sample for exposed-secrets
export const stripeConfig = {
  secretKey: 'sk_test_TESTONLY00000001',
  databaseUrl: 'postgres://admin:SuperSecretPass123@db.internal.eu:5432/prod',
  jwtSecret: 'hardcoded-jwt-signing-secret-do-not-ship',
};
