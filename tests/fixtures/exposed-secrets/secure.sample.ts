// Secure sample for exposed-secrets
export function getRuntimeConfig(env: Record<string, string | undefined>) {
  const stripeSecretKey = env.STRIPE_SECRET_KEY;
  const databaseUrl = env.DATABASE_URL;
  const jwtSecret = env.JWT_SECRET;

  if (!stripeSecretKey || !databaseUrl || !jwtSecret) {
    throw new Error('Missing required runtime environment configuration');
  }

  return { stripeSecretKey, databaseUrl, jwtSecret };
}
