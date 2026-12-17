// Secure sample for missing-rate-limit
export function registerAuthAndPaymentRoutes(
  router: any,
  handlers: any,
  rateLimit: (opts: { windowMs: number; max: number }) => unknown,
) {
  const authLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 10,
  });

  router.post('/api/auth/login', authLimiter, handlers.login);
  router.post('/api/auth/reset-password', authLimiter, handlers.resetPassword);
  router.post('/api/checkout/payment', authLimiter, handlers.checkout);
}
