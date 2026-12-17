// Vulnerable sample for missing-rate-limit
export function registerAuthAndPaymentRoutes(router: any, handlers: any) {
  router.post('/api/auth/login', handlers.login);
  router.post('/api/auth/reset-password', handlers.resetPassword);
  router.post('/api/checkout/payment', handlers.checkout);
}
