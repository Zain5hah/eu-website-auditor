// Vulnerable sample for cors-csp-headers
export function configureHeaders(app: any, cors: any) {
  app.use(cors({ origin: '*', credentials: true }));
  app.use((_req: any, res: any, next: any) => {
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'",
    );
    next();
  });
}
