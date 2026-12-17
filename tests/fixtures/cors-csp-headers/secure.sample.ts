// Secure sample for cors-csp-headers
const ALLOWED_ORIGINS = new Set(['https://app.example.eu']);

export function configureHeaders(app: any, cors: any) {
  app.use(
    cors({
      origin: (origin: string | undefined, cb: (err: Error | null, allow?: boolean) => void) => {
        cb(null, !origin || ALLOWED_ORIGINS.has(origin));
      },
      credentials: true,
    }),
  );

  app.use((_req: any, res: any, next: any) => {
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
    );
    next();
  });
}
