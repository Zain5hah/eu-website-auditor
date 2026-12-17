// Secure sample for enterprise-breach-controls
export function parseValidatedConfig(
  yaml: { load: (input: string, opts: { schema: unknown }) => unknown },
  JSON_SCHEMA: unknown,
  rawJson: string,
  rawYaml: string,
) {
  const parsedJson: unknown = JSON.parse(rawJson);
  const parsedYaml: unknown = yaml.load(rawYaml, { schema: JSON_SCHEMA });
  return { parsedJson, parsedYaml };
}

export function safePropertyMerge(
  target: Record<string, unknown>,
  source: Record<string, unknown>,
) {
  for (const key of Object.keys(source)) {
    if (!Object.prototype.hasOwnProperty.call(source, key)) continue;
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
      throw new Error('Disallowed property key');
    }
    target[key] = source[key];
  }
  return target;
}

export function registerResilientRoutes(
  router: {
    post: (
      path: string,
      limiter: unknown,
      auth: unknown,
      handler: (req: any, res: any) => void,
    ) => void;
  },
  refundLimiter: unknown,
  requireAuth: unknown,
  verifier: { verify: (token: string) => unknown },
  logger: { error: (msg: string, meta: Record<string, unknown>) => void },
) {
  router.post('/api/orders/:id/refund', refundLimiter, requireAuth, (req, res) => {
    try {
      verifier.verify(String(req.headers.authorization ?? ''));
    } catch (_err) {
      logger.error('Token verification failed', { requestId: req.id });
      return res.status(401).json({ error: 'Unauthorized', requestId: req.id });
    }

    return res.status(200).json({ status: 'refund_queued', requestId: req.id });
  });
}
