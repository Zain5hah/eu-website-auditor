// Vulnerable sample for enterprise-breach-controls
export function runDynamicConfig(yaml: any, rawInput: string, rawYaml: string) {
  const evaluated = eval(rawInput);
  const parsedYaml = yaml.load(rawYaml);
  return { evaluated, parsedYaml };
}

export function unsafeDeepMerge(
  target: Record<string, unknown>,
  source: Record<string, unknown>,
) {
  for (const key of Object.keys(source)) {
    target[key] = source[key];
  }
  return target;
}

export function registerBreachRoutes(
  app: { get: (path: string, handler: (req: any, res: any) => void) => void },
  verifier: { verify: (token: string) => unknown },
) {
  app.get('/api/orders/:id/refund', (req, res) => {
    try {
      verifier.verify(String(req.headers.authorization ?? ''));
    } catch (_err) {}

    try {
      throw new Error('Payment processor failure');
    } catch (err: any) {
      return res.status(500).json({ error: 'Failed', stack: err.stack });
    }
  });
}
