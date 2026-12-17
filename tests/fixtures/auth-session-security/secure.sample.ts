// Secure sample for auth-session-security
export function createStrictTlsAgent(httpsLib: any) {
  return new httpsLib.Agent({ rejectUnauthorized: true });
}

export function verifyStrictJwt(jwt: any, token: string, publicKey: string) {
  return jwt.verify(token, publicKey, {
    algorithms: ['EdDSA', 'RS256'],
    ignoreExpiration: false,
  });
}

export async function verifyCredentialHash(
  argon2Verifier: { verify: (hash: string, input: string) => Promise<boolean> },
  storedHash: string,
  submittedSecret: string,
): Promise<boolean> {
  return argon2Verifier.verify(storedHash, submittedSecret);
}

export function issueSecureSessionCookie(
  cryptoLib: {
    randomBytes: (size: number) => { toString: (enc: string) => string };
    randomInt: (min: number, max: number) => number;
  },
  res: {
    cookie: (name: string, val: string, opts: Record<string, unknown>) => void;
  },
) {
  const sessionId = cryptoLib.randomBytes(32).toString('hex');
  const otpCode = String(cryptoLib.randomInt(100000, 1000000));

  res.cookie('sid', sessionId, {
    httpOnly: true,
    secure: true,
    sameSite: 'lax',
    path: '/',
  });

  res.cookie('cross_site_csrf', cryptoLib.randomBytes(16).toString('hex'), {
    httpOnly: true,
    secure: true,
    sameSite: 'none',
    path: '/',
  });

  return { sessionId, otpCode };
}
