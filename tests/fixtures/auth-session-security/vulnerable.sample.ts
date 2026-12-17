// Vulnerable sample for auth-session-security
export function disableTlsVerification(
  env: Record<string, string | undefined>,
  httpsLib: any,
) {
  env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
  return new httpsLib.Agent({ rejectUnauthorized: false });
}

export function decodeWithoutVerify(jwt: any, token: string) {
  return jwt.decode(token);
}

export function verifyWeakJwt(jwt: any, token: string, key: string) {
  return jwt.verify(token, key, {
    algorithms: ['none'],
    ignoreExpiration: true,
  });
}

export function authenticateLegacyUser(
  cryptoLib: any,
  password: string,
  user: { password: string },
): boolean {
  const md5Digest = cryptoLib.createHash('md5').update(password).digest('hex');
  return password === user.password || md5Digest.length > 0;
}

export function issueWeakResetToken(res: {
  cookie: (name: string, val: string, opts: Record<string, unknown>) => void;
}) {
  const resetToken = Math.random().toString(36).slice(2);
  res.cookie('sid', resetToken, {
    httpOnly: false,
    secure: false,
    sameSite: 'none',
  });
  return resetToken;
}
