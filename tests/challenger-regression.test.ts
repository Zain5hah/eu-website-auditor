import { describe, expect, it } from 'vitest';
import { checkLinkGraph, loadFromLiveUrl, runAudit } from '../src/engine/index.ts';
import { ALL_RULES } from '../src/rules/index.ts';
import { stripCommentsPreserveLines } from '../src/rules/shared.ts';
import type { ScannedFile } from '../src/types/audit.ts';

describe('Challenger Regression Tests — Boundary & Adversarial Bugs', () => {
  it('audits extensionless live URL JSON endpoints and query-stringed JS assets (Content-Type over URL suffix)', async () => {
    const jsonFetch = (async () =>
      new Response(
        JSON.stringify({ stripeKey: 'sk_live_' + 'TESTONLY00000001' }),
        {
          status: 200,
          headers: { 'content-type': 'application/json' },
        },
      )) as unknown as typeof fetch;

    const jsonRes = await loadFromLiveUrl('https://api.example.eu/config', {
      fetchFn: jsonFetch,
    });
    const jsonReport = runAudit(jsonRes.files, ALL_RULES, jsonRes.sourceLabel, {
      liveAudit: jsonRes.liveAudit,
    });
    expect(
      jsonReport.findings.some((f) => f.unitName === 'exposed-secrets'),
    ).toBe(true);

    const html =
      '<!doctype html><html><head><meta http-equiv="Content-Security-Policy" content="default-src \'self\'" /><script src="/bundle?v=1"></script></head><body></body></html>';
    const jsFetch = (async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === 'https://app.example.eu/') {
        return new Response(html, {
          status: 200,
          headers: { 'content-type': 'text/html' },
        });
      }
      if (url === 'https://app.example.eu/bundle?v=1') {
        return new Response('eval(location.hash);', {
          status: 200,
          headers: { 'content-type': 'application/javascript' },
        });
      }
      return new Response('', { status: 200 });
    }) as unknown as typeof fetch;

    const jsRes = await loadFromLiveUrl('https://app.example.eu/', {
      fetchFn: jsFetch,
    });
    const jsReport = runAudit(jsRes.files, ALL_RULES, jsRes.sourceLabel, {
      liveAudit: jsRes.liveAudit,
    });
    expect(
      jsReport.findings.some((f) => f.unitName === 'enterprise-breach-controls'),
    ).toBe(true);
  });

  it('strips // and /* comments immediately following JSX self-closing /> tags without misparsing as regex', () => {
    const jsx = [
      'export function Comp({ x }: { x: number }) {',
      '  return <Widget val={x}/>// eval(req.body.code)',
      '}',
    ].join('\n');

    const stripped = stripCommentsPreserveLines(jsx);
    expect(stripped).not.toContain('eval(req.body.code)');

    const report = runAudit(
      [{ path: 'src/Comp.tsx', language: 'tsx', content: jsx }],
      ALL_RULES,
      'JSX Self-Close Comment Regression',
    );
    expect(report.findings).toEqual([]);
  });

  it('detects customer identity collisions when include has nested where:{} and in multi-line TS SQL template literals', () => {
    const nestedIncludeCode = [
      'export async function findWithNestedInclude(prisma: any, dob: string) {',
      '  return prisma.customer.findFirst({',
      '    include: { orders: { where: { active: true } } },',
      '    where: { dob },',
      '  });',
      '}',
    ].join('\n');

    const r1 = runAudit(
      [{ path: 'src/nestedInclude.ts', language: 'ts', content: nestedIncludeCode }],
      ALL_RULES,
      'Nested Include Collision',
    );
    expect(
      r1.findings.some((f) => f.unitName === 'customer-identity-collision'),
    ).toBe(true);

    const multilineSqlCode = [
      'export async function findCustomerMultiLine(db: any, fullName: string) {',
      '  return db.query(`',
      '    SELECT id, tier',
      '    FROM customers',
      '    WHERE full_name = $1',
      '  `, [fullName]);',
      '}',
    ].join('\n');

    const r2 = runAudit(
      [{ path: 'src/multilineSql.ts', language: 'ts', content: multilineSqlCode }],
      ALL_RULES,
      'Multiline SQL Collision',
    );
    expect(
      r2.findings.some((f) => f.unitName === 'customer-identity-collision'),
    ).toBe(true);
  });

  it('detects IDOR when ORM lookup has nested select:{} or include:{} before where:{ id: req.params.id }', () => {
    const code = [
      'export function routes(router: any, db: any) {',
      "  router.get('/api/orders/:id', async (req: any, res: any) => {",
      '    const order = await db.orders.findUnique({',
      '      select: { total: true, status: true },',
      '      where: { id: req.params.id },',
      '    });',
      '    res.json({ orderId: order?.id });',
      '  });',
      '}',
    ].join('\n');

    const report = runAudit(
      [{ path: 'src/routes/orders.ts', language: 'ts', content: code }],
      ALL_RULES,
      'Nested Select IDOR Regression',
    );
    expect(
      report.findings.some(
        (f) => f.unitName === 'injection-idor-ssrf' && /IDOR/i.test(f.title),
      ),
    ).toBe(true);
  });

  it('ignores commented-out HTML and JS/TSX links in checkLinkGraph', () => {
    const files: ScannedFile[] = [
      {
        path: 'index.html',
        language: 'html',
        content: [
          '<!doctype html>',
          '<html>',
          '  <head>',
          '    <meta http-equiv="Content-Security-Policy" content="default-src \'self\'" />',
          '    <!-- <script src="http://legacy.example/old.js"></script> -->',
          '    <!-- <a href="javascript:alert(1)">Old</a> -->',
          '    <!-- <a href="/deleted-page">Old</a> -->',
          '  </head>',
          '  <body>',
          '    <a href="/valid">Valid</a>',
          '  </body>',
          '</html>',
        ].join('\n'),
      },
      {
        path: 'valid.html',
        language: 'html',
        content: '<!doctype html><html><body>Ok</body></html>',
      },
      {
        path: 'src/Page.tsx',
        language: 'tsx',
        content: [
          "import React from 'react';",
          'export function Page() {',
          "  // const x = fetch('http://legacy.example/data');",
          '  /* <a href="https://ext.example" target="_blank">Noop</a> */',
          '  return <div>Ok</div>;',
          '}',
        ].join('\n'),
      },
    ];

    const linkResult = checkLinkGraph(files);
    expect(linkResult.findings).toEqual([]);
  });

  it('detects empty catch on security-critical try block even when try contains regex literal with brace /\\}/', () => {
    const code = [
      'export function verifyWithRegex(token: string, jwt: any) {',
      '  try {',
      '    const r = /\\}/;',
      "    return jwt.verify(token, process.env.JWT_KEY!, { algorithms: ['RS256'] });",
      '  } catch (_e) {}',
      '}',
    ].join('\n');

    const report = runAudit(
      [{ path: 'src/auth/regexTry.ts', language: 'ts', content: code }],
      ALL_RULES,
      'Regex Brace Empty Catch Regression',
    );
    expect(
      report.findings.some(
        (f) => f.unitName === 'enterprise-breach-controls' && /empty catch/i.test(f.title),
      ),
    ).toBe(true);
  });
});
