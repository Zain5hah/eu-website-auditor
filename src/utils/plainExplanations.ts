import type { AuditFinding } from '../types/audit';

export type PlainExplanationInput = Pick<
  AuditFinding,
  'ruleId' | 'title' | 'severity' | 'unitName'
>;

export function getPlainExplanation(finding: PlainExplanationInput): string {
  const ruleId = (finding.ruleId ?? '').trim();
  const title = (finding.title ?? '').toLowerCase();

  switch (ruleId) {
    case 'single-admin-rbac':
      return 'Anyone could trick your site into giving them admin powers, letting strangers take over your dashboard.';

    case 'customer-identity-collision':
      return "Two different customers with a similar name or address could accidentally see each other's private accounts.";

    case 'client-price-tampering':
      return 'A shopper can edit the price or quantity in their browser and buy items for pennies or nothing.';

    case 'payment-webhook-idempotency':
      return "Someone could fake a 'payment succeeded' message or trigger the same order twice without paying.";

    case 'exposed-secrets':
      return 'A private password or API key is sitting openly in your code where anyone can copy and abuse it.';

    case 'pii-leakage':
      return 'Personal user details like emails or bank numbers are being printed or exposed where unauthorized people might see them.';

    case 'injection-idor-ssrf': {
      if (title.includes('sql injection') || title.includes('sqli')) {
        return 'Attackers can sneak commands into your database input to steal or wipe your entire user list.';
      }
      if (title.includes('ssrf') || title.includes('request forgery')) {
        return 'Your server fetches whatever web link a user sends, letting attackers peek into your private internal network.';
      }
      if (title.includes('command injection') || title.includes('shell execution')) {
        return 'Attackers can pass extra commands into a system shell call and take control of your server.';
      }
      if (
        title.includes('cross-site scripting') ||
        title.includes('xss') ||
        title.includes('unescaped html')
      ) {
        return "Unsafe HTML lets attackers run sneaky scripts inside your visitors' browsers and hijack their sessions.";
      }
      if (
        title.includes('idor') ||
        title.includes('ownership') ||
        title.includes('direct object')
      ) {
        return "Any logged-in user can change an ID in the web address to snoop on someone else's private orders or data.";
      }
      if (
        title.includes('path traversal') ||
        title.includes('directory traversal') ||
        title.includes('filesystem operation')
      ) {
        return "Someone can type ../ into a file path to read secret server files they aren't supposed to see.";
      }
      if (title.includes('open redirect') || title.includes('redirect')) {
        return 'A sneaky link can bounce visitors off your trusted website onto a lookalike phishing scam page.';
      }
      return "Untrusted user input goes straight into your app without checks, letting attackers read or alter data they shouldn't.";
    }

    case 'cors-csp-headers': {
      if (
        title.includes('wildcard') ||
        title.includes('origin reflection') ||
        title.includes('cors') ||
        title.includes('access-control-allow-origin')
      ) {
        return "Your server lets any random website on the internet read private responses from your users' browsers.";
      }
      if (
        title.includes('content-security-policy') ||
        title.includes('csp') ||
        title.includes('frame-ancestors') ||
        title.includes('x-frame-options') ||
        title.includes('clickjacking')
      ) {
        return 'Your page lacks strong browser rules, making it easier for attackers to inject scripts or trap clicks inside hidden frames.';
      }
      return "Weak browser security headers make it easier for outside sites or scripts to tamper with your visitors' data.";
    }

    case 'missing-rate-limit':
      return "There's no speed limit on this sensitive route, so bots can hammer it thousands of times to guess passwords.";

    case 'auth-session-security':
      return "Login tokens or encrypted connections aren't checked strictly enough, making it easier for attackers to impersonate users.";

    case 'enterprise-breach-controls': {
      if (
        title.includes('eval') ||
        title.includes('yaml') ||
        title.includes('dynamic code')
      ) {
        return 'Running raw text as code lets attackers execute their own commands directly on your server.';
      }
      if (title.includes('stack trace') || title.includes('err.stack')) {
        return 'Detailed crash messages leak internal file paths and clues that help hackers plan an attack.';
      }
      if (title.includes('http get') || title.includes('state-changing')) {
        return 'Important actions like deleting or refunding can be triggered by a simple link or image tag without a real form submit.';
      }
      if (
        title.includes('prototype pollution') ||
        title.includes('dynamic property merge')
      ) {
        return 'Copying untrusted object keys lets attackers tamper with core JavaScript defaults and bypass security checks.';
      }
      if (title.includes('empty catch') || title.includes('swallows')) {
        return 'Errors in a critical security check are being silently ignored instead of blocking the request.';
      }
      return 'Dangerous functions or exposed error details can give attackers a blueprint or direct way to run code on your server.';
    }

    case 'LINK-001':
      return "This link points to a page or file that doesn't exist, sending visitors to a broken dead end.";

    case 'LINK-002':
      return 'Your page loads active scripts or sends data over unencrypted HTTP, so attackers on public Wi-Fi could intercept or alter it.';

    case 'LINK-003':
      return 'An external link opens a new tab without safety protection, letting that outside site secretly redirect your original tab.';

    case 'LINK-004':
      return 'Your site loads an image or asset over insecure HTTP instead of HTTPS, weakening visitor privacy.';

    case 'LINK-005':
      return 'This link runs raw JavaScript code instead of going to a real page, which attackers can abuse to hijack browsers.';

    case 'PKG-001':
      return 'This package name looks like a common typo of a popular library — a classic trick hackers use to sneak malware into installs.';

    case 'PKG-002':
      return 'This dependency looks made-up or suspicious (often invented by AI), which attackers can hijack to run malicious code.';

    case 'PKG-003':
      return "This package version isn't locked down, so future updates could unexpectedly pull in broken or compromised code.";

    case 'PKG-004':
      return "Your code imports a package that isn't listed in package.json, which can cause surprise or untrusted code to load.";

    case 'PKG-005':
      return 'This package uses an unsafe download link or runs risky shell commands automatically during install.';

    default:
      return "This part of your site has a security gap that could let attackers misuse features or access data they shouldn't.";
  }
}
