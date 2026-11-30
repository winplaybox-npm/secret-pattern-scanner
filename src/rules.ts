export type Confidence = 'high' | 'medium' | 'low';

export interface Rule {
  id: string;
  description: string;
  /** Must not use the sticky flag; `g` is added automatically. */
  pattern: RegExp;
  confidence: Confidence;
  /** Optional extra check on the matched text (e.g. entropy) to reduce false positives. */
  check?: (match: string) => boolean;
}

/** Shannon entropy in bits per character. */
export function entropy(s: string): number {
  if (!s) return 0;
  const counts = new Map<string, number>();
  for (const c of s) counts.set(c, (counts.get(c) ?? 0) + 1);
  let h = 0;
  for (const n of counts.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

const PLACEHOLDER = /(x{6,}|\*{4,}|example|dummy|placeholder|changeme|your[_-]?(api[_-]?)?key|<[^>]+>|\$\{[^}]+\}|\{\{[^}]+\}\})/i;

/** Conservative built-in rules: well-known, prefixed token formats plus a guarded generic assignment rule. */
export const BUILTIN_RULES: readonly Rule[] = [
  { id: 'aws-access-key-id', description: 'AWS access key ID', pattern: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/, confidence: 'high', check: (m) => !/EXAMPLE$/.test(m) },
  { id: 'github-token', description: 'GitHub token', pattern: /\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b/, confidence: 'high' },
  { id: 'gitlab-token', description: 'GitLab personal access token', pattern: /\bglpat-[A-Za-z0-9_-]{20,}\b/, confidence: 'high' },
  { id: 'slack-token', description: 'Slack token', pattern: /\bxox[abposr]-[A-Za-z0-9-]{10,}\b/, confidence: 'high' },
  { id: 'slack-webhook', description: 'Slack incoming webhook URL', pattern: /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]{20,}/, confidence: 'high' },
  { id: 'stripe-secret-key', description: 'Stripe secret or restricted key', pattern: /\b[sr]k_live_[A-Za-z0-9]{20,}\b/, confidence: 'high' },
  { id: 'google-api-key', description: 'Google API key', pattern: /\bAIza[0-9A-Za-z_-]{35}\b/, confidence: 'high' },
  { id: 'npm-token', description: 'npm access token', pattern: /\bnpm_[A-Za-z0-9]{36}\b/, confidence: 'high' },
  { id: 'openai-api-key', description: 'OpenAI API key', pattern: /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,}\b/, confidence: 'high' },
  { id: 'anthropic-api-key', description: 'Anthropic API key', pattern: /\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,}\b/, confidence: 'high' },
  { id: 'private-key', description: 'PEM private key block', pattern: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----[\s\S]{20,}?-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----/, confidence: 'high' },
  { id: 'jwt', description: 'JSON Web Token', pattern: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/, confidence: 'medium' },
  { id: 'url-credentials', description: 'Credentials embedded in a URL', pattern: /\b[a-z][a-z0-9+.-]{1,20}:\/\/[^\s:/@"'<>]{1,64}:[^\s:/@"'<>]{3,128}@[^\s/"'<>]+/i, confidence: 'medium', check: (m) => !PLACEHOLDER.test(m) && !/:\/\/[^:]*:(password|pass|secret)@/i.test(m) },
  {
    id: 'generic-secret-assignment',
    description: 'High-entropy value assigned to a secret-like name',
    pattern: /(?:password|passwd|secret|api[_-]?key|access[_-]?key|auth[_-]?token|client[_-]?secret|private[_-]?key)["']?\s*[:=]\s*["']([^"'\s]{12,200})["']/i,
    confidence: 'low',
    check: (m) => {
      const v = /["']([^"'\s]{12,200})["']\s*$/.exec(m)?.[1] ?? '';
      return !PLACEHOLDER.test(v) && entropy(v) >= 3.5;
    },
  },
];
