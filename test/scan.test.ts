import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { entropy, formatJson, formatSarif, formatText, globToRegExp, scanPaths, scanText } from '../src/index.js';
import { main } from '../src/cli.js';

// Fixture secrets are assembled at runtime so this repository never contains a literal token.
const j = (...p: string[]) => p.join('');
const FAKE = {
  aws: j('AKIA', 'Q3EGZ7XN4PLM2KTR'),
  github: j('ghp', '_', 'aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5'),
  stripe: j('sk', '_live_', '4eC39HqLyjWDarjtT1zdp7dc'),
  slackHook: j('https://hooks.slack.com/services/', 'T0AAAAAAA/B0BBBBBBB/', 'Xk29dLq83nVzP0aQw7RtYb4m'),
  generic: j('Zr8#qL2!vN5x', 'Tm9@pW4e'),
  pem: j('-----BEGIN RSA ', 'PRIVATE KEY-----\nMIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gunVTLw\n7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u+qKhbwKfBstIs+bMY2Zkp18gnTxKLxoS2tFczGkPLPgizskuemMghRniWaoLcyehkd3qqGElvW/VDL5AaWTg0nLVkjRo9z+40RQzuVaE8AkAFmxZzow3x+VJYKdjykkJ0iT9wCS0DRTXu269V264Vf/3jvredZiKRkgwlL9xNAwxXFg0x/XFw005UWVRIkdgcKWTjpBP2dPwVZ4WWC+9aGVd+Gyn1o0CLelf4rEjGoXbAAEgAqeGUxrcIlbjXfbcmw\n-----END RSA ', 'PRIVATE KEY-----'),
};

const dirs: string[] = [];
afterEach(() => dirs.splice(0).forEach((d) => rmSync(d, { recursive: true, force: true })));
function workspace(files: Record<string, string | Buffer>) {
  const root = mkdtempSync(join(tmpdir(), 'sps-'));
  dirs.push(root);
  for (const [name, content] of Object.entries(files)) {
    mkdirSync(join(root, name, '..'), { recursive: true });
    writeFileSync(join(root, name), content);
  }
  return root;
}

describe('rules', () => {
  it('detects true positives with line/column', () => {
    const text = `const a = 1;\nconst key = "${FAKE.aws}";\ntoken: ${FAKE.github}\n${FAKE.stripe}\nhook=${FAKE.slackHook}\npassword = "${FAKE.generic}"\n`;
    const f = scanText(text, 'x.ts');
    expect(f.map((x) => [x.ruleId, x.line, x.column])).toEqual([
      ['aws-access-key-id', 2, 14],
      ['github-token', 3, 8],
      ['stripe-secret-key', 4, 1],
      ['slack-webhook', 5, 6],
      ['generic-secret-assignment', 6, 1],
    ]);
  });

  it('detects multiline private keys', () => {
    const f = scanText(`x\n${FAKE.pem}\n`, 'k.pem');
    expect(f).toHaveLength(1);
    expect(f[0]).toMatchObject({ ruleId: 'private-key', line: 2, confidence: 'high' });
  });

  it('ignores common false positives', () => {
    const text = [
      'AKIAIOSFODNN7EXAMPLE',
      'password = "changeme-changeme"',
      'api_key = "${API_KEY_FROM_ENV_VAR}"',
      'secret: "aaaaaaaaaaaaaaaa"',
      'url = "postgres://user:password@localhost/db"',
      'const ghp = "ghp_short"',
      'sha = "3f786850e387550fdab836ed7e6dc881de23001b"',
    ].join('\n');
    expect(scanText(text, 'x')).toEqual([]);
  });

  it('entropy and minConfidence filtering', () => {
    expect(entropy('aaaa')).toBe(0);
    expect(entropy('abcd')).toBe(2);
    expect(scanText(`password = "${FAKE.generic}"`, 'x', { minConfidence: 'medium' })).toEqual([]);
  });

  it('supports custom rules and validates them', () => {
    const rules = [{ id: 'acme', description: 'ACME key', pattern: /acme_[a-z0-9]{10}/, confidence: 'high' as const }];
    expect(scanText('k=acme_0123456789', 'f', { rules, builtins: false })[0]).toMatchObject({ ruleId: 'acme', column: 3 });
    expect(() => scanText('', 'f', { rules: [...rules, ...rules] })).toThrow(/duplicate/);
    expect(() => scanText('', 'f', { rules: [{ ...rules[0]!, pattern: /a/y }] })).toThrow(/sticky/);
  });

  it('globs', () => {
    expect(globToRegExp('**/fixtures/**').test('a/fixtures/b/c.txt')).toBe(true);
    expect(globToRegExp('**/fixtures/**').test('fixtures/c.txt')).toBe(true);
    expect(globToRegExp('src/*.ts').test('src/a/b.ts')).toBe(false);
  });
});

describe('scanPaths', () => {
  it('skips binary, oversized, excluded and node_modules files', () => {
    const root = workspace({
      'src/a.ts': `k = "${FAKE.aws}"`,
      'img.png': `${FAKE.aws}`,
      'blob.dat': Buffer.concat([Buffer.from(FAKE.aws), Buffer.from([0, 1, 2])]),
      'big.txt': 'x'.repeat(2000) + FAKE.aws,
      'node_modules/p/i.js': FAKE.aws,
      'vendor/v.js': FAKE.aws,
    });
    const r = scanPaths(['.'], { workspace: root, maxFileBytes: 1000, exclude: ['vendor/**'] });
    expect(r.findings.map((f) => f.file)).toEqual(['src/a.ts']);
    expect(r.skipped.map((s) => `${s.file}:${s.reason}`).sort()).toEqual(['big.txt:too-large', 'blob.dat:binary', 'img.png:binary', 'node_modules:excluded', 'vendor:excluded']);
  });

  it('respects workspace boundaries and symlink policy', () => {
    const outside = workspace({ 'leak.txt': FAKE.aws });
    const root = workspace({ 'in.txt': FAKE.github, 'sub/x.txt': 'clean' });
    symlinkSync(join(outside, 'leak.txt'), join(root, 'out-link.txt'));
    symlinkSync(join(root, 'in.txt'), join(root, 'in-link.txt'));
    const skip = scanPaths(['.'], { workspace: root });
    expect(skip.findings.map((f) => f.file)).toEqual(['in.txt']);
    expect(skip.skipped).toContainEqual({ file: 'out-link.txt', reason: 'symlink' });
    const follow = scanPaths(['.'], { workspace: root, symlinks: 'follow-within' });
    expect(follow.findings.map((f) => f.file)).toEqual(['in.txt']); // same inode deduplicated
    expect(follow.skipped).toContainEqual({ file: 'out-link.txt', reason: 'outside-workspace' });
    const explicit = scanPaths([join(outside, 'leak.txt'), '../'], { workspace: root });
    expect(explicit.findings).toEqual([]);
    expect(explicit.skipped.every((s) => s.reason === 'outside-workspace')).toBe(true);
  });

  it('enforces max depth', () => {
    const root = workspace({ 'a/b/c/d.txt': FAKE.aws });
    const r = scanPaths(['.'], { workspace: root, maxDepth: 2 });
    expect(r.findings).toEqual([]);
    expect(r.skipped).toEqual([{ file: 'a/b', reason: 'max-depth' }]);
  });

  it('allowlist suppresses with reason and stops after expiry', () => {
    const root = workspace({ 'test/fixture.txt': FAKE.aws, 'src/x.ts': FAKE.aws });
    const fp = scanPaths(['.'], { workspace: root }).findings[0]!.fingerprint;
    const allowlist = [{ path: 'test/**', reason: 'test fixture', expires: '2030-01-01' }];
    const r = scanPaths(['.'], { workspace: root, allowlist, now: new Date('2029-12-31') });
    expect(r.findings.map((f) => f.file)).toEqual(['src/x.ts']);
    expect(r.suppressed[0]).toMatchObject({ finding: { file: 'test/fixture.txt' }, entry: { reason: 'test fixture' } });
    const expired = scanPaths(['.'], { workspace: root, allowlist, now: new Date('2030-01-02') });
    expect(expired.findings).toHaveLength(2);
    expect(expired.expiredAllowlist).toEqual(allowlist);
    expect(scanPaths(['.'], { workspace: root, allowlist: [{ fingerprint: fp, reason: 'rotated already' }] }).findings).toEqual([]);
    expect(() => scanPaths(['.'], { workspace: root, allowlist: [{ path: 'x', reason: '' }] })).toThrow(/reason/);
    expect(() => scanPaths(['.'], { workspace: root, allowlist: [{ reason: 'r' }] })).toThrow(/fingerprint or path/);
  });
});

describe('output formats never contain secret values', () => {
  const root = () => workspace({ 'a.env': `AWS=${FAKE.aws}\nGH=${FAKE.github}\nPASSWORD="${FAKE.generic}"\n${FAKE.pem}\n` });
  it.each(['text', 'json', 'sarif'])('%s', (format) => {
    const r = scanPaths(['.'], { workspace: root() });
    expect(r.findings).toHaveLength(4);
    const out = format === 'text' ? formatText(r) : format === 'json' ? formatJson(r) : formatSarif(r);
    for (const v of [FAKE.aws, FAKE.github, FAKE.generic, 'MIIEowIBAAKCAQEA', FAKE.github.slice(4, 20)]) expect(out).not.toContain(v);
    if (format === 'sarif') {
      const s = JSON.parse(out);
      expect(s.version).toBe('2.1.0');
      expect(s.runs[0].results[0].locations[0].physicalLocation).toEqual({ artifactLocation: { uri: 'a.env' }, region: { startLine: 1, startColumn: 5 } });
    }
  });
});

describe('cli', () => {
  const capture = () => {
    const b = { out: '', err: '' };
    return { b, io: { out: (s: string) => void (b.out += s), err: (s: string) => void (b.err += s) } };
  };
  it('exit codes 0/1/2', () => {
    const clean = workspace({ 'a.txt': 'hello' });
    const dirty = workspace({ 'a.txt': FAKE.aws, 'cfg.json': JSON.stringify({ allowlist: [{ path: 'a.txt', reason: 'fixture' }] }) });
    expect(main(['--workspace', clean, '.'], capture().io)).toBe(0);
    const c = capture();
    expect(main(['--workspace', dirty, '--format', 'json', '.'], c.io)).toBe(1);
    expect(c.b.out).not.toContain(FAKE.aws);
    expect(main(['--workspace', dirty, '--config', join(dirty, 'cfg.json'), 'a.txt'], capture().io)).toBe(0);
    expect(main([], capture().io)).toBe(2);
    expect(main(['--format', 'xml', '.'], capture().io)).toBe(2);
  });
});
