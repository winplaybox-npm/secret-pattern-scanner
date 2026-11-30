import type { ScanResult } from './scan.js';
import { BUILTIN_RULES, type Rule } from './rules.js';

export function formatText(r: ScanResult): string {
  const lines = r.findings.map((f) => `${f.file}:${f.line}:${f.column}  ${f.ruleId} (${f.confidence})  ${f.description}  [fp:${f.fingerprint}]`);
  for (const e of r.expiredAllowlist) lines.push(`warning: allowlist entry expired on ${e.expires}: ${e.reason}`);
  lines.push(`${r.findings.length} finding(s), ${r.suppressed.length} suppressed, ${r.filesScanned} file(s) scanned, ${r.skipped.length} skipped`);
  if (r.findings.length) lines.push('If a real credential was exposed, rotate it now: removing it from the file does not remove it from git history or caches.');
  return lines.join('\n') + '\n';
}

export function formatJson(r: ScanResult): string {
  return JSON.stringify({ version: 1, ...r }, null, 2) + '\n';
}

/** SARIF 2.1.0 for GitHub code scanning. Contains no matched values. */
export function formatSarif(r: ScanResult, rules: readonly Rule[] = BUILTIN_RULES, version = '0.1.0'): string {
  const ids = [...new Set([...rules.map((x) => x.id), ...r.findings.map((f) => f.ruleId)])];
  const byId = new Map(rules.map((x) => [x.id, x]));
  const level = { high: 'error', medium: 'warning', low: 'note' } as const;
  return (
    JSON.stringify(
      {
        $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
        version: '2.1.0',
        runs: [
          {
            tool: {
              driver: {
                name: 'secret-pattern-scanner',
                version,
                informationUri: 'https://github.com/winplaybox-npm/secret-pattern-scanner',
                rules: ids.map((id) => ({ id, shortDescription: { text: byId.get(id)?.description ?? id }, help: { text: 'Remove the secret from the file and rotate the credential.' } })),
              },
            },
            results: r.findings.map((f) => ({
              ruleId: f.ruleId,
              ruleIndex: ids.indexOf(f.ruleId),
              level: level[f.confidence],
              message: { text: `${f.description} detected (value redacted).` },
              locations: [{ physicalLocation: { artifactLocation: { uri: f.file }, region: { startLine: f.line, startColumn: f.column } } }],
              partialFingerprints: { secretFingerprint: f.fingerprint },
            })),
          },
        ],
      },
      null,
      2,
    ) + '\n'
  );
}
