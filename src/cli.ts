#!/usr/bin/env node
import { readFileSync, realpathSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import { formatJson, formatSarif, formatText } from './format.js';
import { BUILTIN_RULES, type Confidence, type Rule } from './rules.js';
import { scanPaths, type AllowlistEntry } from './scan.js';

const USAGE = `Usage: secret-pattern-scanner [options] <path...>

Options:
  --format text|json|sarif   Output format (default text)
  --config <file>            JSON: { rules?: [{id, description, pattern, flags?, confidence}], allowlist?: [...], exclude?: [...] }
  --workspace <dir>          Scan boundary (default: current directory)
  --min-confidence <level>   high | medium | low (default low)
  --max-file-bytes <n>       Skip larger files (default 1048576)
  --follow-symlinks          Follow symlinks that resolve inside the workspace
  --no-builtins              Only use rules from --config

Exit codes: 0 no findings, 1 findings, 2 usage/config error.
`;

export interface CliIo {
  out(s: string): void;
  err(s: string): void;
}
const stdio: CliIo = { out: (s) => void process.stdout.write(s), err: (s) => void process.stderr.write(s) };

interface Config {
  rules?: { id: string; description: string; pattern: string; flags?: string; confidence: Confidence }[];
  allowlist?: AllowlistEntry[];
  exclude?: string[];
}

export function main(argv: string[], io: CliIo = stdio, now?: Date): number {
  try {
    const { values, positionals } = parseArgs({
      args: argv,
      allowPositionals: true,
      options: {
        format: { type: 'string', default: 'text' },
        config: { type: 'string' },
        workspace: { type: 'string' },
        'min-confidence': { type: 'string', default: 'low' },
        'max-file-bytes': { type: 'string' },
        'follow-symlinks': { type: 'boolean' },
        'no-builtins': { type: 'boolean' },
        help: { type: 'boolean', short: 'h' },
      },
    });
    if (values.help) return io.out(USAGE), 0;
    if (positionals.length === 0) return io.err(USAGE), 2;
    const format = values.format as string;
    if (!['text', 'json', 'sarif'].includes(format)) throw new Error('invalid --format');
    const minConfidence = values['min-confidence'] as Confidence;
    if (!['high', 'medium', 'low'].includes(minConfidence)) throw new Error('invalid --min-confidence');
    const config: Config = values.config ? JSON.parse(readFileSync(values.config, 'utf8')) : {};
    const rules: Rule[] = (config.rules ?? []).map((r) => {
      if (!r.id || !r.pattern || !['high', 'medium', 'low'].includes(r.confidence)) throw new Error(`invalid rule ${JSON.stringify(r.id)}`);
      return { id: r.id, description: r.description ?? r.id, pattern: new RegExp(r.pattern, r.flags ?? ''), confidence: r.confidence };
    });
    const result = scanPaths(positionals, {
      workspace: values.workspace,
      rules,
      builtins: !values['no-builtins'],
      allowlist: config.allowlist,
      exclude: config.exclude,
      minConfidence,
      maxFileBytes: values['max-file-bytes'] ? Number(values['max-file-bytes']) : undefined,
      symlinks: values['follow-symlinks'] ? 'follow-within' : 'skip',
      now,
    });
    const all = [...(values['no-builtins'] ? [] : BUILTIN_RULES), ...rules];
    io.out(format === 'json' ? formatJson(result) : format === 'sarif' ? formatSarif(result, all) : formatText(result));
    return result.findings.length > 0 ? 1 : 0;
  } catch (e) {
    io.err(`error: ${e instanceof Error ? e.message : String(e)}\n`);
    return 2;
  }
}

const isMain = process.argv[1] !== undefined && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href;
if (isMain) process.exitCode = main(process.argv.slice(2));
