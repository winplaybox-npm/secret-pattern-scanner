import { createHash } from 'node:crypto';
import { lstatSync, readdirSync, readFileSync, realpathSync } from 'node:fs';
import { isAbsolute, join, relative, resolve, sep } from 'node:path';
import { BUILTIN_RULES, type Confidence, type Rule } from './rules.js';

export interface Finding {
  ruleId: string;
  description: string;
  confidence: Confidence;
  /** Workspace-relative path with forward slashes, or the input name for text scans. */
  file: string;
  line: number;
  column: number;
  /** sha256 of the matched value (first 16 hex chars) to correlate findings without revealing it. */
  fingerprint: string;
}

export interface AllowlistEntry {
  /** Match by fingerprint, path glob and/or rule. At least one of fingerprint/path is required. */
  fingerprint?: string;
  path?: string;
  ruleId?: string;
  reason: string;
  /** ISO date (YYYY-MM-DD). Expired entries no longer suppress and are reported. */
  expires?: string;
}

export interface Skipped {
  file: string;
  reason: 'binary' | 'too-large' | 'symlink' | 'outside-workspace' | 'max-depth' | 'excluded' | 'unreadable' | 'max-files';
}

export interface ScanOptions {
  /** Root that bounds all scanning. Default: process.cwd(). */
  workspace?: string;
  rules?: readonly Rule[];
  /** Include built-in rules in addition to `rules`. Default true. */
  builtins?: boolean;
  allowlist?: readonly AllowlistEntry[];
  maxFileBytes?: number;
  maxDepth?: number;
  maxFiles?: number;
  /** 'skip' (default) never follows symlinks; 'follow-within' follows only links resolving inside the workspace. */
  symlinks?: 'skip' | 'follow-within';
  /** Path globs to exclude (supports *, ** and ?). */
  exclude?: readonly string[];
  minConfidence?: Confidence;
  now?: Date;
}

export interface ScanResult {
  findings: Finding[];
  suppressed: { finding: Finding; entry: AllowlistEntry }[];
  expiredAllowlist: AllowlistEntry[];
  skipped: Skipped[];
  filesScanned: number;
}

const DEFAULT_EXCLUDE = ['**/node_modules/**', '**/.git/**', '**/*.min.js.map'];
const BINARY_EXT = /\.(png|jpe?g|gif|webp|ico|bmp|tiff?|pdf|zip|gz|tgz|bz2|xz|7z|rar|jar|war|class|exe|dll|so|dylib|o|a|wasm|woff2?|ttf|otf|eot|mp[34]|mov|avi|mkv|webm|wav|flac|ogg|sqlite|db|bin)$/i;
const RANK: Record<Confidence, number> = { high: 3, medium: 2, low: 1 };

export function globToRegExp(glob: string): RegExp {
  let re = '';
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i] as string;
    if (c === '*') {
      if (glob[i + 1] === '*') {
        i++;
        if (glob[i + 1] === '/') {
          i++;
          re += '(?:.*/)?';
        } else re += '.*';
      } else re += '[^/]*';
    } else if (c === '?') re += '[^/]';
    else re += c.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  }
  return new RegExp(`^${re}$`);
}

const fingerprint = (value: string) => createHash('sha256').update(value).digest('hex').slice(0, 16);

function isBinary(buf: Buffer): boolean {
  const n = Math.min(buf.length, 8000);
  for (let i = 0; i < n; i++) if (buf[i] === 0) return true;
  return false;
}

function lineStarts(text: string): number[] {
  const starts = [0];
  for (let i = 0; i < text.length; i++) if (text.charCodeAt(i) === 10) starts.push(i + 1);
  return starts;
}

function position(starts: number[], index: number) {
  let lo = 0;
  let hi = starts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if ((starts[mid] as number) <= index) lo = mid;
    else hi = mid - 1;
  }
  return { line: lo + 1, column: index - (starts[lo] as number) + 1 };
}

function activeRules(o: ScanOptions): Rule[] {
  const rules = [...(o.builtins === false ? [] : BUILTIN_RULES), ...(o.rules ?? [])];
  const min = RANK[o.minConfidence ?? 'low'];
  const ids = new Set<string>();
  for (const r of rules) {
    if (ids.has(r.id)) throw new Error(`duplicate rule id "${r.id}"`);
    ids.add(r.id);
    if (r.pattern.sticky) throw new Error(`rule "${r.id}" must not use the sticky flag`);
  }
  return rules.filter((r) => RANK[r.confidence] >= min);
}

/** Scan a single text. Never returns matched values. */
export function scanText(text: string, file: string, options: Pick<ScanOptions, 'rules' | 'builtins' | 'minConfidence'> = {}): Finding[] {
  const starts = lineStarts(text);
  const out: Finding[] = [];
  for (const rule of activeRules(options)) {
    const re = new RegExp(rule.pattern.source, rule.pattern.flags.includes('g') ? rule.pattern.flags : rule.pattern.flags + 'g');
    for (const m of text.matchAll(re)) {
      if (m[0].length === 0) continue;
      if (rule.check && !rule.check(m[0])) continue;
      out.push({ ruleId: rule.id, description: rule.description, confidence: rule.confidence, file, ...position(starts, m.index), fingerprint: fingerprint(m[0]) });
    }
  }
  return out.sort((a, b) => a.line - b.line || a.column - b.column || (a.ruleId < b.ruleId ? -1 : 1));
}

function allowedBy(f: Finding, entries: readonly AllowlistEntry[]): AllowlistEntry | undefined {
  return entries.find((e) => (e.fingerprint === undefined || e.fingerprint === f.fingerprint) && (e.ruleId === undefined || e.ruleId === f.ruleId) && (e.path === undefined || globToRegExp(e.path).test(f.file)));
}

/** Scan explicit files/directories inside the workspace. Reads only; never writes or uses the network. */
export function scanPaths(paths: readonly string[], options: ScanOptions = {}): ScanResult {
  const root = realpathSync(resolve(options.workspace ?? process.cwd()));
  const maxBytes = options.maxFileBytes ?? 1024 * 1024;
  const maxDepth = options.maxDepth ?? 32;
  const maxFiles = options.maxFiles ?? 100_000;
  const exclude = [...DEFAULT_EXCLUDE, ...(options.exclude ?? [])].map(globToRegExp);
  const today = (options.now ?? new Date()).toISOString().slice(0, 10);
  const allow = options.allowlist ?? [];
  for (const e of allow) {
    if (!e.reason?.trim()) throw new Error('every allowlist entry needs a reason');
    if (e.fingerprint === undefined && e.path === undefined) throw new Error('allowlist entry needs a fingerprint or path');
    if (e.expires !== undefined && !/^\d{4}-\d{2}-\d{2}$/.test(e.expires)) throw new Error(`invalid allowlist expiry "${e.expires}"`);
  }
  const live = allow.filter((e) => e.expires === undefined || e.expires >= today);
  const result: ScanResult = { findings: [], suppressed: [], expiredAllowlist: allow.filter((e) => !live.includes(e)), skipped: [], filesScanned: 0 };
  activeRules(options);
  const seen = new Set<string>();
  const rel = (abs: string) => relative(root, abs).split(sep).join('/') || '.';
  const inside = (abs: string) => abs === root || abs.startsWith(root + sep);

  const visit = (abs: string, depth: number) => {
    const r = rel(abs);
    if (!inside(abs)) return void result.skipped.push({ file: abs, reason: 'outside-workspace' });
    if (exclude.some((x) => x.test(r) || x.test(r + '/'))) return void result.skipped.push({ file: r, reason: 'excluded' });
    let st;
    try {
      st = lstatSync(abs);
      if (st.isSymbolicLink()) {
        if (options.symlinks !== 'follow-within') return void result.skipped.push({ file: r, reason: 'symlink' });
        const target = realpathSync(abs);
        if (!inside(target)) return void result.skipped.push({ file: r, reason: 'outside-workspace' });
        return visit(target, depth);
      }
    } catch {
      return void result.skipped.push({ file: r, reason: 'unreadable' });
    }
    const key = `${st.dev}:${st.ino}`;
    if (seen.has(key)) return;
    seen.add(key);
    if (st.isDirectory()) {
      if (depth >= maxDepth) return void result.skipped.push({ file: r, reason: 'max-depth' });
      for (const name of readdirSync(abs).sort()) visit(join(abs, name), depth + 1);
      return;
    }
    if (!st.isFile()) return;
    if (result.filesScanned >= maxFiles) return void result.skipped.push({ file: r, reason: 'max-files' });
    if (st.size > maxBytes) return void result.skipped.push({ file: r, reason: 'too-large' });
    if (BINARY_EXT.test(abs)) return void result.skipped.push({ file: r, reason: 'binary' });
    let buf: Buffer;
    try {
      buf = readFileSync(abs);
    } catch {
      return void result.skipped.push({ file: r, reason: 'unreadable' });
    }
    if (isBinary(buf)) return void result.skipped.push({ file: r, reason: 'binary' });
    result.filesScanned++;
    for (const f of scanText(buf.toString('utf8'), r, options)) {
      const entry = allowedBy(f, live);
      if (entry) result.suppressed.push({ finding: f, entry });
      else result.findings.push(f);
    }
  };

  for (const p of paths) {
    const abs = isAbsolute(p) ? resolve(p) : resolve(root, p);
    let real: string;
    try {
      real = inside(abs) && lstatSync(abs).isSymbolicLink() ? abs : realpathSync(abs);
    } catch {
      result.skipped.push({ file: p, reason: 'unreadable' });
      continue;
    }
    visit(real, 0);
  }
  return result;
}
