# secret-pattern-scanner

[![CI](https://github.com/winplaybox-npm/secret-pattern-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/winplaybox-npm/secret-pattern-scanner/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/secret-pattern-scanner.svg)](https://www.npmjs.com/package/secret-pattern-scanner)

Local, offline scanner for likely secrets in source files and build artifacts. It reports the file, line, rule and confidence, but **never prints the matched value**. Output formats are text, JSON and SARIF. It has no runtime dependencies and never accesses the network.

## CLI

```sh
npx secret-pattern-scanner src dist .env.example
npx secret-pattern-scanner --format sarif --min-confidence medium . > secrets.sarif
npx secret-pattern-scanner --config .secret-scan.json --follow-symlinks .
```

| Exit code | Meaning |
| --- | --- |
| 0 | no findings |
| 1 | at least one unsuppressed finding |
| 2 | usage or configuration error |

Text output:

```
src/config.ts:12:15  aws-access-key-id (high)  AWS access key ID  [fp:5e0c8d1b2a9f4c11]
1 finding(s), 0 suppressed, 48 file(s) scanned, 3 skipped
```

`fp` is the first 16 hex characters of the SHA-256 of the match. Use it to allowlist one specific value without writing the value down.

## Configuration

```json
{
  "rules": [
    { "id": "acme-key", "description": "ACME API key", "pattern": "acme_[a-z0-9]{32}", "flags": "i", "confidence": "high" }
  ],
  "allowlist": [
    { "path": "test/fixtures/**", "reason": "synthetic fixtures", "expires": "2026-12-31" },
    { "fingerprint": "5e0c8d1b2a9f4c11", "ruleId": "aws-access-key-id", "reason": "revoked key in docs", "expires": "2026-06-30" }
  ],
  "exclude": ["dist/**/*.map"]
}
```

- Every allowlist entry needs a `reason`. An entry with `expires` stops suppressing after that date, and the scanner warns about it.
- `node_modules/**` and `.git/**` are always excluded.

## Boundaries and limits

- Only the paths you pass are scanned. Every path must resolve inside `--workspace`, which defaults to the current directory; anything outside it is skipped as `outside-workspace`.
- Symlinks are skipped by default. With `--follow-symlinks`, a link is followed only if its target is inside the workspace, and each file is scanned once.
- Binary files are skipped, detected by extension or by NUL bytes. Files over `--max-file-bytes` are skipped too (default 1 MiB). The default depth limit is 32 and the default file limit is 100k.
- The scan is read-only: it never modifies, uploads or sends scanned content.

## Built-in rules

Prefixed token formats with high confidence: AWS access key IDs, GitHub, GitLab, Slack (tokens and webhooks), Stripe live keys, Google API keys, npm, OpenAI, Anthropic and PEM private keys. Medium confidence: JWTs and credentials in URLs. Low confidence: high-entropy values assigned to names like `password`, `secret` or `api_key`. Obvious placeholders (`changeme`, `${VAR}`, `<token>`, `xxxxxx`, AWS `EXAMPLE` keys) are ignored.

## CI (GitHub code scanning)

```yaml
name: secret-scan
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with: { node-version: 22 }
      - run: npx secret-pattern-scanner --format sarif . > secrets.sarif || test $? -eq 1
      - uses: github/codeql-action/upload-sarif@v3
        with: { sarif_file: secrets.sarif }
      - run: npx secret-pattern-scanner .
```

## API

```ts
import { scanPaths, scanText, formatSarif } from 'secret-pattern-scanner';
const result = scanPaths(['src'], { workspace: process.cwd(), minConfidence: 'medium' });
```

## False positives and negatives

Pattern matching is heuristic:

- Test fixtures, documentation and random-looking IDs can be flagged. Allowlist them with a reason and an expiry.
- Secrets in unknown formats, split across lines or strings, encoded, encrypted or inside binaries/archives are **not** detected. A clean scan does not prove that no secrets exist.
- Only the working tree is scanned, not git history.

**If a real credential was exposed, rotate or revoke it immediately.** Deleting it from the file does not remove it from git history, forks, caches or build logs.

## License

MIT
