# secpack — security check service pack (core, v0.1)

A deterministic security scanner for repos and web endpoints, with an **optional**
LLM verdict layer. Finds issues without an LLM and stays current on its own; the
LLM is a thin layer on top for narrative triage, not a dependency.

## Why this shape
- **Detection stays current without an LLM.** `npm audit` hits the live advisory DB;
  EOL facts can refresh from endoflife.date. You only bump tool versions periodically.
- **Deterministic & CI-friendly.** Same input → same findings, same exit code. No
  hallucination, no API cost.
- **LLM is optional.** `--explain` adds the trial-style prioritized verdict, either by
  calling an API you configure or by printing a prompt you paste into an agent.

## Scope (permissive licensing)
| Check | What it does | Updates via |
|---|---|---|
| Secrets (filename) | Git-tracked private keys, cert bundles, real `.env` files; exposure age | filename patterns |
| Secrets (content) | **gitleaks** — API keys, tokens, high-entropy strings in code & history | gitleaks rules |
| Dependencies (JS) | `npm audit` per Node project | live npm advisory DB |
| SAST | **Semgrep** — insecure code patterns (community rules) | Semgrep registry |
| Packages + IaC | **Trivy** — OS/package vulns (incl. `composer.lock`) + IaC misconfig (Dockerfile/compose/k8s/terraform) | Trivy DB |
| EOL / outdated | Laravel / PHP / Express / Node version age | bundled table + optional endoflife.date |
| Web (passive) | Security headers, TLS redirect, cookie flags for a URL | n/a |
| PQC readiness (passive) | Negotiated TLS 1.3 key-exchange group: PQC-hybrid vs classical (advisory) | openssl ≥ 3.5 |

Every tool degrades gracefully to an INFO notice when it is not on PATH. Trivy's JS
vuln scan overlaps `npm audit` by design (Trivy adds non-npm ecosystems like PHP);
Semgrep code snippets and secret values are never surfaced — findings carry rule id +
`file:line` only.

All code here is MIT and uses **no AGPL/commercial** components. gitleaks is **MIT** and
bundled in the Docker image; it degrades gracefully to a notice if not on PATH. (TruffleHog
is AGPL — deliberately excluded.) Secret **values are never printed** — gitleaks runs with
`--redact` and findings reference rule id + `file:line` only.

## Install & run
```bash
# Node (no deps to install)
node bin/secpack.js scan /path/to/repo
node bin/secpack.js scan --url https://example.com --json

# Docker (bundles node+git+curl)
docker build -t secpack .
docker run --rm -v "$PWD:/scan" secpack scan /scan
```

Exit codes: `0` PASS · `1` REVIEW · `2` BLOCK · `3` usage error — wire straight into CI.

## Optional LLM verdict
```bash
export SECPACK_LLM_URL=https://api.anthropic.com/v1/messages
export SECPACK_LLM_MODEL=<a current Claude model id>
export SECPACK_LLM_KEY=<your key>
node bin/secpack.js scan /path/to/repo --explain
```
No env set → `--explain` prints the prompt for you to paste into any agent (e.g. a
Claude Code plugin wrapper that reads secpack's JSON).

## As a Claude Code plugin
This repo is also a Claude Code plugin — the same core, with a skill + slash command on top.

```
.claude-plugin/plugin.json      # plugin manifest
skills/secpack-scan/SKILL.md     # runs the CLI with --json, narrates the verdict
commands/secpack.md              # /secpack <path|--url ...>
```

Install from a marketplace (rename `marketplace.example.json` → `.claude-plugin/marketplace.json` in a repo you host, or host this repo as one):
```bash
claude plugin marketplace add <git-url-of-this-repo>
claude plugin install secpack@secpack-marketplace
```
Then in an agent: `/secpack ./my-repo` — it runs `secpack ... --json` and writes the
prioritized verdict. The skill enforces the same authorization boundary (passive web
checks only; ask before scanning a third-party URL). No LLM is baked into the CLI; the
plugin *is* the LLM layer, reading the CLI's JSON.

## Roadmap
- v0.2: gitleaks (secrets) ✅ · Semgrep (SAST) ✅ · Trivy (packages + IaC) ✅ · CI workflow ✅
- v0.2.x: passive TLS **PQC-readiness** check ✅ (see `docs/v0.4-pqc-readiness-proposal.md`)
- v0.3: active scanning (Nuclei/Strix/PyRIT) behind a mandatory authorization gate — deferred (`docs/v0.3-active-scanning-proposal.md`).
- v0.4: fuller PQC crypto-inventory (CBOM-lite, crypto-EOL) — deferred.
- Claude Code plugin wrapper: a thin `SKILL.md` that runs `secpack ... --json` and narrates the verdict.

## Boundaries
Scan only systems you own or are authorized to test. v0.1 performs **passive**
web checks only; active/exploit scanning is intentionally not included yet.
