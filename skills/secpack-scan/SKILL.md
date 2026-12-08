---
name: secpack-scan
description: Run a security scan of a repo (or a passive web posture check of a URL) and give a prioritized deploy/redeploy verdict. Use when the user asks to security-scan code, check for committed secrets or vulnerable dependencies, or decide whether an app is safe to deploy or redeploy.
---

# secpack-scan

Wraps the bundled **secpack** CLI. The CLI does the deterministic detection
(secrets, dependency audit, EOL frameworks, passive web headers); your job is to
run it and turn its JSON into a short, prioritized verdict — the way a human
security reviewer would.

## When to use
- "Scan this repo / is it safe to deploy / should we redeploy this?"
- "Check for committed secrets / leaked keys / vulnerable dependencies."
- A passive posture check of a URL the user owns or is authorized to test.

## Authorization boundary (read first)
- Only scan systems the user **owns or is authorized to test**. If the target is a
  third-party URL and the user has not stated authorization, ask before scanning.
- v0.1 web checks are **passive only** (a single headers/TLS/cookie request). It does
  **not** run active/exploit scanning (Nuclei/Strix-style). If the user wants that,
  say it is not in this version.

## How to run
The CLI ships inside this plugin. Prefer the plugin root path:

```bash
node "${CLAUDE_PLUGIN_ROOT}/bin/secpack.js" scan <path> --json
# or a passive web check:
node "${CLAUDE_PLUGIN_ROOT}/bin/secpack.js" scan --url <https-url> --json
```

If `${CLAUDE_PLUGIN_ROOT}` is unavailable, locate `bin/secpack.js` within the plugin
install and run it with `node`. Requires Node ≥18 (and `git`/`curl` on PATH for the
git and web checks). Always pass `--json` so you parse structured data, not prose.

## Steps
1. Confirm the target (path or URL) and, for a URL, authorization.
2. Run the CLI with `--json`. It exits `0`=PASS, `1`=REVIEW, `2`=BLOCK; capture both
   the JSON and the exit code.
3. Parse the JSON: `verdict.decision`, `verdict.counts`, and the `findings[]` array
   (each has `severity`, `category`, `title`, `location`, `detail`, `remediation`).
4. Write the verdict for the user:
   - **Lead with the single most important blocker**, not a flat list. A committed
     private key or cert bundle outranks a pile of build-time dependency CVEs.
   - Add context the rules engine can't: e.g. a `.pfx` for an access-control system
     is more serious than a generic key; many npm criticals may be build-time only.
   - State the decision (BLOCK / REVIEW / PASS) and the minimum gate to proceed.
   - Group the rest by severity; don't pad.
5. Never print secret **values**. Reference findings by file path only.

## Output shape
A short narrative: one-line verdict → the top blocker and why → the minimum fix gate
→ a compact severity-grouped list → what was NOT covered (e.g. active scanning,
PHP deps if composer was absent). Keep it tight and honest.
