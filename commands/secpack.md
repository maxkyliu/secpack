---
description: Security-scan a repo path or URL and give a deploy/redeploy verdict
argument-hint: <path-to-repo | --url https://...>
allowed-tools: Bash, Read
---

Run a security scan with the bundled secpack CLI and report a prioritized verdict.

Target: `$ARGUMENTS` (default to the current directory if empty).

Do this:
1. If the target is a URL the user has not clearly stated they own or may test, ask
   for authorization before running anything. v0.1 web checks are passive only.
2. Run the bundled CLI with JSON output:
   - Repo:  `node "${CLAUDE_PLUGIN_ROOT}/bin/secpack.js" scan $ARGUMENTS --json`
   - URL:   `node "${CLAUDE_PLUGIN_ROOT}/bin/secpack.js" scan --url <url> --json`
   Capture the exit code (0=PASS, 1=REVIEW, 2=BLOCK).
3. Parse the JSON and follow the `secpack-scan` skill: lead with the single most
   important blocker, add context the rules can't infer, state the decision and the
   minimum gate to proceed, then a compact severity-grouped list. Never print secret
   values — reference findings by path only.
