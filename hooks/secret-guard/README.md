# secret-guard

An aggressive Claude Code hook that prevents secrets (tokens, API keys, passwords) from leaking into the chat transcript and into Anthropic's training/eval pipelines.

The hook fires on `PreToolUse`, `PostToolUse`, and `Stop`, and **blocks** any tool call whose stdin/stdout/argv would expose a secret-shaped value.

## Why this exists

Claude Code transcripts are stored locally as JSONL **and** sent to Anthropic. Once a secret value lands in either, it's effectively unrecoverable — you have to rotate.

LLMs are also enthusiastic helpers: they'll happily `cat .env`, run `env`, do `set -x`, or echo a token to "verify" it. By the time you notice, it's logged in three places.

This hook makes that class of mistake structurally impossible. It treats every Bash command, every file read, every tool input as untrusted — if the content looks like a secret, the call is blocked **before** the model gets to see the result.

## What it catches

Two layers:

### 1. High-confidence regex patterns

About 25 patterns, each tuned so that a match is overwhelmingly likely to be a real secret rather than a false positive. Examples (shapes shown with obvious placeholders, not realistic values):

- AWS access keys (`AKIA...`, `ASIA...`)
- GitHub PATs (`ghp_...`, `ghs_...`, `ghu_...`, `gho_...`, `ghr_...`)
- GitLab PATs (`glpat-...`)
- Slack tokens (`xoxb-...`, `xoxp-...`, `xoxa-...`, `xoxr-...`)
- Stripe keys (`sk_live_...`, `rk_live_...`)
- JWTs (three base64url segments separated by dots)
- InfluxDB v2 tokens (88-char base64url)
- Bearer tokens in `Authorization:` headers
- SSH private keys (`-----BEGIN ... PRIVATE KEY-----`)
- PGP private keys
- Google API keys (`AIza...`)
- Google OAuth client secrets (`GOCSPX-...`)
- npm tokens (`npm_...`)
- PyPI tokens (`pypi-...`)
- Sentry DSNs
- Discord bot tokens
- ...and a contextual `KeyValue` matcher: keywords like `password`, `api_key`, `secret`, `token` followed by a long opaque value.

### 2. Structural blocks (regardless of content)

Some tool calls leak secrets even if the call itself looks innocent. These are blocked at the command/argv level:

- `set -x`, `bash -x`, `sh -x` — shell tracing dumps every variable expansion
- `env`, `printenv`, `export -p` — bare environment dumps
- `docker inspect`, `docker exec ... env` — container env dumps
- `curl -v`, `curl --trace*`, `wget --debug` — verbose HTTP traces leak `Authorization:` headers
- `ps aux`, `ps -ef`, `ps e` — process listings can include passwords in argv
- `/proc/*/environ` reads
- `cat`/`head`/`tail`/`less`/`more` of `.env`-shaped paths
- `$(<file)` and other alt-readers of secret-shaped paths
- Bare `sops -d` (must always pipe to a downstream extractor)
- Literal secret values appearing in argv of any command

The structural rules are deliberately broad. False positives are the cost of admission — the workaround is on the human side (rename the file, rephrase the command, use a different tool).

### 3. Placeholder allowlist

The hook recognises common placeholder shapes and won't flag them:

- `xxxxxxxxxxxxxxxx`, `XXXXXXXXXX`
- `<token>`, `<your_token_here>`, `<TOKEN_FROM_SECRETS_FILE>`
- `your_token_here`, `REPLACE_ME`, `CHANGEME`
- `example`, `dummy`, `placeholder`, `redacted`
- `aaaa...`, `0000...`, repeated-character runs

If you're writing example config or documentation, use one of these shapes and the hook will let it through.

## Install

1. Copy `secret-guard.py` into your Claude Code hooks directory:

   ```bash
   mkdir -p ~/.claude/hooks
   cp secret-guard.py ~/.claude/hooks/
   chmod +x ~/.claude/hooks/secret-guard.py
   ```

2. Wire it into `~/.claude/settings.json` — see `settings.example.json` in this directory for a complete example. The minimum is:

   ```json
   {
     "hooks": {
       "PreToolUse": [
         {
           "matcher": "Bash",
           "hooks": [
             { "type": "command", "command": "~/.claude/hooks/secret-guard.py" }
           ]
         }
       ]
     }
   }
   ```

   For full coverage, also wire `PostToolUse` (matcher `Bash|Read|Grep`) and `Stop`. The example file shows the recommended setup.

3. Restart Claude Code (the hooks are loaded at startup).

## Test

```bash
python3 tests/test_secret_guard.py
```

The test suite exercises both happy-path placeholders and adversarial leak attempts.

## When it fires

When the hook blocks a call, Claude Code will see a message like:

```
SECRET-GUARD PreToolUse (Bash): the command you're about to run
contains a literal secret value (AwsAccessKey). The model is not
allowed to see the result. If you intended to write a placeholder
/example, replace the realistic-shaped value with something
obviously fake (xxxxxxxxxxxxxxxx).
```

Claude will see the block message, but **not** the secret content. The conversation continues; the model just has to pick a different approach.

## Tuning

The hook is intentionally aggressive — false positives are easier to work around than false negatives. If a specific pattern is causing too much friction in your workflow, edit `secret-guard.py` directly:

- Add allowlisted placeholder shapes to the `PLACEHOLDER_PATTERNS` list.
- Comment out a regex rule whose context doesn't apply to you.
- Tighten/loosen the contextual `KeyValue` matcher's keyword list.

Don't soften rules without thinking it through. The author got burned by an InfluxDB operator token leaked via `set -x` once; the rule that catches it is broad on purpose.

## Caveats

- The hook only sees what Claude Code passes to it. If you bypass Claude Code entirely (e.g., paste a secret directly into the chat), it can't help you.
- It is **not** a replacement for `git-secrets`, pre-commit scanners, or a real secrets manager. It's a guard rail for the LLM-in-the-loop, nothing more.
- Performance: the hook runs synchronously on every tool call. The regex set is small enough that it's imperceptible in practice, but you may notice it on very large file reads.

## License

MIT.
