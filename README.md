# claude-code-toolbox

A collection of hooks, skills, and tooling for [Claude Code](https://docs.claude.com/en/docs/claude-code/overview), built and battle-tested in a real homelab.

## Contents

| Path | Purpose |
|------|---------|
| [`hooks/secret-guard/`](hooks/secret-guard/) | Aggressive PreToolUse + PostToolUse + Stop hook that prevents Claude from leaking secrets into the chat transcript. ~25 high-confidence regex patterns, structural blocks for shell tracing / env dumps / process listings, and a placeholder allowlist to avoid false positives. |

More to come — skills, slash commands, additional hooks.

## License

MIT — see [LICENSE](LICENSE).
