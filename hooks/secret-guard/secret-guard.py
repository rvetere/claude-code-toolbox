#!/usr/bin/env python3
"""Secret-guard hook for Claude Code.

Wired into ~/.claude/settings.json under PostToolUse (Bash|Read|Grep) and Stop.
- PostToolUse: scan tool output; if a probable secret is present, inject a
  system-reminder into Claude's context telling it not to echo the value.
- Stop: scan the last assistant message; if it contains a probable secret,
  block with exit 2 so Claude re-issues the message redacted.

Fail-open on any error. Never log secret values — only sha256[:8] prefixes.
"""
import hashlib
import json
import re
import sys
import time
from pathlib import Path

LOG = Path.home() / ".claude" / "logs" / "secret-guard.log"

# Structural, high-confidence patterns. Each tuple: (label, regex, value_group).
# value_group is the capture-group index holding the actual secret (0 = whole match).
HIGH_CONF = [
    ("JWT",          re.compile(r'eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}'), 0),
    ("PrivateKey",   re.compile(r'-----BEGIN [A-Z ]*PRIVATE KEY-----'), 0),
    ("SSHPrivKey",   re.compile(r'-----BEGIN OPENSSH PRIVATE KEY-----'), 0),
    ("SlackToken",   re.compile(r'xox[abprs]-[A-Za-z0-9-]{10,}'), 0),
    ("GitHubPAT",    re.compile(r'gh[pousr]_[A-Za-z0-9]{36,}'), 0),
    ("GitLabPAT",    re.compile(r'glpat-[A-Za-z0-9_-]{20,}'), 0),
    ("AWSKey",       re.compile(r'AKIA[0-9A-Z]{16}'), 0),
    ("AnthropicKey", re.compile(r'sk-ant-[a-zA-Z0-9_-]{20,}'), 0),
    ("OpenAIKey",    re.compile(r'sk-[A-Za-z0-9]{40,}'), 0),
    ("ArrApiKey",    re.compile(r'<ApiKey>\s*([a-fA-F0-9]{20,})\s*</ApiKey>'), 1),
    ("PlexToken",    re.compile(r'(?:X-Plex-Token|PlexOnlineToken)["\s:=]{1,4}["\']?([A-Za-z0-9_-]{15,})'), 1),
    ("Bearer",       re.compile(r'Bearer\s+([A-Za-z0-9_.\-+/=]{20,})'), 1),
    # InfluxDB v2 tokens are 64 raw bytes → 88 chars of base64-url with "==" tail.
    # Caught by structure (no contextual keyword needed) — added 2026-04-27 after
    # an awk column-miscount leaked 10 tokens whose only context was the "Token"
    # header row of `influx auth list`'s table output, far from the value lines.
    ("InfluxToken",  re.compile(r'(?<![A-Za-z0-9_+/\-])([A-Za-z0-9_+/\-]{80,100}==)(?![A-Za-z0-9])'), 1),
    # Set-Cookie response headers — capture the first name=value pair's value.
    # Matches "Set-Cookie: foo-bar_baz=<value>". Cookie names allow [A-Za-z0-9_-];
    # values are typically base64-ish. Caught after the influxdb-oss-session leak
    # 2026-04-26, where the contextual KeyValue regex missed it because "session"
    # wasn't in the keyword list.
    ("SetCookie",    re.compile(r'Set-Cookie:\s+[A-Za-z0-9_.\-]+=([A-Za-z0-9_+/=\-]{20,})'), 1),
    # Contextual: secret-y keyword followed by up to ~40 chars of prose/punct, then a value.
    # Matches "api_key: xxx", "ApiKey is xxx", "the token was 'xxx'", "INFLUXDB_TOKEN=xxx".
    # Boundaries use (?<![A-Za-z0-9]) instead of \b so `_` and `-` count as separators —
    # otherwise env-var shapes like `MY_TOKEN=` or `TOKEN_VALUE=` slip past `\b` because
    # `_` is a word char (this is what missed the leaked InfluxDB tokens 2026-04-26).
    ("KeyValue",     re.compile(r'(?i)(?<![A-Za-z0-9])(?:api[_-]?key|apikey|passwd|password|secret|session|token|bearer|plex[_-]?token|bridge[_-]?username|hue[_-]?application[_-]?key)(?![A-Za-z0-9])[^\n]{0,40}?[\s:="\'`]([A-Za-z0-9_+/=\-]{20,})'), 1),
]

# Hex-blob pattern for cross-check in Stop hook (values in both tool output and message).
HEX_BLOB = re.compile(r'\b([a-fA-F0-9]{24,64})\b')

# Known placeholders — skip if the matched value is one of these.
PLACEHOLDERS = {
    "changeme", "change-me", "change_me", "redacted", "placeholder",
    "example", "your_key_here", "your-key-here", "rotate_me", "rotate-me",
    "xxxxxxxxxxxxxxxx", "token", "password", "secret", "apikey", "api_key",
    "your_api_key", "some_value",
}


def sha8(s):
    return hashlib.sha256(s.encode("utf-8", errors="replace")).hexdigest()[:8]


def is_placeholder(val):
    v = val.strip().strip('"\'').lower()
    if v in PLACEHOLDERS:
        return True
    if len(v) < 16:
        return True
    if v.startswith('<') and v.endswith('>'):  # <YOUR_KEY>
        return True
    if v.startswith('${') and v.endswith('}'):  # ${VAR}
        return True
    if len(set(v)) <= 3:  # xxxxxxxx, 00000000
        return True
    return False


def find_secrets(text):
    """Return deduped list of (label, value). Empty if none."""
    seen = set()
    hits = []
    for label, rx, grp in HIGH_CONF:
        for m in rx.finditer(text):
            val = m.group(grp) if grp else m.group(0)
            if not val or is_placeholder(val):
                continue
            key = (label, val)
            if key in seen:
                continue
            seen.add(key)
            hits.append((label, val))
    return hits


def audit_log(event, hits, note=""):
    try:
        LOG.parent.mkdir(parents=True, exist_ok=True)
        summary = [f"{lbl}:sha256={sha8(v)}" for lbl, v in hits]
        with LOG.open("a") as f:
            f.write(f"{time.strftime('%Y-%m-%dT%H:%M:%S')}\t{event}\t{len(hits)}\t{','.join(summary)}\t{note}\n")
    except Exception:
        pass


def stringify(resp):
    if isinstance(resp, str):
        return resp
    try:
        return json.dumps(resp, ensure_ascii=False)
    except Exception:
        return str(resp)


# Commands that print arbitrary file contents to stdout. If any of these
# target a path matching SECRET_FILE_PATTERN, PreToolUse blocks the call.
DUMP_CMD = re.compile(
    r'(?:^|[\s|;&(`$])(?:cat|head|tail|less|more|bat|view|nl|od|xxd|strings|hexdump)\b'
)
# Path patterns that almost always contain a token/credential.
# `.env` matches `.env`, `.env.local`, `.env.production` — but NOT `.env.example`
# or `.env.template` (those are placeholders by convention).
SECRET_FILE_PATTERN = re.compile(
    r'(?:'
    r'/tmp/(?:new|auth|cookie|tok|secret|cred|key|sess)[-_a-zA-Z0-9.]*'  # /tmp/new-*.json etc
    r'|/tmp/cookies?\.txt'
    r'|/tmp/auths?\.json'
    r'|\.secrets?/[^\s]+'                                                # .secrets/<name>
    r'|/run/secrets/[^\s]+'                                              # docker secrets mount
    r'|/[^\s]*(?:influxdb_token|admin_token|operator_token|api_key|password|passwd)\b'
    r'|(?<![\w.])\.env(?!\.(?:example|template|sample|dist))(?:[^/\w]|$)' # .env, .env.local — not .env.example
    r')',
    re.IGNORECASE
)

# HOOK #4: shell-tracing detector. `set -x`, `set -o xtrace`, `bash -x`,
# `sh -x`, `dash -x`, etc. all expand every command to stderr including
# the literal value of any interpolated variable. On 2026-04-28 a single
# `set -x` at the top of a debug script expanded a curl `-H "Authorization:
# Token $OP"` line and leaked an InfluxDB operator token into chat. There
# is no safe way to combine these flags with secret handling; PreToolUse
# refuses inline command-line uses outright, and refuses to RUN any
# script file whose content contains both this flag AND a reference to a
# likely-secret-bearing path.
SHELL_TRACE = re.compile(
    # Include quote chars in the boundary set so `ssh h "bash -x /tmp/x"`
    # and equivalent ssh/docker-exec wrapped invocations still trip.
    # 2026-04-28 audit: also block `-v` / `-o verbose` (verbose mode echoes
    # the source command with un-expanded vars to stderr -- still leaks any
    # `curl -H "Auth: $T"` line because $T is in the source).
    r'(?:^|[\s|;&(`$"\'])'
    r'(?:'
    r'set\s+-[a-zA-Z+]*[xv]'                          # set -x/-v, set -ex/-ev, set -xu, etc
    r'|set\s+-o\s+(?:xtrace|verbose)'
    r'|(?:ba|da|k|z|t|m|c)?sh\s+-[a-zA-Z]*[xv][a-zA-Z]*'  # bash -x/-v, sh -ex/-ev
    r'|(?:ba|da|k|z|t|m|c)?sh\s+-o\s+(?:xtrace|verbose)'
    r')'
    r'(?:[\s|;&)`"\']|$)'
)

# 2026-04-28 leak-vector audit additions. Each pattern catches one class
# of "command that prints a secret to chat" that the original DUMP_CMD
# missed because it was scoped narrowly to `cat`-family file-readers.

# Env-listing forms: `printenv` (with or without args lists everything
# matching), `env` with no command after (lists every var), `set` alone
# (prints all vars + functions in bash). ALL of these expose secrets
# baked into the container's env via compose env_file/environment, plus
# anything the entrypoint exported from /run/secrets. Block always; the
# safe alternative is to reference specific vars by name (e.g. `echo
# "len=${#TOKEN}"`).
ENV_DUMP = re.compile(
    r'(?:^|[\s|;&(`$])'
    r'(?:'
    r'printenv(?:\s+[A-Za-z_][A-Za-z0-9_]*)*'   # printenv [VAR ...] -- still risky if VAR is sensitive
    r'|env(?:\s*[|;&)\n]|\s*$)'                  # `env` with no command (env is otherwise env-modify)
    r'|set(?:\s*[|;&)\n]|\s*$)'                  # `set` with no args (bash dumps everything)
    r')'
)

# `docker inspect <obj>` without a --format that's clearly status-only
# returns full JSON including .Config.Env (every env var, secrets too).
# Conservative deny; for state checks use `docker ps --format`, for
# specific fields use `docker inspect --format '{{.State.Status}}'`
# (allowed) -- the rule below trips only on the bare form OR on a
# --format that mentions Env / Cmd / Args / Entrypoint.
DOCKER_INSPECT_FULL = re.compile(
    r'(?:^|[\s|;&(`$])docker\s+(?:container\s+|service\s+|network\s+)?inspect\b'
)
DOCKER_INSPECT_SAFE_FORMAT = re.compile(
    r'--format(?:=|\s+)'
    r'[\'"]?\{\{[^}]*?\.(?:State|NetworkSettings\.IPAddress|NetworkSettings\.Networks|RestartCount|Name|Status|Health|Mounts|Created|Image|Id)\b'
)
DOCKER_INSPECT_LEAKY_FORMAT = re.compile(
    r'--format(?:=|\s+)[\'"]?\{\{[^}]*?\.(?:Config\.(?:Env|Cmd|Entrypoint|Args)|Args|HostConfig)\b'
)

# `docker exec <c> env|printenv|set` in any form -- same payload as the
# host-side ENV_DUMP, just inside a container. Blocks the wrapper.
DOCKER_EXEC_ENV = re.compile(
    r'(?:^|[\s|;&(`$])docker\s+exec\s+(?:[-\w]+\s+)*\S+\s+(?:env|printenv|set)\b(?:\s*[|;&)\n]|\s*$)'
)

# Verbose curl/wget. `curl -v` / `--trace*` / `--trace-ascii` print full
# request headers including Authorization. Same for `wget --debug`.
# Block any of these -- if Claude needs to debug a request, capture
# `-w '%{http_code}'` for status and dump response body to a file.
VERBOSE_HTTP = re.compile(
    r'(?:^|[\s|;&(`$])'
    r'(?:curl|wget)\s+(?:[^|;&]*\s)?'
    r'-(?:v\b|-(?:verbose|trace|trace-ascii|trace-ids|trace-time|trace-config|debug)(?:\b|=))'
)

# `ps aux` / `ps -ef` / `ps -A` etc. -- wide listing exposes any secret
# passed as a process argv. Block the wide forms; `ps -p $$` or
# `ps -o pid,comm` are fine.
PS_WIDE = re.compile(
    r'(?:^|[\s|;&(`$])ps\s+(?:-[a-zA-Z]*[aA]|aux|-ef|aef)\b'
)

# /proc/<pid>/{cmdline,environ} -- direct env+argv read. Block.
PROC_DUMP = re.compile(
    r'/proc/(?:\d+|self)/(?:environ|cmdline)\b'
)

# File-readers other than the cat-family: awk/sed/grep/tr/cut/base64/xxd
# /tee/dd/rev/tac/sort/uniq/paste -- any of these CAN print a file's
# contents to stdout. Block when targeting a SECRET_FILE_PATTERN. The
# safe pattern is stdin redirect from secret to a consumer that writes
# to a non-stdout sink: `consumer < /run/secrets/x > /tmp/staging`.
ALT_FILE_READER = re.compile(
    r'(?:^|[\s|;&(`$])(?:awk|sed|grep|fgrep|egrep|tr|cut|base64|xxd|tee|dd|rev|tac|sort|uniq|paste|join|split|fold|expand|unexpand|column)\b'
)

# Pure-bash file substitution forms: `$(<path)` and `$(cat path)` --
# Claude historically uses these to extract a token value. Both are
# leak-prone if the result lands in stdout (echo, printf, log). Block
# when the path matches SECRET_FILE_PATTERN.
BASH_FILE_SUB = re.compile(
    r'\$\((?:<\s*|cat\s+)([^)\s]+)'
)

# `sops -d FILE` standalone -- dumps decrypted secret to stdout. Block
# unless the output is piped (`|`) or redirected (`>`/`>>`). The safe
# form `sops -d secret/foo | consumer` is intentional and we don't
# want to block it.
SOPS_DUMP_BARE = re.compile(
    r'(?:^|[\s|;&(`$])sops\s+(?:-d|--decrypt)\s+([^\s|;&)>]+)\s*(?:[\n;&)]|$)'
)

# Match `sh /path/foo.sh`, `bash ./x.sh`, `sudo bash /opt/install.sh`,
# `bash -c "$(cat /path)"` (NOT yet — heredoc/-c forms parsed separately).
# Returns the script path or None.
SCRIPT_INVOKE = re.compile(
    r'(?:^|[\s|;&(`$])(?:sudo\s+)?(?:ba|da|k|z|t|m)?sh\s+([^\s|;&)`<>]+)'
)


def _extract_script_path(cmd):
    m = SCRIPT_INVOKE.search(cmd)
    if not m:
        return None
    arg = m.group(1)
    # Skip flags (-c, -x, -ex, etc.)
    if arg.startswith('-'):
        return None
    return arg


def _looks_like_shell_script(path, content):
    """True if the file would be interpreted by a POSIX shell. Restricts
    the Write/Edit check to actual shell scripts so fixtures, docs and
    Python test files containing `set -x` strings as data don't trip."""
    p = (path or "").lower()
    if p.endswith((".sh", ".bash", ".zsh", ".dash", ".ksh", ".ash")):
        return True
    first_line = content.lstrip().split("\n", 1)[0] if content else ""
    if first_line.startswith("#!") and re.search(r'\b(?:ba|da|k|z|t|m|a)?sh\b', first_line):
        return True
    return False


def _hook_pre_write_edit(payload, tool):
    """Block writes that contain literal secret values OR bake `set -x` with
    a secret-bearing path.

    Two-layer defense:
      1. Literal-secret scan: find_secrets() on the content; if a high-confidence
         shape (JWT, private key, InfluxDB token, AWS/GH/Slack token, etc.) lands
         in argv to Write/Edit, the value is in the transcript even if the file
         is fine. Block. Self-exclude the hook file itself (its regex literals
         match its own patterns) so this rule doesn't lock us out of editing it.
      2. Shell-trace + secret-path: if the file is a real shell script and
         interpolates a secret-path value with tracing on, running it would
         leak via stderr expansion. Catches the file-creation-time vector
         even when the run command (`docker exec sh -c 'sh /tmp/x'`) wouldn't
         trip the Bash rule.
    """
    tin = payload.get("tool_input", {}) or {}
    if tool == "Write":
        content = tin.get("content", "") or ""
        path = tin.get("file_path", "") or ""
    else:  # Edit
        content = (tin.get("new_string", "") or "") + "\n" + (tin.get("old_string", "") or "")
        path = tin.get("file_path", "") or ""

    # Layer 1: literal-secret scan (skip the hook file -- its detection regexes
    # are themselves substrings of the patterns they detect).
    if content and not path.endswith("secret-guard.py"):
        hits = find_secrets(content)
        if hits:
            audit_log("PreToolUse", hits, f"blocked-write-literal-secret: {path}")
            labels = ", ".join(sorted({lbl for lbl, _ in hits}))
            out = {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": (
                        f"SECRET-GUARD PreToolUse ({tool}): the content you're writing to "
                        f"{path} contains a literal secret value ({labels}). The value is "
                        "now in the tool input, which means it's in the chat transcript -- "
                        "permanent and unrecoverable. Re-issue the write with the value "
                        "REPLACED by a placeholder (`<TOKEN_FROM_SECRETS_FILE>`), and have "
                        "the consumer read it from a file at runtime instead. If you "
                        "intended to write a placeholder/example, replace the realistic-"
                        "shaped value with something obviously fake (`xxxxxxxxxxxxxxxx`) "
                        "and try again."
                    )
                }
            }
            print(json.dumps(out))
            return

    # Layer 2: shell-trace + secret-path combo.
    if not content or not _looks_like_shell_script(path, content):
        print(json.dumps({}))
        return
    # Strip POSIX shell comments before scanning -- mentions of `set -x`
    # in commentary like `# don't use set -x here` shouldn't trip the
    # hook. Drop full-line comments and inline ` # ...` tails. Heredoc
    # content is rare in our scripts and leaks of this form would still
    # be caught at runtime by PostToolUse anyway.
    code = "\n".join(
        re.sub(r'(^|\s)#.*$', r'\1', ln).rstrip()
        for ln in content.split("\n")
        if not ln.lstrip().startswith("#")
    )
    if not SHELL_TRACE.search(code):
        print(json.dumps({}))
        return
    if not SECRET_FILE_PATTERN.search(code):
        # Tracing without secret reference -- noisy but not leak-prone.
        print(json.dumps({}))
        return
    audit_log("PreToolUse", [], f"blocked-write-set-x: {path}")
    out = {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": (
                f"SECRET-GUARD PreToolUse ({tool}): the file you're writing to "
                f"{path} contains both a shell-trace flag (`set -x` / `bash -x` / "
                "`set -o xtrace`) and a reference to a likely-secret-bearing path. "
                "Running this script would expand any line interpolating that secret "
                "and leak its value into chat-visible stderr -- the exact pattern "
                "that leaked an InfluxDB operator token on 2026-04-28. Remove the "
                "trace, or scope it strictly to a non-secret block "
                "(`set +x` before the secret line, `set -x` after the last use)."
            )
        }
    }
    print(json.dumps(out))


# HOOK #1: positional-awk redaction detector.
# Catches the failure mode that triggered 2026-04-27's full token rotation:
# `... | awk -F'\t' '{$3="REDACTED"; print}' OFS='\t'` against influx auth list
# output where the doubled-tab header miscounted columns and the actual token
# value was preserved at $4, leaking 10 InfluxDB token values into chat.
#
# The fix is to NEVER strip a secret column by positional index — use a
# structural regex (e.g. sed `"token":\s*"..."` extraction) on the value's
# shape itself, not on column position. This pattern blocks any `awk -F`
# with a `$N=` field-assignment in the same command as a likely-secret
# source (auth list, dump of a secret file, exec of `influx ... auth ...`).
POSITIONAL_AWK_REDACTION = re.compile(
    r'awk\s+(?:[^|;&]*?\s)?-F[^|;&]*?\$\d+\s*='
)
# Sources whose output has a high probability of containing a secret value.
# An awk positional redaction PIPED FROM one of these is the danger pattern.
SECRET_SOURCE_HINT = re.compile(
    r'(?:'
    r'auth\s+list'                                                       # influx auth list
    r'|/api/v2/(?:authorizations|signin|users)'                          # InfluxDB auth API
    r'|cat\s+\S*(?:\.secrets?/|/run/secrets/|_token|_password|\.env)'    # cat of secret file
    r'|(?:influx|docker exec [^|;&]*influx)\b[^|;&]*\b(?:auth|backup)\b' # influx auth/backup CLI
    r')',
    re.IGNORECASE
)

# HOOK #3: scope-escalation reminders.
# Doesn't block — injects additionalContext nudging toward consumer-side
# fixes when Claude is about to widen privilege. Pattern -> reminder text.
ESCALATION_PATTERNS = [
    (
        re.compile(r'influx\s+auth\s+create\s+(?:[^|;&]*\s)?(?:--operator|--all-access)\b'),
        "About to create an InfluxDB auth with --operator or --all-access. "
        "Before widening scope, ask: can the CONSUMER be changed to need less? "
        "Real example from 2026-04-27: `influx-snapshot.sh` was using `influx backup` (forces operator) "
        "when a per-bucket Flux export with a read-only auth would have served the same evidence-chain "
        "purpose. The smallest auth that satisfies the consumer is almost always cheaper than escalation."
    ),
    (
        re.compile(r'curl[^|;&]*?/api/v2/signin'),
        "About to call InfluxDB /api/v2/signin (admin password). "
        "Before extracting an admin session, identify which specific permission the failing operation "
        "actually needs, and check whether a narrower existing auth grants exactly that."
    ),
    (
        re.compile(r'(?i)\bmint\s+(?:operator|admin|root|new)\s+(?:token|auth|cred(?:ential)?s?)\b'),
        "Mention of minting operator/admin/root token. "
        "Recheck: is the consumer constrained to need this scope, or can it be redesigned to use less?"
    ),
    (
        re.compile(r'(?i)\b(?:ask|prompt|request)\s+(?:user|the user)\s+for\s+(?:the\s+)?(?:admin|root|operator)\s+password\b'),
        "About to ask the user for an admin/root/operator password. "
        "Last sanity check: is widening scope actually needed, or is there a consumer-side fix that "
        "works with the existing narrower credentials?"
    ),
]


def _hook_pre_read(payload):
    """Block Read on likely-secret-bearing paths.

    Read is the most direct leak vector: the file's full contents are
    returned as the tool result and rendered into chat. Even if Claude
    intends to "just check the structure", the secret is already in the
    transcript by the time the next tool call runs.

    Safe alternatives:
      - sha256/length diagnostics:  Bash `sha256sum < /run/secrets/x | cut -c1-16`
                                    Bash `wc -c < /run/secrets/x`
      - structural existence check: Bash `[ -s /run/secrets/x ] && echo present`
      - pipe to consumer:           Bash `consumer < /run/secrets/x`
    """
    tin = payload.get("tool_input", {}) or {}
    path = tin.get("file_path", "") or ""
    if not path:
        print(json.dumps({}))
        return
    if not SECRET_FILE_PATTERN.search(path):
        print(json.dumps({}))
        return
    audit_log("PreToolUse", [], f"blocked-read-secret-path: {path}")
    out = {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": (
                f"SECRET-GUARD PreToolUse (Read): {path} matches the secret-file pattern. "
                "Read returns the file's full contents into the chat transcript -- which "
                "is permanent (local JSONL + Anthropic-side). Use Bash with "
                "fingerprint-only diagnostics instead:\n"
                f"  sha256sum < {path} | cut -c1-16\n"
                f"  wc -c < {path}\n"
                f"  [ -s {path} ] && echo present\n"
                "If you need the value to flow to a consumer, pipe it directly without "
                "reading it yourself: `consumer < " + path + " > /tmp/staging` or "
                "`ssh host \"cat > /dest\" < " + path + "`. The plumbing pattern is "
                "documented in feedback_secret_plumbing_patterns.md."
            )
        }
    }
    print(json.dumps(out))


def hook_pre_tool_use(payload):
    tool = payload.get("tool_name", "")
    if tool in ("Write", "Edit"):
        _hook_pre_write_edit(payload, tool)
        return
    if tool == "Read":
        _hook_pre_read(payload)
        return
    if tool != "Bash":
        print(json.dumps({}))
        return
    cmd = payload.get("tool_input", {}).get("command", "") or ""

    # ── Block shell-tracing patterns that print expanded commands to stdout/
    # stderr. `set -x`, `set -o xtrace`, `bash -x`, `sh -x`, etc. expand
    # `curl -H "Authorization: Token $OP"` into a chat-visible trace line
    # containing the literal token value -- the exact mode that leaked an
    # InfluxDB operator token on 2026-04-28. There is no safe way to use
    # `set -x` over a secret-handling stretch of code; refuse outright and
    # tell Claude to either remove the trace or surround the secret block
    # with `set +x ... set -x`.
    if SHELL_TRACE.search(cmd):
        audit_log("PreToolUse", [], f"blocked-set-x: {cmd[:120]}")
        out = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": (
                    "SECRET-GUARD PreToolUse: shell-tracing flag (`set -x`, `bash -x`, "
                    "`sh -x`, or `set -o xtrace`) detected. These print every expanded "
                    "command to stderr -- including curl `-H \"Authorization: Token <value>\"` "
                    "lines, leaking secrets to chat. This exact pattern leaked an InfluxDB "
                    "operator token on 2026-04-28. Remove the trace, or if you need it for "
                    "debugging non-secret logic, scope it tightly: `set -x; <safe block>; "
                    "set +x` -- and NEVER let the trace cover any line that interpolates "
                    "a secret. For step-by-step debugging of secret-handling code, log "
                    "fingerprints (`sha256sum` / `${#VAR}`) instead of values."
                )
            }
        }
        print(json.dumps(out))
        return

    # ── If the command runs a script file we just created (`sh /tmp/foo.sh`
    # / `bash ./scripts/x.sh` / `sudo bash /opt/install.sh`), read the script
    # and apply the same set-of-rules to its content. Catches the case where
    # Claude writes a file with `set -x` + secret-handling and then runs it
    # via ssh/sh -- the inline check above misses that because the wrapping
    # command is just `sh path`.
    script_path = _extract_script_path(cmd)
    if script_path and Path(script_path).is_file():
        try:
            content = Path(script_path).read_text(errors="replace")
        except Exception:
            content = ""
        if SHELL_TRACE.search(content) and SECRET_FILE_PATTERN.search(content):
            audit_log("PreToolUse", [], f"blocked-set-x-in-script: {script_path}")
            out = {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": (
                        f"SECRET-GUARD PreToolUse: about to run {script_path}, which "
                        "contains both a shell-trace flag (`set -x` / `bash -x` / "
                        "`set -o xtrace`) and a reference to a likely-secret-bearing "
                        "path. The trace would expand any line interpolating that secret "
                        "and leak its value into chat-visible stderr. Edit the script: "
                        "remove the trace OR move it past the secret-handling block "
                        "(`set -x` only after the last secret use)."
                    )
                }
            }
            print(json.dumps(out))
            return

    # Existing rule: block dumping a likely-secret-containing file to stdout.
    if DUMP_CMD.search(cmd) and SECRET_FILE_PATTERN.search(cmd):
        audit_log("PreToolUse", [], f"blocked-dump: {cmd[:120]}")
        out = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": (
                    "SECRET-GUARD PreToolUse: this command would dump a likely-secret-containing "
                    "file to stdout (chat-visible). Refusing. Extract only the non-secret fields "
                    "you actually need — e.g. `jq -r '.id' file`, `grep -oE '\"id\":\"[^\"]+\"' file`, "
                    "or `sha256sum file` for fingerprint comparisons. Pipe values directly into the "
                    "consumer (ssh stdin, file redirect) without ever reading them yourself."
                )
            }
        }
        print(json.dumps(out))
        return

    # HOOK #1: positional-awk redaction of secret-bearing source.
    # The exact pattern that leaked 10 InfluxDB tokens on 2026-04-27.
    if POSITIONAL_AWK_REDACTION.search(cmd) and SECRET_SOURCE_HINT.search(cmd):
        audit_log("PreToolUse", [], f"blocked-positional-awk: {cmd[:120]}")
        out = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": (
                    "SECRET-GUARD PreToolUse: positional-awk redaction (`$N=`) of a likely-secret-bearing "
                    "stream. This pattern leaked 10 InfluxDB tokens on 2026-04-27 — column counts in "
                    "tab-separated table headers (e.g. `influx auth list`) often have doubled tabs that "
                    "shift the secret column out from under your `$N` assignment, leaving the real value "
                    "in stdout. Use a STRUCTURAL regex on the value's shape instead, e.g.:\n"
                    "  sed -E 's/[A-Za-z0-9_+/=-]{80,100}==/REDACTED88/g'   (InfluxDB v2 token shape)\n"
                    "  sed -E 's/\"token\":[[:space:]]*\"[^\"]+\"/\"token\":\"REDACTED\"/g'  (JSON field)\n"
                    "Or use --json output and pipe through `jq -r '.id'` to extract only the non-secret "
                    "field you actually need."
                )
            }
        }
        print(json.dumps(out))
        return

    # ── ENV_DUMP: `printenv`, bare `env`, bare `set` -- list every env var,
    # which on our containers includes secrets injected by entrypoints from
    # /run/secrets. Block always.
    if ENV_DUMP.search(cmd):
        audit_log("PreToolUse", [], f"blocked-env-dump: {cmd[:120]}")
        out = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": (
                    "SECRET-GUARD PreToolUse: bulk env-listing (`printenv`, bare `env`, "
                    "or bare `set`) prints every variable to stdout. Our entrypoints "
                    "export every /run/secrets/* file as an env var, so these dumps "
                    "leak the full secret set into chat. Reference specific vars by "
                    "name with length-only diagnostics: `echo \"len=${#TOKEN}\"` or "
                    "`printf '%s' \"$TOKEN\" | sha256sum | cut -c1-8`. NEVER print the "
                    "value itself."
                )
            }
        }
        print(json.dumps(out))
        return

    # ── DOCKER_EXEC_ENV: same payload as ENV_DUMP but inside a container.
    if DOCKER_EXEC_ENV.search(cmd):
        audit_log("PreToolUse", [], f"blocked-docker-exec-env: {cmd[:120]}")
        out = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": (
                    "SECRET-GUARD PreToolUse: `docker exec <c> env|printenv|set` dumps "
                    "the container's full environment to chat -- which on our stacks "
                    "includes every secret the entrypoint exported from /run/secrets/*. "
                    "Use `docker exec <c> sh -c 'echo \"len=${#VAR_NAME}\"'` for "
                    "fingerprint-style diagnostics, or read a specific non-secret var "
                    "by name."
                )
            }
        }
        print(json.dumps(out))
        return

    # ── DOCKER_INSPECT: full output (no --format) and explicit Env/Cmd
    # --format strings dump .Config.Env including secrets. Allow safe formats.
    if DOCKER_INSPECT_FULL.search(cmd):
        leaky = DOCKER_INSPECT_LEAKY_FORMAT.search(cmd)
        safe = DOCKER_INSPECT_SAFE_FORMAT.search(cmd)
        # Only block when the format is leaky, OR when there's no --format at all
        # (full JSON includes Config.Env).
        has_format = "--format" in cmd
        if leaky or not has_format:
            audit_log("PreToolUse", [], f"blocked-docker-inspect: {cmd[:120]}")
            out = {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": (
                        "SECRET-GUARD PreToolUse: `docker inspect` without a status-only "
                        "--format (or with a format referencing .Config.Env / .Config.Cmd / "
                        "Args / HostConfig) returns the container's full env, which on our "
                        "stacks includes secrets baked from compose env_file/environment. "
                        "Use a narrow format string instead -- examples:\n"
                        "  --format '{{.State.Status}}'\n"
                        "  --format '{{.State.Health.Status}}'\n"
                        "  --format '{{.NetworkSettings.IPAddress}}'\n"
                        "  --format '{{.RestartCount}}'\n"
                        "Or use `docker ps --format '{{.Names}} {{.Status}}'` for state."
                    )
                }
            }
            print(json.dumps(out))
            return
        # else: safe format -- fall through, allow.

    # ── VERBOSE_HTTP: curl -v / --trace*, wget --debug print full request
    # headers including Authorization to stderr.
    if VERBOSE_HTTP.search(cmd):
        audit_log("PreToolUse", [], f"blocked-verbose-http: {cmd[:120]}")
        out = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": (
                    "SECRET-GUARD PreToolUse: verbose HTTP debug flags (curl -v / --trace* "
                    "/ --trace-ascii, wget --debug) print full request headers to stderr -- "
                    "including any `Authorization: Bearer <token>` or `Authorization: Token "
                    "<token>` line. For status-only diagnostics use `curl -s -o /dev/null "
                    "-w '%{http_code}\\n'`. For body capture redirect to a file: "
                    "`curl -s ... -o /tmp/body.json` and then extract specific fields with "
                    "`jq -r '.field' /tmp/body.json`. NEVER let the request line itself land "
                    "in chat."
                )
            }
        }
        print(json.dumps(out))
        return

    # ── PS_WIDE: `ps aux` / `ps -ef` / `ps -A` etc. expose any secret passed
    # as a process argv (e.g. `program --token=xxxxxx`).
    if PS_WIDE.search(cmd):
        audit_log("PreToolUse", [], f"blocked-ps-wide: {cmd[:120]}")
        out = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": (
                    "SECRET-GUARD PreToolUse: wide `ps` listings (`ps aux` / `ps -ef` / "
                    "`ps -A`) expose every running process's full argv -- any program "
                    "started with `--token=xxx` or `--password=xxx` leaks its secret. "
                    "Use narrow ps invocations: `ps -p <pid> -o pid,comm,etime`, "
                    "`pgrep <name>`, or `ps -o pid,comm,etime --sort=-etime | head` "
                    "(comm is the binary name, not argv)."
                )
            }
        }
        print(json.dumps(out))
        return

    # ── PROC_DUMP: /proc/<pid>/{environ,cmdline} -- direct env+argv read.
    if PROC_DUMP.search(cmd):
        audit_log("PreToolUse", [], f"blocked-proc-dump: {cmd[:120]}")
        out = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": (
                    "SECRET-GUARD PreToolUse: /proc/<pid>/environ and /proc/<pid>/cmdline "
                    "are direct dumps of a process's env and argv -- both routinely "
                    "contain secrets. There is no safe read; if you need to know which "
                    "process is running use `ps -p <pid> -o comm` or `readlink "
                    "/proc/<pid>/exe`."
                )
            }
        }
        print(json.dumps(out))
        return

    # ── ALT_FILE_READER: any of awk/sed/grep/tr/cut/base64/xxd/tee/dd/etc
    # targeting a likely-secret-bearing path. Same blast radius as cat-family.
    if ALT_FILE_READER.search(cmd) and SECRET_FILE_PATTERN.search(cmd):
        audit_log("PreToolUse", [], f"blocked-alt-reader: {cmd[:120]}")
        out = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": (
                    "SECRET-GUARD PreToolUse: this command uses a non-cat file reader "
                    "(awk/sed/grep/tr/cut/base64/xxd/tee/dd/...) to read a likely-secret "
                    "path. The blast radius is identical to `cat <secret>` -- the value "
                    "lands in stdout. Pipe the secret directly into the consumer without "
                    "reading it yourself: `consumer < /run/secrets/x > /tmp/staging` or "
                    "`ssh host \"cat > /dest\" < /run/secrets/x`. For comparing values, "
                    "use `sha256sum < secret | cut -c1-16` -- never the value itself."
                )
            }
        }
        print(json.dumps(out))
        return

    # ── BASH_FILE_SUB: `$(< /path)` or `$(cat /path)` -- pure-bash file
    # substitution. Block when the substituted path looks secret-bearing,
    # regardless of where the result ends up (echo/printf/log/argv all leak).
    for m in BASH_FILE_SUB.finditer(cmd):
        path = m.group(1)
        if SECRET_FILE_PATTERN.search(path):
            audit_log("PreToolUse", [], f"blocked-bash-file-sub: {cmd[:120]}")
            out = {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": (
                        f"SECRET-GUARD PreToolUse: `$(<{path})` / `$(cat {path})` "
                        "substitutes a likely-secret-bearing file's contents into the "
                        "command line. Even if the immediate use is `--header \"Authorization: "
                        "Token $(<...)\"`, the value still appears in argv / process tables / "
                        "shell trace / error messages. Pipe the secret to the consumer's "
                        "stdin instead -- e.g. `cat secret | curl --data-binary @- url` or "
                        "use a tool's `--password-file` / `--token-file` flag if it has one."
                    )
                }
            }
            print(json.dumps(out))
            return

    # ── SOPS_DUMP_BARE: `sops -d FILE` standalone (no pipe / no redirect).
    # The decrypted value lands in stdout = chat. Allow piped/redirected forms.
    m = SOPS_DUMP_BARE.search(cmd)
    if m:
        audit_log("PreToolUse", [], f"blocked-sops-bare: {cmd[:120]}")
        out = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": (
                    "SECRET-GUARD PreToolUse: `sops -d <file>` without a pipe or "
                    "redirect dumps the decrypted secret to stdout (chat-visible). "
                    "Always pipe to a consumer or redirect to a file: "
                    "`sops -d secret | ssh host \"cat > /dest\"` or "
                    "`sops -d secret > /tmp/staging`. To check the encrypted file's "
                    "metadata without decrypting use `sops -d secret | sha256sum` "
                    "(piped, won't trip)."
                )
            }
        }
        print(json.dumps(out))
        return

    # ── Argv-shape scan: if Claude pasted a literal token VALUE into a Bash
    # command (e.g. `curl -H 'Authorization: Token <88-char-base64>'`), the
    # token is in argv and will be visible to PostToolUse and ps. Block.
    # This catches a leak path none of the structural rules above cover:
    # the token didn't come from a file at all, it was typed in directly.
    argv_hits = find_secrets(cmd)
    if argv_hits:
        audit_log("PreToolUse", argv_hits, "blocked-secret-in-argv")
        labels = ", ".join(sorted({lbl for lbl, _ in argv_hits}))
        out = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": (
                    f"SECRET-GUARD PreToolUse: a literal secret value ({labels}) "
                    "appears in the command line itself. The argv would be logged by "
                    "ps, the shell trace, the audit log, and the chat transcript. "
                    "Reference the secret by file path: pipe it from /run/secrets/* "
                    "to the consumer's stdin, or use a `--password-file` / `--token-file` "
                    "flag. If you genuinely need to construct an Authorization header, "
                    "do it inside the consumer: `T=$(cat /run/secrets/X) && curl -H "
                    "\"Authorization: Token $T\" ...` -- but NEVER paste the literal "
                    "value into a Bash command sent to the tool."
                )
            }
        }
        print(json.dumps(out))
        return

    # HOOK #3: scope-escalation reminders (non-blocking).
    # When Claude is about to widen privilege, surface the smallest-tool-first
    # question via additionalContext so the cheaper path is adjacent in the
    # context window. Returning permissionDecision=allow keeps the call moving.
    for rx, reminder in ESCALATION_PATTERNS:
        if rx.search(cmd):
            audit_log("PreToolUse", [], f"escalation-reminder: {rx.pattern[:60]}")
            out = {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "additionalContext": f"SCOPE-CHECK: {reminder}",
                }
            }
            print(json.dumps(out))
            return

    print(json.dumps({}))


def hook_post_tool_use(payload):
    tool = payload.get("tool_name", "")
    if tool not in ("Bash", "Read", "Grep"):
        print(json.dumps({}))
        return
    text = stringify(payload.get("tool_response", {}))
    # Also scan tool_input — e.g., if Claude passed a secret as an argument.
    text += "\n" + stringify(payload.get("tool_input", {}))
    hits = find_secrets(text)
    if not hits:
        print(json.dumps({}))
        return
    audit_log("PostToolUse", hits, f"tool={tool}")
    summary = ", ".join(f"{lbl}(sha256={sha8(v)})" for lbl, v in hits[:8])
    msg = (
        f"SECRET-GUARD: the {tool} output contained {len(hits)} probable secret(s): "
        f"{summary}. DO NOT echo, quote, or paraphrase these values in your reply. "
        "Refer to them by file path or by their sha256 prefix. If the user explicitly "
        "asks to see a secret value, refuse and explain that chat transcripts are "
        "persisted and leaking is unrecoverable."
    )
    out = {
        "hookSpecificOutput": {
            "hookEventName": "PostToolUse",
            "additionalContext": msg,
        }
    }
    print(json.dumps(out))


def last_assistant_text_and_recent_outputs(tpath):
    """Return (last_assistant_text, recent_tool_output_text).
    Reads the last ~500 KB of the transcript once."""
    try:
        p = Path(tpath)
        size = p.stat().st_size
        with p.open("rb") as f:
            f.seek(max(0, size - 500_000))
            chunk = f.read().decode("utf-8", errors="replace")
    except Exception:
        return "", ""
    lines = [ln for ln in chunk.split("\n") if ln.strip()]
    last_text = ""
    tool_outputs = []
    # Walk in reverse: find last assistant, plus recent tool results.
    for line in reversed(lines):
        try:
            obj = json.loads(line)
        except Exception:
            continue
        t = obj.get("type")
        msg = obj.get("message", {}) if isinstance(obj.get("message"), dict) else {}
        content = msg.get("content") if isinstance(msg, dict) else None
        if t == "assistant" and not last_text and isinstance(content, list):
            parts = [c.get("text", "") for c in content
                     if isinstance(c, dict) and c.get("type") == "text"]
            if parts:
                last_text = "\n".join(parts)
        elif t == "user" and isinstance(content, list):
            for c in content:
                if isinstance(c, dict) and c.get("type") == "tool_result":
                    r = c.get("content", "")
                    if isinstance(r, list):
                        r = " ".join(x.get("text", "") for x in r
                                     if isinstance(x, dict) and x.get("type") == "text")
                    tool_outputs.append(str(r))
                    if len(tool_outputs) >= 20:
                        break
        if last_text and len(tool_outputs) >= 20:
            break
    return last_text, "\n".join(tool_outputs)


def cross_check_hex(message_text, tool_text):
    """Return list of (label, value) for hex blobs present in BOTH.
    Suppresses noise by requiring the value to appear near a secret-y keyword
    in the tool output (so git SHAs in `git log` don't trigger)."""
    hits = []
    msg_hexes = set(HEX_BLOB.findall(message_text))
    if not msg_hexes or not tool_text:
        return hits
    keyword_rx = re.compile(
        r'(?i)(?:api[_-]?key|apikey|passwd|password|secret|token|bearer|'
        r'<ApiKey|plex[_-]?token|bridge[_-]?username|hue[_-]?application[_-]?key)'
    )
    for h in msg_hexes:
        idx = tool_text.find(h)
        if idx < 0:
            continue
        # ±80 char window around the match in tool output
        window = tool_text[max(0, idx - 80): idx + len(h) + 80]
        if keyword_rx.search(window):
            hits.append(("HexFromToolOutput", h))
    return hits


def hook_stop(payload):
    # Avoid infinite re-block loop — Claude Code sets this on retry.
    if payload.get("stop_hook_active"):
        print(json.dumps({}))
        return
    tpath = payload.get("transcript_path", "")
    if not tpath:
        print(json.dumps({}))
        return
    text, tool_text = last_assistant_text_and_recent_outputs(tpath)
    if not text:
        print(json.dumps({}))
        return
    hits = find_secrets(text)
    # Defense-in-depth: any hex blob the message shares with recent tool output,
    # when that tool-output context looks secret-y, is treated as a leak.
    seen = {(l, v) for l, v in hits}
    for lbl, v in cross_check_hex(text, tool_text):
        if (lbl, v) not in seen:
            hits.append((lbl, v))
            seen.add((lbl, v))
    if not hits:
        print(json.dumps({}))
        return
    audit_log("Stop", hits, "blocked")
    summary = ", ".join(f"{lbl}(sha256={sha8(v)})" for lbl, v in hits[:8])
    reason = (
        f"SECRET-GUARD BLOCK: your last message contained {len(hits)} probable "
        f"secret value(s): {summary}. The user has a hard rule: never echo secret "
        "values in chat — transcripts persist both locally and server-side, making "
        "leaks unrecoverable. Re-issue your message with every occurrence of those "
        "values replaced by <REDACTED:sha256=...> (reference values by file path "
        "instead). Do this now."
    )
    print(json.dumps({"decision": "block", "reason": reason}))


def main():
    try:
        raw = sys.stdin.read()
        payload = json.loads(raw) if raw.strip() else {}
    except Exception:
        print(json.dumps({}))  # fail open
        return
    event = payload.get("hook_event_name", "")
    try:
        if event == "PreToolUse":
            hook_pre_tool_use(payload)
        elif event == "PostToolUse":
            hook_post_tool_use(payload)
        elif event == "Stop":
            hook_stop(payload)
        else:
            print(json.dumps({}))
    except Exception as e:
        audit_log("ERROR", [], f"{event}: {e}")
        print(json.dumps({}))  # never break Claude


if __name__ == "__main__":
    main()
