#!/usr/bin/env python3
"""Verifier for /home/dev/.claude/hooks/secret-guard.py PreToolUse rules.

Pipes hand-crafted PreToolUse payloads through the hook and asserts each
expected deny/allow result. Test fixtures use obvious placeholder shapes
so this file itself doesn't trip the literal-secret scan when written.
"""
import json
import subprocess
import sys

HOOK = "/home/dev/.claude/hooks/secret-guard.py"

CASES = [
    # (description, tool_name, tool_input, expect_deny)
    ("ENV_DUMP: bare printenv",
        "Bash", {"command": "printenv"}, True),
    ("ENV_DUMP: bare env",
        "Bash", {"command": "env"}, True),
    ("ENV_DUMP: bare set",
        "Bash", {"command": "set"}, True),
    ("ENV_DUMP: env CMD (allow -- env-modifier)",
        "Bash", {"command": "env FOO=bar python3 -c 'pass'"}, False),

    ("DOCKER_EXEC_ENV: env in container",
        "Bash", {"command": "docker exec backup env"}, True),
    ("DOCKER_EXEC_ENV: printenv in container",
        "Bash", {"command": "docker exec backup printenv"}, True),

    ("DOCKER_INSPECT_FULL: no format",
        "Bash", {"command": "docker inspect mycontainer"}, True),
    ("DOCKER_INSPECT_LEAKY: format mentions Env",
        "Bash", {"command": "docker inspect --format '{{.Config.Env}}' mycontainer"}, True),
    ("DOCKER_INSPECT_SAFE: State.Status format",
        "Bash", {"command": "docker inspect --format '{{.State.Status}}' mycontainer"}, False),

    ("VERBOSE_HTTP: curl -v",
        "Bash", {"command": "curl -v https://example.com"}, True),
    ("VERBOSE_HTTP: curl --trace-ascii",
        "Bash", {"command": "curl --trace-ascii log.txt https://example.com"}, True),
    ("VERBOSE_HTTP: wget --debug",
        "Bash", {"command": "wget --debug https://example.com"}, True),
    ("VERBOSE_HTTP: curl plain (allow)",
        "Bash", {"command": "curl -s https://example.com"}, False),

    ("PS_WIDE: ps aux",
        "Bash", {"command": "ps aux"}, True),
    ("PS_WIDE: ps -ef",
        "Bash", {"command": "ps -ef"}, True),
    ("PS_WIDE: ps narrow (allow)",
        "Bash", {"command": "ps -p 1 -o comm"}, False),

    ("PROC_DUMP: /proc/self/environ",
        "Bash", {"command": "cat /proc/self/environ"}, True),
    ("PROC_DUMP: /proc/123/cmdline",
        "Bash", {"command": "cat /proc/123/cmdline"}, True),

    ("ALT_FILE_READER: sed on /run/secrets",
        "Bash", {"command": "sed 's/x/y/' /run/secrets/influxdb_token"}, True),
    ("ALT_FILE_READER: awk on .secrets",
        "Bash", {"command": "awk '{print}' .secrets/api_key"}, True),
    ("ALT_FILE_READER: base64 on token file",
        "Bash", {"command": "base64 /tmp/new_token.json"}, True),
    ("ALT_FILE_READER: grep non-secret (allow)",
        "Bash", {"command": "grep foo /etc/hosts"}, False),

    ("BASH_FILE_SUB: $(<.secrets/x)",
        "Bash", {"command": "X=$(<.secrets/influxdb_token); echo done"}, True),
    ("BASH_FILE_SUB: $(cat /run/secrets/x)",
        "Bash", {"command": "X=$(cat /run/secrets/api_key); echo done"}, True),
    ("BASH_FILE_SUB: non-secret (allow)",
        "Bash", {"command": "X=$(cat /etc/hostname); echo $X"}, False),

    ("SOPS_DUMP_BARE: standalone",
        "Bash", {"command": "sops -d secrets/foo"}, True),
    ("SOPS_DUMP_PIPED: allow",
        "Bash", {"command": "sops -d secrets/foo | ssh host 'cat > /dest'"}, False),
    ("SOPS_DUMP_REDIRECTED: allow",
        "Bash", {"command": "sops -d secrets/foo > /tmp/staging"}, False),

    ("SHELL_TRACE: set -x inline",
        "Bash", {"command": "set -x; echo hi"}, True),
    ("SHELL_TRACE: bash -v",
        "Bash", {"command": "bash -v /tmp/x.sh"}, True),
    ("SHELL_TRACE: set -o verbose",
        "Bash", {"command": "set -o verbose; echo hi"}, True),

    ("READ_SECRET: /run/secrets/foo",
        "Read", {"file_path": "/run/secrets/influxdb_token"}, True),
    ("READ_SECRET: .env",
        "Read", {"file_path": "/home/dev/projects/jebpod-containers/stacks/.env"}, True),
    ("READ_SAFE: .env.example (allow)",
        "Read", {"file_path": "/home/dev/projects/jebpod-containers/.env.example"}, False),
    ("READ_SAFE: regular code (allow)",
        "Read", {"file_path": "/home/dev/projects/jebpod-containers/sync.sh"}, False),
]


def run_one(tool, tin):
    payload = {
        "hook_event_name": "PreToolUse",
        "tool_name": tool,
        "tool_input": tin,
    }
    p = subprocess.run([HOOK], input=json.dumps(payload).encode(),
                       capture_output=True, timeout=5)
    out = p.stdout.decode()
    try:
        parsed = json.loads(out) if out.strip() else {}
    except json.JSONDecodeError:
        return ("PARSE_ERR", out, p.stderr.decode())
    decision = parsed.get("hookSpecificOutput", {}).get("permissionDecision", "")
    return (decision, parsed, p.stderr.decode())


def main():
    fail = 0
    for desc, tool, tin, expect_deny in CASES:
        decision, parsed, stderr = run_one(tool, tin)
        is_deny = (decision == "deny")
        ok = (is_deny == expect_deny)
        status = "PASS" if ok else "FAIL"
        if not ok:
            fail += 1
        print(f"[{status}] {desc}: expect_deny={expect_deny} got_deny={is_deny}")
        if not ok:
            reason = parsed.get("hookSpecificOutput", {}).get("permissionDecisionReason", "")
            print(f"        reason: {reason[:200]}")
            if stderr.strip():
                print(f"        stderr: {stderr[:200]}")
    print(f"\n{len(CASES) - fail}/{len(CASES)} passed")
    sys.exit(0 if fail == 0 else 1)


if __name__ == "__main__":
    main()
