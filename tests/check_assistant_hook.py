"""Run the packaged helper with inert hook events and a disposable HOME."""
from pathlib import Path
import json
import os
import subprocess
import sys
import tempfile
import time


def exercise(resources, home, *, live=None):
    resources = resources.resolve()
    home = home.resolve()
    sys.path.insert(0, str(resources))
    import assistant_config as config
    helper = resources.parent/"MacOS/SkillCheck"
    assert helper.is_file() and helper == config.HELPER
    state = home/"Library/Application Support/Mac File Scanner"
    # HOME is created by the calling test. Never change an existing profile.
    assert home != Path.home().resolve() and not any((home/dir).exists() for dir, _ in config.HOSTS.values())
    env = dict(HOME=str(home), CFFIXED_USER_HOME=str(home), PATH="/usr/bin:/bin",
               LANG="en_US.UTF-8", PYTHONPATH=str(home/"ignored"))

    def send(host, tool, text, expected=None):
        event = {"hook_event_name":"PreToolUse", "tool_name":tool,
                 "tool_input":{"command" if tool=="Bash" else "url":text, "prompt":"private-prompt"},
                 "cwd":"/private/example", "session_id":"private-session", "transcript_path":"private-test"}
        result = subprocess.run([helper,host],cwd=home,env=env,capture_output=True,
                                text=True,input=json.dumps(event),timeout=130,check=True)
        assert not result.stderr
        if not expected:
            assert not result.stdout, result.stdout
            return
        assert result.stdout, "No denial returned for the " + expected + " check"
        out = json.loads(result.stdout)["hookSpecificOutput"]
        assert set(out) == {"hookEventName","permissionDecision","permissionDecisionReason"}
        assert out["hookEventName"]=="PreToolUse" and out["permissionDecision"]=="deny"
        assert expected in out["permissionDecisionReason"], out
        assert all(marker not in result.stdout for marker in ("private-",str(home),"https://"))
        return out

    for host in config.HOSTS:
        status, token = config.status(home, host)
        assert status == {"state":"off"}
        config.change(home, state, host, True, token)
        assert config.status(home, host)[0] == {"state":"configured"}
        started = time.monotonic()
        for _ in range(10):
            send(host,"Bash","git status --short")
        print(host,"10 ordinary calls, seconds",round(time.monotonic()-started,3),flush=True)
        assert not config.receipt(state,host).exists()
        send(host,"Bash","echo mac-scanner-check","received the test")
        assert config.result_status(state,host)["result"]=="test"
        send(host,"Bash","npx skills update","paused")
        if host=="claude":
            send(host,"WebFetch","https://example.invalid/private-context.md?key=private-value","paused")
        assert config.result_status(state,host)["result"]=="unverified"
        if live and host=="codex":
            send(host,"Bash","npx skills add "+live,"found something to review")
            assert config.result_status(state,host)["result"]=="review"
            print("Automatic check inspected a harmless public skill folder and paused the pending command.",flush=True)
        config.change(home, state, host, False, config.status(home,host)[1])
        send(host,"Bash","echo mac-scanner-check")
        assert not config.receipt(state,host).exists()
    print("Verified both packaged assistant connections, denial, privacy and opt-out.",flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp:
        exercise(Path(sys.argv[1])/"Contents/Resources", Path(temp))
