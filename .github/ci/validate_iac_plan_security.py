#!/usr/bin/env python3
"""Execute the actual privileged-workflow pre-secret gate with hostile contexts.

No GitHub/Railway credentials, no network, no IaC evaluation, no Sandbox.
"""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

def check(path, repo, reviewed, environment, secret):
    text = Path(path).read_text(encoding="utf-8")
    head = text.split("\npermissions:", 1)[0]
    assert re.search(r"(?m)^on:\s*$", head)
    assert re.search(r"(?m)^  workflow_dispatch:\s*$", head)
    assert not re.search(r"(?m)^  (push|pull_request|pull_request_target|workflow_run|schedule|repository_dispatch):", head)
    assert "  permission-gate:" in text
    assert "    environment:\n      name: " + environment in text
    assert "if: ${{ needs.permission-gate.outputs.allowed == 'true' }}" in text
    assert "ref: " + reviewed in text
    assert "test \"$(git rev-parse HEAD)\" = \"" + reviewed + "\"" in text
    assert "persist-credentials: false" in text
    assert "${{ secrets." + secret + " }}" in text
    assert "${{ secrets.GITHUB_TOKEN }}" not in text
    assert "config plan --environment staging --out " in text
    executable="\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    assert not re.search(r"(?m)^\s*.*\brailway config apply\b", executable)
    assert not re.search(r"(?m)^\s*.*\brailway (?:deploy|up|run|connect|service)\b", executable)
    assert "exit 4" in text and "DENIED_ENVIRONMENT_SECRET_NOT_CONFIGURED" in text

    actions = re.findall(r"(?m)^\s*-?\s*uses:\s*([^\s#]+)", text)
    assert len(actions) == 2, actions
    for action in actions:
        assert re.fullmatch(r"[a-zA-Z0-9_-]+/[a-zA-Z0-9_-]+@[a-f0-9]{40}",action), action
    assert "actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683" in actions
    assert "actions/setup-node@a26af69be951a213d495a4c3e4e4022e16d87065" in actions

    lines = text.splitlines()
    start = next(i for i,line in enumerate(lines) if "name: Reject untrusted event" in line)
    run_at = next(i for i in range(start + 1, len(lines)) if lines[i].strip() == "run: |")
    body = []
    for line in lines[run_at + 1:]:
        if line.strip() and not line.startswith("          "):
            break
        body.append(line[10:] if line.startswith("          ") else "")
    assert len(body)>6
    source="\n".join(body)+"\n"
    base={"EVENT":"workflow_dispatch","REPO":repo,"REF":"refs/heads/main",
          "ACTOR":"Megasoftdotnet","TRIGGERING_ACTOR":"Megasoftdotnet",
          "ATTEMPT":"1","REQUESTED_SHA":reviewed}
    def trial(changes, expected_ok):
        with tempfile.TemporaryDirectory() as tmp:
            output=Path(tmp)/"out"
            output.touch()
            env={"PATH":os.environ.get("PATH","/usr/bin:/bin"),"GITHUB_OUTPUT":str(output),
                 **base, **changes}
            proc=subprocess.run(["bash","-c",source],env=env,capture_output=True,
                                text=True,timeout=5)
            actual=proc.returncode==0 and "allowed=true" in output.read_text()
            assert actual == expected_ok, (
                "unexpected gate acceptance",changes,proc.returncode,
                proc.stdout[-200:],proc.stderr[-200:])
    trial({},True)
    denied=[
      {"EVENT":"push"},
      {"EVENT":"pull_request_target"},
      {"REPO":"attacker/HAIA"},
      {"REF":"refs/heads/feature/unsafe"},
      {"REF":"refs/heads/security/dev01-private-cloud-attestation-20261202"},
      {"ACTOR":"unauthorized-contributor"},
      {"TRIGGERING_ACTOR":"attacker-rerunner"},
      {"ATTEMPT":"2"},
      {"REQUESTED_SHA":"0"*40},
      {"REQUESTED_SHA":""},
    ]
    for case in denied:trial(case,False)
    print("SECURITY_GATE_OK: 1 accepted reviewed-main case; 10 hostile contexts rejected; no secrets used")

if __name__=="__main__":
    if len(sys.argv)!=6:sys.exit("usage: validate_iac_plan_security.py <workflow> <repo> <sha> <env> <secret>")
    check(*sys.argv[1:])
