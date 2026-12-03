#!/usr/bin/env python3
"""Run the real manual-plan permission gate in hostile environments, WITHOUT secrets.

The one existing public protected workflow has TWO mutually exclusive PLAN-ONLY
jobs: Witness and Supervisor. Both use the SAME independently approved GitHub
Environment; each has its OWN project token and immutable reviewed IaC source.
"""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

WITNESS = "a9aaa11001e576894d69d562e99917c4e175245f"
SUPERVISOR = "c16db6d6022a2365f8d8c84bd91777a3e8d5faa7"
ENVIRONMENT = "haia-dev01-witness-plan-review"
REPO = "Megasoftdotnet/HAIA-Dev01-Witness"

def check(path):
    text=Path(path).read_text(encoding="utf-8")
    header=text.split("\npermissions:",1)[0]
    assert re.search(r"(?m)^on:\s*$",header)
    assert re.search(r"(?m)^  workflow_dispatch:\s*$",header)
    assert not re.search(r"(?m)^  (push|pull_request|pull_request_target|workflow_run|schedule|repository_dispatch):",header)
    assert "  permission-gate:\n" in text and "  plan-only:\n" in text
    assert "  supervisor-plan-only:\n" in text
    assert "permissions:\n  contents: read\n" in text
    assert text.count("    environment:\n      name: "+ENVIRONMENT)==2
    assert "    if: ${{ needs.permission-gate.outputs.allowed == 'true' && needs.permission-gate.outputs.target == 'witness' }}" in text
    assert "    if: ${{ needs.permission-gate.outputs.allowed == 'true' && needs.permission-gate.outputs.target == 'supervisor' }}" in text
    assert "ref: "+WITNESS in text and "ref: "+SUPERVISOR in text
    assert 'git hash-object .railway/railway.ts' in text
    assert 'git hash-object .railway/supervisor-plan.ts' in text
    assert "dc5bcc0bf1893c16e0e2c68ce513bd06e8990bbb" in text
    assert "bc7c82e185cb7783a06bd541f8988f4a556af898" in text
    assert "${{ secrets.HAIA_DEV01_WITNESS_STAGING_TOKEN }}" in text
    assert "${{ secrets.HAIA_DEV01_SUPERVISOR_STAGING_TOKEN }}" in text
    assert "${{ secrets.GITHUB_TOKEN }}" not in text
    assert text.count("config plan --environment staging --out ")==2
    assert text.count("DENIED_ENVIRONMENT_SECRET_NOT_CONFIGURED")==2
    assert text.count("DENIED_DESTRUCTIVE_PLAN")==2
    assert 'test "$TARGET" = "witness"' in text
    assert 'test "$TARGET" = "supervisor"' in text
    assert text.count("set +x")==2
    executable="\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    assert not re.search(r"\brailway\s+(?:config\s+apply|deploy|up|run|connect|service)\b", executable)
    actions=re.findall(r"(?m)^\s*-?\s*uses:\s*([^\s#]+)",text)
    assert len(actions)==4,actions
    for action in actions:
        assert re.fullmatch(r"[a-zA-Z0-9_-]+/[a-zA-Z0-9_-]+@[a-f0-9]{40}",action),action
    assert actions.count("actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683")==2
    assert actions.count("actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020")==2
    assert "actions/setup-node@a26af69be951a213d495a4c3e4e4022e16d87065" not in actions
    guard=text.split("  permission-gate:\n",1)[1].split("  plan-only:\n",1)[0]
    assert "secrets." not in guard and "config plan" not in guard
    lines=guard.splitlines()
    start=next(i for i,line in enumerate(lines) if "name: Reject untrusted event" in line)
    run_at=next(i for i in range(start+1,len(lines)) if lines[i].strip()=="run: |")
    body=[]
    for line in lines[run_at+1:]:
        if line.strip() and not line.startswith("          "):break
        body.append(line[10:] if line.startswith("          ") else "")
    source="\n".join(body)+"\n"
    assert "case \"$TARGET:$REQUESTED_SHA\" in" in source
    base={"EVENT":"workflow_dispatch","REPO":REPO,"REF":"refs/heads/main",
          "ACTOR":"Megasoftdotnet","TRIGGERING_ACTOR":"Megasoftdotnet",
          "ATTEMPT":"1","REQUESTED_SHA":WITNESS,"TARGET":"witness"}
    def trial(changes,expected):
        with tempfile.TemporaryDirectory() as tmp:
            output=Path(tmp)/"out";output.touch()
            env={"PATH":os.environ.get("PATH","/usr/bin:/bin"),"GITHUB_OUTPUT":str(output),**base,**changes}
            run=subprocess.run(["bash","-c",source],env=env,capture_output=True,text=True,timeout=5)
            data=output.read_text()
            allowed=run.returncode==0 and "allowed=true" in data
            if expected:
                assert allowed and ("target="+env["TARGET"]) in data, (changes,run.returncode)
            else:assert not allowed, (changes,run.returncode)
    trial({},True)
    trial({"TARGET":"supervisor","REQUESTED_SHA":SUPERVISOR},True)
    for bad in [
      {"EVENT":"push"},{"EVENT":"pull_request_target"},
      {"REPO":"attacker/fake"},{"REF":"refs/heads/untrusted"},
      {"ACTOR":"unauthorized-contributor"},{"TRIGGERING_ACTOR":"other"},
      {"ATTEMPT":"2"},{"REQUESTED_SHA":"0"*40},{"REQUESTED_SHA":""},
      {"TARGET":"supervisor"},{"TARGET":"witness","REQUESTED_SHA":SUPERVISOR},
      {"TARGET":"unknown"},{"TARGET":"supervisor","REQUESTED_SHA":"0"*40},
      {"TARGET":""}
    ]:trial(bad,False)
    print("SECURITY_GATE_OK: both pinned plan targets accepted, 14 hostile contexts denied; zero secrets used")

if __name__=="__main__":
    if len(sys.argv)<2:sys.exit("usage: validate_iac_plan_security.py <workflow> [legacy unused args]")
    check(sys.argv[1])
