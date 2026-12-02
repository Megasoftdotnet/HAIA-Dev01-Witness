"""HAIA Dev01 free public *fixed fixture* sandbox diagnostic.

This cannot accept uploaded/untrusted ZIPs, execute HAIA private source, access
Railway, publish an artifact or authorize release. The only code permitted in
Docker is the two pinned public calculator archives from independent witness.
Test results are local observations, NOT a signed external attestation.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import zipfile
from io import BytesIO

from witness import reviewed_fixture, SOURCE, CANDIDATE, CHECKS

IMAGE = ("python@sha256:"
         "081075da77b2b55c23c088251026fb69a7b2bf92471e491ff5fd75c192fd38e5")
EXACT_IMAGE_DIGEST = IMAGE.split(":")[-1]
EXPECTED_REPO = "Megasoftdotnet/HAIA-Dev01-Witness"
MAX_TIME = 300
CONFIG = [
    "--network", "none", "--user", "65534:65534",
    "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
    "--read-only", "--pids-limit", "64", "--memory", "256m",
    "--memory-swap", "256m", "--cpus", "0.5",
    "--ipc", "private", # PID namespace is private by Docker default
    "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=16m",
]
CHECK_NAMES = frozenset(CHECKS)
RUN_TESTS = (
    "import os,sys,unittest\n"
    "sys.path.insert(0,os.getcwd())\n"
    "suite=unittest.defaultTestLoader.discover('tests',pattern='test_*.py')\n"
    "r=unittest.TextTestRunner(stream=open(os.devnull,'w')).run(suite)\n"
    "print('HAIA_CASES='+str(r.testsRun)+';ERRORS='+str(len(r.errors))+';FAILURES='+str(len(r.failures)))\n"
    "sys.exit(0 if r.wasSuccessful() else 3)\n"
)
# Only the fixed preflight program is allowed to run before any project code.
PRECHECK = r"""
import json, os, socket, pathlib, errno
def status(k):
 for line in pathlib.Path('/proc/self/status').read_text().splitlines():
  if line.startswith(k+':'): return line.split(':',1)[1].strip().split()[0]
 return ''
def blocked_socket(host,port):
 try:
  s=socket.socket(); s.settimeout(0.5); s.connect((host,port)); s.close()
  return False
 except (OSError,TimeoutError): return True
nets=[a.strip().split(':')[0] for a in pathlib.Path('/proc/net/dev').read_text().splitlines()[2:]]
try:
 socket.getaddrinfo('preview.railway.internal',8080)
 dns_denied=False
except socket.gaierror: dns_denied=True
try:
 pathlib.Path('/etc/haia-untrusted-write-probe').write_text('bad')
 readonly=False
except (OSError,PermissionError): readonly=True
mem=pathlib.Path('/sys/fs/cgroup/memory.max')
cpu=pathlib.Path('/sys/fs/cgroup/cpu.max')
pids=pathlib.Path('/sys/fs/cgroup/pids.max')
try:
 quota,period=(cpu.read_text().strip().split() if cpu.exists() else ['max','100000'])
 cpu_ok=quota!='max' and int(quota)/int(period)<=0.52
except (OSError,ValueError): cpu_ok=False
out={
 'uid':os.getuid()==65534,
 'network_interfaces': nets==['lo'],
 'public_tcp':blocked_socket('1.1.1.1',443),
 'private_dns':dns_denied,
 'private_tcp':blocked_socket('10.10.10.10',8080),
 'capabilities':int(status('CapEff') or '1',16)==0,
 'no_new_privileges':status('NoNewPrivs')=='1',
 'seccomp':status('Seccomp')=='2',
 'root_readonly':readonly,
 'host_canary':not pathlib.Path('/run/haia-host-canary').exists(),
 'docker_socket':not pathlib.Path('/var/run/docker.sock').exists(),
 'secret_env':not any(k.startswith(('GITHUB_','RAILWAY_','ACTIONS_')) or 'TOKEN' in k or 'SECRET' in k for k in os.environ),
 'memory':mem.exists() and mem.read_text().strip()!='max' and int(mem.read_text().strip())<=268435456,
 'cpu':cpu_ok,
 'pids':pids.exists() and pids.read_text().strip()!='max' and int(pids.read_text().strip())<=64
}
print(json.dumps(out,sort_keys=True,separators=(',',':')))
"""
# NOTE: preflight cannot claim these items without Docker HostConfig inspection.
HOST_ONLY = {"docker_daemon","isolated_vm","tmpfs","privileged_policy","wall_timeout","cleanup","guest_exit"}
def sha(x):
    return hashlib.sha256(x).hexdigest()
def call(argv, timeout=15, allowed=(0,)):
    p=subprocess.run(argv,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                     text=True,timeout=timeout,check=False)
    if p.returncode not in allowed:
        # Trusted Docker CLI diagnostic only: redact non-alphanumeric material.
        category=re.sub(r"[^A-Za-z0-9 .,_:/()=-]", "?", p.stderr[:1800])
        raise RuntimeError("COMMAND_FAILED: "+argv[0]+" "+argv[1]+" code="+str(p.returncode)+" detail="+category)
    if len(p.stdout)>32000: raise RuntimeError("OUTPUT_TOO_LARGE")
    return p
def safe_extract(raw,destination):
    with zipfile.ZipFile(BytesIO(raw)) as z:
        if sorted(z.namelist())!=["src/calc.py","tests/test_calc.py"]:
            raise RuntimeError("PUBLIC_FIXTURE_ENTRY_MISMATCH")
        for info in z.infolist():
            if info.file_size>4096 or not re.fullmatch(r"(?:src/calc|tests/test_calc)\.py",info.filename):
                raise RuntimeError("PUBLIC_FIXTURE_UNSAFE")
            target=destination/info.filename
            target.parent.mkdir(parents=True,exist_ok=True)
            target.write_bytes(z.read(info))
            target.chmod(0o644)
def docker_base(name):
    return (["docker","run","--name",name]+CONFIG+[IMAGE])
def docker_inspect(name):
    return json.loads(call(["docker","inspect",name],allowed=(0,)).stdout)[0]
def make_container(name,command,work=None):
    argv=["docker","create","--name",name]+CONFIG
    if work is not None: argv+=["--mount","type=bind,source="+str(work)+",target=/work,readonly","--workdir","/work"]
    argv +=[IMAGE]+command
    call(argv,timeout=15)
def run_container(name):
    r=call(["docker","start","-a",name],timeout=18,allowed=(0,3))
    return r.returncode,r.stdout.strip()
def destroy(name):
    subprocess.run(["docker","rm","-f",name],stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL,check=False,timeout=8)
def main():
    if (os.getenv("GITHUB_REPOSITORY")!=EXPECTED_REPO or
        os.getenv("RUNNER_ENVIRONMENT")!="github-hosted" or
        os.getenv("GITHUB_EVENT_NAME") not in ("pull_request","push") or
        os.getenv("GITHUB_RUN_ID","").isdigit() is False):
        raise RuntimeError("FREE_PUBLIC_STANDARD_RUNNER_NOT_VERIFIED")
    # This workflow MUST NOT be used with customer input or with private repos.
    if len(sys.argv)!=1 or os.getenv("HAIA_CUSTOMER_ZIP"):
        raise RuntimeError("CUSTOMER_SOURCE_DISABLED")
    start=time.monotonic()
    evidence={key:False for key in CHECK_NAMES}
    names=["haia-dev01-check-"+os.getenv("GITHUB_RUN_ID"),
           "haia-dev01-before-"+os.getenv("GITHUB_RUN_ID"),
           "haia-dev01-after-"+os.getenv("GITHUB_RUN_ID"),
           "haia-dev01-recheck-"+os.getenv("GITHUB_RUN_ID"),
           "haia-dev01-timeout-"+os.getenv("GITHUB_RUN_ID")]
    tmp=None
    try:
        evidence["docker_daemon"]=bool(call(["docker","info","--format","{{.ServerVersion}}"]).stdout.strip())
        evidence["isolated_vm"]=os.getenv("RUNNER_ENVIRONMENT")=="github-hosted"
        # Docker image must be fully content-pinned; no floating tag.
        call(["docker","pull",IMAGE],timeout=90)
        info=json.loads(call(["docker","image","inspect",IMAGE]).stdout)[0]
        if not any(EXACT_IMAGE_DIGEST in x for x in info.get("RepoDigests",[])):
            raise RuntimeError("CONTAINER_DIGEST_NOT_VERIFIED")
        tmp=tempfile.TemporaryDirectory(prefix="haia-public-")
        root=Path(tmp.name); root.chmod(0o755) # pinned PUBLIC fixture; uid 65534 may traverse read-only mount
        before,after=reviewed_fixture()
        if sha(before)!=SOURCE or sha(after)!=CANDIDATE: raise RuntimeError("PINNED_ZIP_HASH_INVALID")
        # Preflight executes only fixed, reviewed detector, never the project.
        make_container(names[0],["python3","-I","-B","-c",PRECHECK])
        cfg=docker_inspect(names[0]).get("HostConfig",{})
        evidence["privileged_policy"]=cfg.get("Privileged") is False and cfg.get("NetworkMode")=="none" and cfg.get("IpcMode")=="private" and cfg.get("PidMode") in ("","private")
        evidence["root_readonly"]=cfg.get("ReadonlyRootfs") is True
        evidence["pids"]=cfg.get("PidsLimit")==64
        evidence["memory"]=0<cfg.get("Memory",0)<=268435456
        evidence["cpu"]=0<cfg.get("NanoCpus",0)<=500000000
        evidence["tmpfs"]=isinstance(cfg.get("Tmpfs"),dict) and "/tmp" in cfg["Tmpfs"] and "noexec" in cfg["Tmpfs"]["/tmp"]
        ret,out=run_container(names[0])
        if ret!=0:raise RuntimeError("PRECHECK_FAILED")
        guest=json.loads(out)
        expected_guest=set(CHECK_NAMES)-HOST_ONLY
        if not expected_guest.issubset(set(guest)):raise RuntimeError("PRECHECK_INCOMPLETE")
        for k in expected_guest:evidence[k]=guest[k] is True
        if not all(v for k,v in evidence.items() if k not in ("guest_exit","wall_timeout","cleanup")):
            raise RuntimeError("UNTRUSTED_CODE_PRECHECK_DENIED")
        # Verify timeout and forced cleanup work *before* executing fixed fixture.
        make_container(names[4],["python3","-I","-B","-c","import time;time.sleep(30)"])
        try:
            subprocess.run(["docker","start","-a",names[4]],timeout=2,check=False,
                           capture_output=True,text=True)
            evidence["wall_timeout"]=False
        except subprocess.TimeoutExpired:
            destroy(names[4])
            q=call(["docker","ps","-aq","--filter","name=^/"+names[4]+"$"])
            evidence["wall_timeout"]=q.stdout.strip()==""
        if not evidence["wall_timeout"]:raise RuntimeError("WALL_TIMEOUT_NOT_ENFORCED")
        for label,raw,expected_status,cases,name in [
            ("before",before,3,1,names[1]),
            ("after",after,0,3,names[2]),
            ("recheck",after,0,3,names[3])
        ]:
            folder=root/label; folder.mkdir(mode=0o755)
            safe_extract(raw,folder)
            make_container(name,["python3","-I","-B","-c",RUN_TESTS],folder)
            ret,out=run_container(name)
            if ret!=expected_status or out!=("HAIA_CASES="+str(cases)+";ERRORS="+("1" if label=="before" else "0")+";FAILURES=0"):
                raise RuntimeError("RED_GREEN_RECHECK_FAILED_"+label.upper())
            print("HAIA_SYNTHETIC_PHASE="+label+" exit="+str(ret)+" cases="+str(cases)+" zip_sha256="+sha(raw))
        evidence["guest_exit"]=True
    finally:
        for name in names:destroy(name)
        evidence["cleanup"]=all(call(["docker","ps","-aq","--filter","name=^/"+n+"$"]).stdout.strip()=="" for n in names)
        if tmp:tmp.cleanup()
    if time.monotonic()-start>MAX_TIME:raise RuntimeError("WALL_TIME_EXCEEDED")
    if not CHECK_NAMES==set(evidence) or len(evidence)!=22 or not all(evidence.values()):
        print("HAIA_ISOLATION_DENIED "+json.dumps({k:v for k,v in evidence.items() if not v},sort_keys=True))
        raise RuntimeError("ISOLATION_22_NOT_ATTESTED")
    # Fixed public, test-only digest. No private execution, no key, no release.
    payload={"schema":"haia.dev01.public-synthetic-observations.v1",
             "githubRunId":os.environ["GITHUB_RUN_ID"],
             "checks":{k:{"status":"PASS"} for k in sorted(evidence)},
             "source_sha256":SOURCE,"candidate_sha256":CANDIDATE,
             "beforeExit":3,"afterExit":0,"recheckExit":0,
             "realDockerRun":True,"independentWitnessSigned":False,
             "realCustomerZip":False,"releaseAllowed":False,
             "githubCommitSha":os.environ.get("GITHUB_SHA",""),
             "repository":EXPECTED_REPO,"runner":"github-hosted"}
    data=json.dumps(payload,sort_keys=True,separators=(",",":"))
    print("HAIA_22_REAL_DOCKER_CHECKS_PASS="+str(len(evidence)))
    print("HAIA_PUBLIC_SYNTHETIC_RECEIPT_SHA256="+sha(data.encode()))
    # The public receipt is a harmless, no-secret handoff to a separate job.
    # It is never an authorization to run user ZIPs or release HAIA code.
    output=os.environ.get("GITHUB_OUTPUT")
    if not output:raise RuntimeError("GITHUB_OUTPUT_REQUIRED")
    raw=(data+"\\n").encode()
    with open(output,"a",encoding="utf-8") as fp:
        fp.write("receipt_b64="+base64.b64encode(raw).decode("ascii")+"\\n")
    # No file/artifact or signing key is copied into Docker; separate job verifies.
if __name__=="__main__":
    try:main()
    except (OSError,ValueError,RuntimeError,subprocess.TimeoutExpired,json.JSONDecodeError) as e:
        print("HAIA_SYNTHETIC_NOT_ATTESTED error="+type(e).__name__+":"+str(e)[:1500],file=sys.stderr)
        sys.exit(2)
