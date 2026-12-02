import unittest
from copy import deepcopy
import verify_public_receipt as v
from witness import SOURCE,CANDIDATE,CHECKS

def valid():
 return dict(schema="haia.dev01.public-synthetic-observations.v1",
  githubRunId="46870000001",githubCommitSha="a"*40,repository=v.REPOSITORY,
  runner="github-hosted",source_sha256=SOURCE,candidate_sha256=CANDIDATE,
  checks={k:{"status":"PASS"} for k in CHECKS},
  beforeExit=3,afterExit=0,recheckExit=0,realDockerRun=True,
  independentWitnessSigned=False,realCustomerZip=False,releaseAllowed=False)

class PublicReceiptTests(unittest.TestCase):
 def test_exact_fixed_public_receipt_is_accepted_but_not_customer_release(self):
  self.assertTrue(v.validate(valid(),v.REPOSITORY,"46870000001","a"*40))
  self.assertFalse(valid()["releaseAllowed"])
 def test_every_security_check_is_required(self):
  for check in CHECKS:
   x=valid();del x["checks"][check]
   with self.assertRaises(v.EvidenceRejected):v.validate(x,v.REPOSITORY,"46870000001","a"*40)
 def test_missing_extra_wrong_pass_value_are_rejected(self):
  for value in [None,False,"PASS",{"status":"FAIL"},{"status":"PASS","signed":True}]:
   x=valid();x["checks"]["seccomp"]=value
   with self.assertRaises(v.EvidenceRejected):v.validate(x,v.REPOSITORY,"46870000001","a"*40)
  x=valid();x["checks"]["fake"]=dict(status="PASS")
  with self.assertRaises(v.EvidenceRejected):v.validate(x,v.REPOSITORY,"46870000001","a"*40)
 def test_context_and_owner_binding_prevent_replay(self):
  for repo,run,commit in [("other/repo","46870000001","a"*40),
      (v.REPOSITORY,"other","a"*40),(v.REPOSITORY,"46870000001","b"*40)]:
   with self.assertRaises(v.EvidenceRejected):v.validate(valid(),repo,run,commit)
 def test_invalid_source_and_signature_flags_rejected(self):
  for key,value in [("source_sha256","c"*64),("candidate_sha256","d"*64),
    ("releaseAllowed",True),("independentWitnessSigned",True),
    ("realCustomerZip",True),("beforeExit",0),("afterExit",3),
    ("recheckExit",3),("runner","self-hosted")]:
   x=valid();x[key]=value
   with self.assertRaises(v.EvidenceRejected):v.validate(x,v.REPOSITORY,"46870000001","a"*40)
if __name__=="__main__":unittest.main()
