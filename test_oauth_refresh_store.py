"""Offline rotation tests; tokens are dummy literals, never network/CI secrets."""
import json
import os
import pathlib
import stat
import tempfile
import unittest
import oauth_refresh_store as mod

class RefreshTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory(prefix="haia-oauth-")
  self.root=pathlib.Path(self.tmp.name)
  self.root.chmod(0o700)
  self.path=self.root/"viewer-token.json"
  self.old="old-access-"+"a"*30
  self.refresh="old-refresh-"+"b"*30
  self.path.write_text(json.dumps(dict(access_token=self.old,refresh_token=self.refresh,expires_at=100)),encoding="utf-8")
  self.path.chmod(0o600)
 def tearDown(self):self.tmp.cleanup()
 def exchange(self,client,secret,token):
  self.assertEqual(token,self.refresh)
  return dict(access_token="new-access-"+"c"*30,refresh_token="new-refresh-"+"d"*30,
      token_type="Bearer",expires_in=3600,scope="openid offline_access project:viewer")
 def call(self,**kwargs):
  return mod.access_token(str(self.path),"clientid12345","clientsecret12345",now=200,exchange=kwargs.pop("exchange",self.exchange))
 def test_rotates_and_preserves_new_refresh_token(self):
  new=self.call()
  self.assertTrue(new.startswith("new-access-"))
  data=json.loads(self.path.read_text())
  self.assertEqual(data["refresh_token"],"new-refresh-"+"d"*30)
  self.assertEqual(data["expires_at"],3800)
  self.assertEqual(stat.S_IMODE(self.path.stat().st_mode),0o600)
  self.assertEqual(self.call(exchange=lambda *_:self.fail("unneeded second refresh")),new)
 def test_explicit_native_refresh_and_ambiguous_exchange_guard(self):
  def native(client,secret,token):
   self.assertIsNone(secret)
   return self.exchange(client,secret,token)
  self.assertTrue(mod.access_token(str(self.path),"clientid12345",None,now=200,exchange=native).startswith("new-access-"))
  self.assertFalse((self.root/"viewer-token.refresh-pending").exists())
  def denied(*_):
   raise mod.OAuthBlocked("OAUTH_REFRESH_DENIED")
  with self.assertRaisesRegex(mod.OAuthBlocked,"OAUTH_REFRESH_DENIED"):
   mod.access_token(str(self.path),"clientid12345",None,now=4000,exchange=denied)
  with self.assertRaisesRegex(mod.OAuthBlocked,"NATIVE_REFRESH_RECONCILIATION_REQUIRED"):
   mod.access_token(str(self.path),"clientid12345",None,now=4000,exchange=lambda *_:self.fail("ambiguous retry"))
 def test_force_refresh_preserves_real_clock_and_rotates_fresh_token(self):
  data=mod._load(self.path);data["expires_at"]=1000;mod._write_atomic(self.path,data)
  result=mod.access_token(str(self.path),"clientid12345",None,now=0,exchange=self.exchange,force_refresh=True)
  self.assertTrue(result.startswith("new-access-"))
  self.assertEqual(mod._load(self.path)["expires_at"],3600)
  with self.assertRaisesRegex(mod.OAuthBlocked,"INVALID_REFRESH_MODE"):
   mod.access_token(str(self.path),"clientid12345",None,force_refresh="yes")
 def test_reject_scope_downgrade_and_does_not_overwrite(self):
  self.assertRaisesRegex(mod.OAuthBlocked,"OAUTH_SCOPE_CHANGED",lambda:self.call(exchange=lambda *_:dict(
   access_token="new-access-"+"c"*30,refresh_token="rotated-"+"d"*30,token_type="Bearer",
   expires_in=3600,scope="openid offline_access project:member")))
  self.assertEqual(json.loads(self.path.read_text())["refresh_token"],self.refresh)
 def test_reject_symlink_and_permissive_mode(self):
  self.path.chmod(0o644)
  self.assertRaisesRegex(mod.OAuthBlocked,"UNSAFE_TOKEN_FILE",self.call)
  self.path.unlink()
  outside=self.root/"shadow.json";outside.write_text("{}");outside.chmod(0o600)
  self.path.symlink_to(outside)
  self.assertRaisesRegex(mod.OAuthBlocked,"UNSAFE_TOKEN_FILE",self.call)
 def test_missing_store_does_not_make_credentials(self):
  self.path.unlink()
  self.assertRaisesRegex(mod.OAuthBlocked,"CREDENTIAL_STORE_NOT_PROVISIONED",self.call)
 def test_reject_unexpected_response_and_never_expose_secret(self):
  try:
   self.call(exchange=lambda *_:{"error":"secret password is invalid"})
  except mod.OAuthBlocked as ex:
   self.assertEqual(str(ex),"OAUTH_REFRESH_REPLY_INVALID")
   self.assertNotIn("password",str(ex))
  else:self.fail("should fail")
 def test_fails_with_public_directory(self):
  self.root.chmod(0o755)
  self.assertRaisesRegex(mod.OAuthBlocked,"UNSAFE_TOKEN_DIRECTORY",self.call)
 def test_hardlinked_token_file_never_read_or_rotated(self):
  other=self.root/"other-token.json"
  os.link(self.path,other)
  self.assertRaisesRegex(mod.OAuthBlocked,"UNSAFE_TOKEN_FILE",self.call)
 def test_existing_public_lock_file_denied_without_chmod(self):
  lock=self.root/"viewer-token.lock"
  lock.write_text("bad")
  lock.chmod(0o644)
  self.assertRaisesRegex(mod.OAuthBlocked,"UNSAFE_TOKEN_LOCK",self.call)
  self.assertEqual(stat.S_IMODE(lock.stat().st_mode),0o644)
 def test_symlinked_token_file_denied_before_read(self):
  target=self.root/"outside.json"
  target.write_text(self.path.read_text())
  target.chmod(0o600)
  self.path.unlink()
  self.path.symlink_to(target)
  self.assertRaisesRegex(mod.OAuthBlocked,"UNSAFE_TOKEN_FILE",self.call)
if __name__=="__main__":unittest.main()
