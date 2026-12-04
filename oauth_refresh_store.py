"""Private durable Railway OAuth refresh-token rotation, NEVER used in untrusted jobs.

Use only in a trusted long-lived credential broker with protected persistent
storage. GitHub hosted Actions filesystems are ephemeral; DO NOT run this
with a GitHub environment secret then discard the rotated refresh token.
"""
import base64
import fcntl
import http.client
import json
import os
from pathlib import Path
import ssl
import stat
import tempfile
import time
from urllib.parse import urlencode

HOST="backboard.railway.com"
OAUTH_PATH="/oauth/token"
REQUIRED=frozenset(("openid","offline_access","project:viewer"))
FORBIDDEN=frozenset(("project:member","workspace:member","workspace:admin"))
MAX=16384

class OAuthBlocked(ValueError):
    """Error messages deliberately never contain secrets or provider responses."""
    pass

def _load(path):
    # O_NOFOLLOW plus fstat on the SAME descriptor closes lstat/open races.
    # The whole parent token directory must also be private to the broker UID.
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    except FileNotFoundError:
        raise OAuthBlocked("CREDENTIAL_STORE_NOT_PROVISIONED") from None
    except OSError:
        raise OAuthBlocked("UNSAFE_TOKEN_FILE") from None
    try:
        st=os.fstat(fd)
        if (not stat.S_ISREG(st.st_mode) or st.st_nlink!=1
                or st.st_mode&0o077 or st.st_uid!=os.getuid()
                or st.st_size>MAX):
            raise OAuthBlocked("UNSAFE_TOKEN_FILE")
        with os.fdopen(fd,"rb",closefd=False) as file:
            raw=file.read(MAX+1)
    finally:
        os.close(fd)
    if len(raw)>MAX:raise OAuthBlocked("TOKEN_FILE_TOO_LARGE")
    try:data=json.loads(raw)
    except (UnicodeError,ValueError):raise OAuthBlocked("TOKEN_FILE_INVALID") from None
    if (type(data) is not dict or set(data)!={"access_token","refresh_token","expires_at"}
        or not all(type(data[k]) is str and len(data[k])>=24 for k in ("access_token","refresh_token"))
        or type(data["expires_at"]) is not int):
        raise OAuthBlocked("TOKEN_FILE_INVALID")
    return data

def _write_atomic(path,data):
    root=path.parent
    fd,tmp=tempfile.mkstemp(prefix=".railway-oauth-",dir=root)
    try:
        os.fchmod(fd,0o600)
        with os.fdopen(fd,"wb") as stream:
            stream.write(json.dumps(data,separators=(",",":"),sort_keys=True).encode())
            stream.flush();os.fsync(stream.fileno())
        os.replace(tmp,path)
        dfd=os.open(root,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(dfd)
        finally:os.close(dfd)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)

def _exchange(client_id,client_secret,refresh):
    # Standard Railway confidential-client refresh grant (HTTP Basic auth).
    tls=ssl.create_default_context();tls.minimum_version=ssl.TLSVersion.TLSv1_2
    conn=http.client.HTTPSConnection(HOST,443,timeout=12,context=tls)
    headers={"Content-Type":"application/x-www-form-urlencoded",
             "Accept":"application/json","Cache-Control":"no-store"}
    fields={"grant_type":"refresh_token","refresh_token":refresh}
    if client_secret is None:
        # Explicit native/public client; never invent a client secret.
        # Railway native refresh compatibility must be verified on the live host.
        fields["client_id"]=client_id
    else:
        auth=base64.b64encode((client_id+":"+client_secret).encode()).decode()
        headers["Authorization"]="Basic "+auth
    body=urlencode(fields)
    try:
        conn.request("POST",OAUTH_PATH,body=body,headers=headers)
        response=conn.getresponse()
        raw=response.read(MAX+1)
        if response.status!=200 or len(raw)>MAX:raise OAuthBlocked("OAUTH_REFRESH_DENIED")
        try:return json.loads(raw)
        except (UnicodeError,ValueError):raise OAuthBlocked("OAUTH_REFRESH_INVALID") from None
    except (OSError,TimeoutError):
        raise OAuthBlocked("OAUTH_REFRESH_UNAVAILABLE") from None
    finally:conn.close()

def access_token(store,client_id,client_secret,*,now=None,exchange=_exchange,force_refresh=False):
    """Single-flight rotation under a persistent lock. Return only after fsync."""
    if type(force_refresh) is not bool:
        raise OAuthBlocked("INVALID_REFRESH_MODE")
    now=int(time.time()) if now is None else int(now)
    if not (type(client_id) is str and 8<=len(client_id)<=256
            and (client_secret is None or
                 (type(client_secret) is str and 8<=len(client_secret)<=1024))):
        raise OAuthBlocked("OAUTH_CLIENT_CONFIG_REQUIRED")
    path=Path(store)
    if (not path.is_absolute() or ".." in path.parts or path.name!="viewer-token.json"):
        raise OAuthBlocked("TOKEN_STORE_PATH_REJECTED")
    try:
        root_st=os.lstat(path.parent)
        if (not stat.S_ISDIR(root_st.st_mode) or root_st.st_uid!=os.getuid()
            or root_st.st_mode&0o077):
            raise OAuthBlocked("UNSAFE_TOKEN_DIRECTORY")
        lockpath=path.parent/"viewer-token.lock"
        lockfd=os.open(lockpath,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        try:
            lock_st=os.fstat(lockfd)
            if (not stat.S_ISREG(lock_st.st_mode) or lock_st.st_nlink!=1
                    or lock_st.st_uid!=os.getuid() or lock_st.st_mode&0o077):
                raise OAuthBlocked("UNSAFE_TOKEN_LOCK")
            fcntl.flock(lockfd,fcntl.LOCK_EX)
            data=_load(path)
            pending=path.parent/"viewer-token.refresh-pending"
            if client_secret is None:
                try:
                    pending.lstat()
                except FileNotFoundError:
                    pass
                else:
                    raise OAuthBlocked("NATIVE_REFRESH_RECONCILIATION_REQUIRED")
            if not force_refresh and data["expires_at"]-now>120:return data["access_token"]
            if client_secret is None:
                # No automatic reuse after an ambiguous native refresh.
                marker=os.open(pending,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
                try: os.fsync(marker)
                finally: os.close(marker)
                dfd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
                try: os.fsync(dfd)
                finally: os.close(dfd)
            reply=exchange(client_id,client_secret,data["refresh_token"])
            if (type(reply) is not dict or type(reply.get("access_token")) is not str
                or len(reply["access_token"])<24 or type(reply.get("refresh_token")) is not str
                or len(reply["refresh_token"])<24 or reply.get("token_type")!="Bearer"
                or type(reply.get("expires_in")) is not int
                or not 120<=reply["expires_in"]<=7200 or type(reply.get("scope")) is not str):
                raise OAuthBlocked("OAUTH_REFRESH_REPLY_INVALID")
            scopes=frozenset(reply["scope"].split())
            if not REQUIRED.issubset(scopes) or FORBIDDEN.intersection(scopes) or (
                    client_secret is None and scopes != REQUIRED):
                raise OAuthBlocked("OAUTH_SCOPE_CHANGED")
            rotated={"access_token":reply["access_token"],
                     "refresh_token":reply["refresh_token"],
                     "expires_at":now+reply["expires_in"]}
            _write_atomic(path,rotated)
            confirmed=_load(path)
            if confirmed!=rotated:raise OAuthBlocked("OAUTH_ROTATION_READBACK_FAILED")
            if client_secret is None:
                pending.unlink()
                dfd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
                try: os.fsync(dfd)
                finally: os.close(dfd)
            return rotated["access_token"]
        finally:
            fcntl.flock(lockfd,fcntl.LOCK_UN);os.close(lockfd)
    except FileNotFoundError:
        raise OAuthBlocked("CREDENTIAL_STORE_NOT_PROVISIONED") from None
