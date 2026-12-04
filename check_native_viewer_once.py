"""One-time local Viewer OAuth readiness check. No signing, execution or release."""
import argparse
import json
import os
import subprocess
import private_witness_once as broker
import oauth_refresh_store as store
import verify_railway_viewer as viewer

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--refresh-once",action="store_true",required=True)
    parser.add_argument("--deployment",required=True)
    args=parser.parse_args()
    stage="vault"
    try:
        broker.checked_root()
        if not os.path.ismount(broker.ROOT):
            raise ValueError("VAULT_NOT_MOUNTED")
        result=subprocess.run(["findmnt","-n","-o","SOURCE","-M",str(broker.ROOT)],capture_output=True,text=True,timeout=5,check=True)
        if result.stdout.strip()!="/dev/mapper/haia-witness-vault":
            raise ValueError("VAULT_SOURCE_MISMATCH")
        if not broker.UUID.fullmatch(args.deployment):
            raise ValueError("DEPLOYMENT_ID_INVALID")
        stage="config"
        client,secret=broker.oauth_config()
        if secret is not None:
            raise ValueError("NATIVE_CONFIG_REQUIRED")
        stage="refresh"
        token=store.access_token(str(broker.ROOT/"viewer-token.json"),client,secret,force_refresh=True)
        print("REFRESH_ROTATION_VERIFIED: TRUE",flush=True)
        stage="identity"
        viewer.verify_oauth_identity(token)
        stage="metadata"
        viewer.verify_pinned_preview_deployment(token,broker.PROJECT,broker.ENVIRONMENT,
            "2d441f83-24f2-4a89-9b04-3c3a458c15c3",args.deployment)
        print(json.dumps({"witness_viewer_connected":True,"preview_only_scope_verified":True,
             "preview_deployment_metadata_verified":True,"execution_verified":False,"release_allowed":False},sort_keys=True))
        return 0
    except viewer.ProbeFailure as exc:
        print("WITNESS_CHECK_BLOCKED stage="+exc.stage+" reason="+exc.reason)
    except store.OAuthBlocked as exc:
        print("WITNESS_CHECK_BLOCKED stage="+stage+" reason="+str(exc))
    except Exception:
        print("WITNESS_CHECK_BLOCKED stage="+stage)
    return 2

if __name__=="__main__":
    raise SystemExit(main())
