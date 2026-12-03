# HAIA Developer 01 — independent signed-evidence handoff

**Review only; requires a real independent non-root Linux host.**
This implementation does not deploy a Witness host, provide credentials,
execute any ZIP, create/destroy a Sandbox, prove 22 host-level checks, change
Production, or authorize release. `releaseAllowed=false` remains mandatory.

## What is now implemented

- The signed-evidence importer (`import_signed_staging_evidence.py`) can move
  an immutable, independently signed Preview/Staging binding, a Supervisor
  provider-session observation and a Supervisor provider-deletion receipt from a
  **separate 0700 SSH/SFTP inbox** into the Witness's **private 0700 vault**.
- The importer uses `O_NOFOLLOW`, owner/mode/link checks, cryptographic
  Ed25519 verification, an **independently preapproved Owner binding** and
  `O_EXCL`/fsync writes. It refuses existing/partial imports; never
  automatically overwrites or retries uncertain evidence.
- `split_witness_once.py --verify-signed-only` checks the imported records
  and consumes the verified deletion receipt exactly once in its durable
  Witness ledger. It **does not need Railway Viewer OAuth or deploymentLogs**.
  It explicitly returns false for Preview execution, the 22 isolation checks,
  and release. For additional Preview deployment metadata, the existing
  `--verify-split-only` mode still requires protected OAuth refresh storage.
- GitHub CI verifies actual Ed25519 signatures and protected POSIX writes on
  an ephemeral test filesystem, **not on a real independent host**.

## Required external authority / trust boundary

Use a separately administered, native Linux host with protected persistent
storage, not the Worker, Railway apps, CI/Actions or WSL. Its administrator must
verify that the dedicated account and volume are separate from untrusted
execution. No paid VM is required *if an existing suitable host is available*;
otherwise this remains a hard deployment blocker.

Create vault `/var/lib/haia-private-witness` and inbox
`/var/lib/haia-private-witness-inbox` as separate directories owned by the
**same dedicated non-root Witness UID**, both mode `0700`. The files below
must be owned by that UID, mode `0600`, unique regular files (no symlinks).
Provision **only from an independently approved Owner/trust source** into the
vault:

- `binding-public-hex` — Ed25519 authority for 24-hex Preview → 32-hex
  Staging binding.
- `supervisor-evidence-public-hex` — **distinct** Ed25519 evidence key from
  the independent Supervisor's real protected Volume.
- `approved-expected-evidence.json` — separately approved exact Owner,
  Preview deployment, job/attempt, hashes, deadline and command digest in
  canonical compact sorted JSON. Never construct it from incoming receipts.

The Supervisor signing key MUST stay on the Supervisor; the Witness receives
only the pinned public key. The Owner/trust authority must securely establish
these values independently. A log message without host/volume verification is
not enough to authenticate the public key.

Transfer the **public signed receipts only** over an authorized SSH/SFTP
channel with the *host SSH key pinned ahead of time* into the inbox, using
these exact filenames:

- `cross-scope-binding.json` — separately signed Owner-approved binding.
- `staging-session.json` — signed **actual** provider reattached session
  observation, not a fabricated sample or Operator claim.
- `staging-cleanup.json` — signed **actual** Sandbox absence confirmation,
  produced only after independently verified provider deletion.

No OAuth token, signing seed, Railway Project Token, customer ZIP, or other
secret belongs in the inbox, repository, CI artifacts or chat.

## Execute on the independent Witness host only

After verifying that all independent evidence exists and the 0700/0600
permissions are correct, with the dedicated **non-root** account:

```sh
python3 import_signed_staging_evidence.py --import-once
python3 split_witness_once.py --verify-signed-only
```

Both scripts refuse if the host is Railway, GitHub Actions, WSL or a
co-located Worker. A new signed job requires an **independently reviewed fresh
Witness ledger**; the importer intentionally does not rotate keys, reset the
one-use ledger or delete/overwrite prior proof.

**Output limitation:** a successful signed-only result verifies a matching
signer-issued session observation and cleanup receipt, NOT the truth of
untrusted guest stdout, a vendor-signed host-isolation attestation, Preview
execution, or the complete 22 real isolation checks. It cannot unlock
customer uploads or `releaseAllowed`. Any absent/malformed/provider-incomplete
proof fails closed.

## Still not done

1. Provision a real separate Linux host, true approved trust anchors and the
   permanent encrypted Witness ledger. No such host has been verified here.
2. Establish an authenticated, approved **actual** Supervisor → independent
   Witness evidence-delivery path. The current code supports secure offline
   SSH/SFTP transfer and import, not unattended cross-project delivery.
3. Perform **real** Staging session observation and provider deletion;
   validate their signed receipts and test the complete User Upload →
   Sandbox → Download path independently.
4. The agreed **$2 one-shot budget** is an Owner approval, **not an enforced
   provider hard cap**. The current HAIA Sandbox spend gate still refuses
   billable creation; do not silently weaken or bypass it.

The separate Railway Witness container remains staged, and deliberately
cannot become an independent trusted host just by removing its startup guard.
