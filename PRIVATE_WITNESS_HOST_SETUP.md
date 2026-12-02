# HAIA Private Witness — protected independent-host staging (2026-12-02)

**REVIEW ONLY, NOT RUNNING.** This public repository contains no user ZIP, Worker source, secrets, credentials or private signature seed. Do not put any of those into GitHub Issues, PRs, workflows, CI artifacts, or this chat. This is an independent PUBLIC-SYNTHETIC-FIXTURE verifier until a separate private customer-job attestation implementation and trusted host have passed acceptance.

## Host and key separation

- Use a **different independent Linux VM from the untrusted-code Worker VM**, under a dedicated unprivileged account, NOT Railway app/operator containers, GitHub Actions, WSL or nested containers. Host operator must verify this with provider evidence; the local negative checks are not cryptographic cloud attestation.
- The directory `/var/lib/haia-private-witness` must exist on **persistent encrypted storage**, owned by that account and mode `0700`, with filenames and *actual secret values* placed locally and protected mode `0600`:
  - `oauth-client-id`, `oauth-client-secret`;
  - `viewer-token.json` with exactly `access_token`, `refresh_token`, `expires_at`; no token should appear in commands or terminal logs;
  - `approved-grant.json` (public signed synthetic grant only), `approved-deployment-id` (exact UUID), `grant-public-hex`;
  - `signer-seed-hex`, `signer-public-hex` generated **on that host only** by `provision_private_witness_keys.py` after explicit approval.
- Ed25519 private signing seed stays on the Witness host; **never** give the key to Worker/Preview/GitHub. The nonsecret verifying public key can be distributed through an independently reviewed trust channel.
- Do not recreate an existing OAuth authorization. The provided token store is **not automatically available** through an OAuth Viewer connection; first securely recover/import the actual existing refresh token from the trusted operator's store. If unavailable, keep the Witness disabled and request the minimum necessary Owner action.
- The refresh broker locks and atomically fsyncs the latest rotated token (Railway refresh tokens are rotated); it rejects symlinks, hardlinks, unsafe permissions, scope changes and invalid replies. See `oauth_refresh_store.py` and the offline tests.

## Execution

Run only from the dedicated Witness host, manually, once:
`python3 private_witness_once.py --run-once`

The command returns only a fixed success/failure status. It requires: protected storage, a refreshed `project:viewer` token, exact Preview-only project selection, OAuth identity, readable deployment logs, scoped synthetic grant, independently checked runtime+cleanup evidence, and signed ack from the existing Preview backend. **With current Railway `deploymentLogs` FORBIDDEN, the real broker stays fail-closed.**

The manual Public GitHub Witness workflow is separate, synthetic-only, and does not contain a durable rotated token. No unattended GitHub-hosted refresh-token rotation is allowed.

## Safety and billing

- Neither script allocates a VM, executes any customer ZIP, changes Railway, starts a Worker, grants release or incurs per-job compute by itself.
- Dedicated private host and Worker host are still unprovisioned/unverified. The user-approved dollar cap of **$0.50 per test and 300 seconds** must be enforced by the provider before any paid private execution.
- Historical 22/22 Docker checks and public Sigstore provenance cannot substitute for a real independent microVM attestation for a specific customer Owner, job, attempt and ZIP.
- Existing HAIA Draft PR #19 remains the caller of the independent private evidence verifier; no production merge and `releaseAllowed=false`.

## Safe offline verification

```bash
python3 -m unittest -v test_oauth_refresh_store test_private_witness_once test_provision_private_witness_keys
```

CI is restricted to mock credentials and synthetic fixtures. The Witness PR is Draft; check CI status rather than claiming it passed when GitHub's $0 usage budget blocks runners.
