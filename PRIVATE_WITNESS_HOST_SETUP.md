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

## Preview runtime versus Staging Sandbox deletion — 2026-12-03 security review

**Do not deploy this private Witness as an end-to-end signer.** These are
distinct proof domains, not interchangeable Railway environments:

- **Preview Operator runtime**: Project `792b404f-2b20-4fce-86b4-033dc1a60bf3`,
  environment `cbec7be6-4f9e-4f4d-89ea-9a19883be7b8`. Viewer OAuth
  `project:viewer` selects exactly this project for its deployment log
  query. `deploymentLogs: FORBIDDEN` is an unresolved hard stop.
- **Sandbox create/cleanup**: Project `2ae0b71a-3c47-4658-a744-94744b8689bb`,
  environment `d87c9cf0-6ae2-4176-909f-c7cf95c09c64`. The Operator and
  Supervisor under private HAIA PR #19 use this distinct staging scope.
  Staging deletion MUST be checked by the independent Supervisor, then
  signed with its distinct Ed25519 identity and replay-checked on an
  independent persistent Witness ledger.
- **New public verifier**: `verify_supervisor_cleanup.py` validates a
  genuine signed *cleanup-only* receipt for the exact staging environment,
  owner/job/attempt/fixture/sandbox/deadline, and deliberately returns
  `executionVerified=false`, `isolationChecks22Verified=false` and
  `releaseAllowed=false`. Its `verify_and_claim_once` protects against
  receipt reuse, but neither the keys nor any provider receipt has been
  provisioned on a real trusted host.
- **Fail-closed correction**: `witness.RailwayViewer.cleanup` now refuses
  Preview OAuth inventory as proof that a Staging Sandbox was deleted.
  Do not remove this guard or substitute an empty Preview inventory.
  `witness.process` must be integrated with a separately trusted staging
  cleanup-proof provider and an authenticated Preview→Staging job binding
  before a real signed completion result is possible. Currently it is
  expected to refuse and **cannot** attest a live execution.

The signed Preview grant and the Supervisor lease also have independently
defined job bindings; their job-ID formats currently differ (Preview relay
`job_id` 24 hex vs Supervisor `jobId` 32 hex). Do not assume equality,
truncate identifiers, or create an undocumented hash mapping. Review and
sign an explicit common identity contract before activating either side.

**Until actual runtime logs or independently authenticated execution evidence,
correct cross-project binding, real VM checks, and provider deletion evidence
are proven, do not sign a successful ZIP outcome or set `releaseAllowed=true`.**

## 2026-12-03 — signed Preview/Staging binding and no-log verifier (NOT DEPLOYED)

- Preview job IDs are **24 hex**; Supervisor lease job IDs are **32 hex**. The
  independent Ed25519 `cross_scope_binding.mjs` records *both complete IDs*,
  exact attempt, approval, Owner, source/candidate and fixture digests,
  pinned Preview deployment ID, and staging lease deadline. No truncation,
  padding or guessed equivalence is accepted.
- Before the Operator can persist approval or load Sandbox SDK,
  `gateway_approved_runner.mjs` verifies the signed mapping, a *different*
  Ed25519-signed cleanup lease, and a separately signed `ARMED` receipt
  generated only after the Supervisor durable ledger was fsynced.
- The independent Staging Supervisor observes an existing named
  `dev01-<full-32-hex-attempt>` provider Sandbox exec session via
  `Sandbox.connect().sessions()` and `exec({sessionName})` **reattach**.
  It verifies a separately signed approved command digest, then signs a
  bounded output-hash observation. On failure/timeout, no session proof
  appears; cleanup still proceeds. It does NOT start new commands.
- The public `verify_split_scope_evidence.py` verifies the independent
  mapping, Staging session observation and independently signed deletion,
  exact sandbox ID, chronological ordering and an fsynced one-use receipt.
  `verify_railway_viewer.verify_pinned_preview_deployment` uses the existing
  Viewer OAuth scope to check **only Preview's pinned deployment metadata**.
  It never calls `deploymentLogs`. `split_witness_once.py` joins these on
  a separate protected non-root host, with no release or signing of success.
- **Crucial limitations:** GitHub tests sign synthetic records and verify
  cryptographic contracts, not a live provider receipt. Sandbox session output
  is guest-produced data observed through the provider; it does **not** by
  itself prove all 22 host-level isolation properties or attest Preview job
  execution. `previewExecutionVerified=false`, `isolationChecks22Verified=false`,
  `releaseAllowed=false` remain mandatory. The original log-dependent
  `private_witness_once.py` stays fail-closed with Viewer FORBIDDEN.
- Current **deployment and storage are unprovisioned**. Never place signed
  records, Ed25519 private seeds, rotated OAuth credentials or public customer
  ZIP files in this public repo or chat. Only independent public keys go into
  an approved protected trust store. This verifier is verification-only, not
  permission to run a Sandbox or merge/deploy.

## 2026-12-04 native Viewer bootstrap compatibility (review only)
The original native PKCE v4 helper requested no offline_access and discarded the refresh token. The local v5 helper runs on the Witness over a localhost SSH callback tunnel, requests exactly openid/offline_access/project:viewer, checks the selected Preview-only project and stores a native client-kind marker, client ID and token JSON in the mounted encrypted vault. No client secret is invented for native clients. The broker now explicitly supports that configuration while retaining existing confidential-client handling. Native refresh uses client_id and the refresh grant without Basic client authentication; Railway's live acceptance of this native refresh method remains unverified. A durable pending marker prevents automatic retry after uncertain native rotation. No tokens, real job, signing, deployment, or release permission are included. Existing read-only evidence and independent-host gates remain unchanged.
