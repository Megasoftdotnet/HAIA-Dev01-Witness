# HAIA Dev01 Witness — public independent verification

This repository contains *only* independently written witness code, the deterministic public calculator test fixture, GitHub Actions workflows and offline tests. It includes **no customer ZIPs, HAIA private source checkout, signing seed, Worker credentials, or Railway token**.

## Current status

- Public GitHub-hosted runner executes offline unit tests on each push.
- Manual one-shot workflow is installed but **not activated**.
- Do not claim Developer 01 live ZIP end-to-end ready until separately verified.
- The witness currently verifies **only a pinned public calculator fixture**, not arbitrary customer projects.
- Neither workflow launches a Railway Sandbox or deploys to Production.

## Current GitHub protection: verified 30 November 2026

The Owner has configured environment **dev01-witness-preview** with a five-minute deployment wait timer, branch restriction to **main**, and no administrator bypass. Repository rule **protect-witness-main** is **Active**, targets **main**, requires a PR and GitHub Actions **verify** CI, blocks deletion and force pushes, and has no bypass actors. **Required reviewers are NOT configured** because the Owner has no second human reviewer, and the PR rule has 0 approvals.

This means the Owner can manually initiate and approve the witness *alone*. The timer and required CI do **not** constitute independent human review. The Owner/admin can modify their own repo and settings, so the operational trust boundary is GitHub-hosted Actions vs Railway Worker, not two independent people. Do not represent this as human-independent governance.

The separate manual verification workflow must refuse dispatch until **OWNER_MANUAL_GATE_ARMED=YES_OWNER_MANUAL_ONLY** is set as an environment variable. The Owner must also type **SYNTHETIC_ONLY_NO_WORKER_START** as a run input. These are explicit Owner intent controls, *not* independent evidence or replacement for a signed grant. The witness also rejects a grant ID different from the dispatch input, requires a separately signed exact-job grant and read-only provider evidence. The timer does not issue or authorize a Worker budget.

**Do not arm the manual gate or add private signing keys or provider tokens until** there is a verified distinct grant authority, truly read-only Viewer credential, matching Backend public key, and a fresh approved job. A previous spent $0.25 approval is not reusable. No Railway new run is authorized by these settings.

## Eventually required environment secrets (NOT configured)

- WITNESS_SIGNER_SEED_HEX: unique Ed25519 32-byte signer seed; 64 lowercase hex characters, generated outside Railway. Never share private seed in chat or commit.
- WITNESS_SIGNER_PUBLIC_HEX: matching Ed25519 public key, 64 lowercase hex characters.
- GRANT_AUTHORITY_PUBLIC_HEX: different independent, authorized grant signer public key.
- RAILWAY_READONLY_VIEWER_TOKEN: genuinely read-only Railway viewer credential restricted to Preview logs and Sandbox inventory. Do not substitute Worker or project deploy credentials.

Required public environment variables (no secrets):
- PREVIEW_PROJECT_ID
- PREVIEW_ENVIRONMENT_ID
- PREVIEW_OPERATOR_ID

Before running, the HAIA Preview Backend must trust the matching result signer **public** key and durably reject reused, mismatched or cross-Owner grants. Verify live read-only Railway GraphQL query contracts, which are NOT proved by mock tests.

## Manual one-shot after fresh signed Owner approval

Once the owner separately approves a fresh bounded Railway synthetic attempt and a valid signed grant has been issued, manually dispatch **HAIA Owner-authorized synthetic witness — manual** from branch **main** and enter the explicit synthetic-only Owner confirmation. The inputs are public grant ID, public signed grant JSON (do not paste any secret, password or customer data), and an actual pinned Railway deployment UUID.

The witness rebuilds and independently tests only a known public sample (original RED → corrected GREEN → GREEN recheck), validates actual Operator event + 22 diagnostic checks + full Sandbox destruction, signs at most one evidence receipt, and delivers only to the pinned Preview Backend. Unknown acknowledgement is NOT permission to replay.

## Cost and limitations

Standard GitHub-hosted Linux Actions runners for public repos have no per-minute cost. A new Railway Worker/Sandbox is separate and might incur charges; it requires prior explicit approval. No billable Worker operations are automatically triggered here.

**Developer 01 remains unverified for real projects** until an actual Owner ZIP upload, independent Worker execution, one accepted result, same-Owner SHA-256-checked download, replay/wrong-owner rejection and cleanup are observed.

No Production deploy, branch merge in HAIA, or automatic budget authorization is performed by these files.

## Railway Viewer read-only verification (Owner OAuth consent confirmed; logs API denied)

A separate, explicitly authorized OAuth access token with **project:viewer** scope (restricted to HAIA Preview) is required. Railway documents that this scope maps to Viewer: permitted to read project information, unable to deploy or inspect environment variables. Standard Railway **account tokens** and **project deployment tokens** are NOT substitutes. A project token also uses the Project-Access-Token header rather than the Bearer authentication expected here.

The manual GitHub workflow **Verify Railway Viewer read access** runs only read queries for the exact Operator's deployment list, at most two deployment log records and one page of sandbox inventory. All response content is discarded instead of printed. The workflow cannot create or destroy a Sandbox. Offline mocks test the read-only query structure. A green read-only probe proves read accessibility; project:viewer scope must ALSO be corroborated in Railway OAuth authorization settings and the actual authorization consent.

**Status as of 2026-12-02:** The Owner showed the Railway Authorized Apps page for **HAIA-Dev01-ReadOnly-Witness**, with `project:viewer` and **Selected projects → HAIA PR250 Isolated Preview ONLY**. The OAuth authorization is confirmed; do not ask the Owner to repeat these steps merely because the logs query fails. The GitHub-hosted read-only workflow on 2026-12-01 verified OAuth project/deployment access and Sandbox inventory, but its `deploymentLogs` GraphQL query returned `FORBIDDEN`: `VIEWER_ACCESS_ONLY_LOGS_DENIED_NO_EXECUTION_ATTESTATION__WITNESS_EXECUTION_STILL_UNVERIFIED`. This is **not** a valid runtime execution attestation. An OAuth access token may expire independently of the still-active authorization, and the current token freshness / refresh flow has NOT been established. **Do not upgrade the witness to `workspace:member`, copy secrets, start a Sandbox, or sign a receipt to work around the provider restriction.** The next engineering task is a genuinely independent, provider-supported read-only execution-evidence path; keep manual witness disabled until verified.

Railway OAuth access tokens expire after about an hour. Long-term background use requires an independently protected refresh-token flow with token rotation; do NOT paste authorization codes, access/refresh tokens, or client secrets into chat or GitHub repository files. Provisioning the OAuth app, callback and token storage is a separate setup task. The Owner-manual witness remains disabled.

## Free isolated GitHub synthetic ZIP proof (2026-12-02)

- **Repository must remain PUBLIC** (`Megasoftdotnet/HAIA-Dev01-Witness`); the real `Megasoftdotnet/HAIA` repository is PRIVATE and is intentionally not used for this free test.
- `.github/workflows/public-synthetic.yml` uses **standard GitHub-hosted ubuntu-24.04**, never a larger/self-hosted runner, has a **5-minute full-job ceiling**, does not upload artifacts or cache, and never triggers Railway or cloud deployments. Standard hosted compute on public repos is free per current GitHub documentation. GitHub account-specific billing/storage balance is NOT visible through this integration; workflow avoids uploads.
- Only the exact public `SOURCE` and `CANDIDATE` calculator ZIP fixtures from `witness.py` are allowed. It rejects customer ZIP inputs. Docker image is digest-pinned, with no network, UID 65534, root read-only, no capabilities, no-new-privileges, default seccomp, CPU 0.5, RAM 256MB, PID 64, private IPC, tmpfs, wall-clock timeout and forced cleanup. The trusted orchestrator measures 22 concrete Docker/guest checks before marking the public fixed job successful.
- Three real Docker executions are required: `before` fails, `after` passes, `recheck` passes; check all run logs for `HAIA_SYNTHETIC_PHASE` and `HAIA_22_REAL_DOCKER_CHECKS_PASS=22`.
- A separate main-branch-only GitHub job reconstructs the fixed public manifest and checks the prior job's SHA-256. It creates a GitHub/Sigstore OIDC-backed provenance attestation with `actions/attest` and verifies that attestation with `gh attestation verify`. **This signature proves provenance of the fixed manifest only.** It cannot attest that a compromised Docker host measured the runtime correctly, that a private HAIA execution occurred, or that any user ZIP is safe. `releaseAllowed=false` remains mandatory.
- No private HAIA source or credentials, customer payloads, Railway Secrets, witness signing seed or Production information is used in the container.

## OAuth refresh-token credential broker (implementation available, NOT provisioned)

- Railway's official refresh grant uses `POST https://backboard.railway.com/oauth/token`, confidential-client HTTP Basic authentication, `grant_type=refresh_token` and the previous refresh token. The provider rotates refresh tokens; it is **unsafe** to run rotation on disposable GitHub Actions filesystem.
- `oauth_refresh_store.py` implements a fail-closed, file-locked, atomically durable refresh with TLS validation, scope verification and readback; `verify_railway_viewer.py` can consume it **only** when executed on a trusted, long-lived broker with a private persistent path `HAIA_VIEWER_OAUTH_TOKEN_STORE=/absolute/private/viewer-token.json`, together with `RAILWAY_OAUTH_CLIENT_ID` and `RAILWAY_OAUTH_CLIENT_SECRET`. The directory must be owned by the broker and mode 0700; the JSON file must be mode 0600, with `access_token`, `refresh_token`, `expires_at`.
- Owner consent on Railway for `HAIA-Dev01-ReadOnly-Witness` / project:viewer / only `HAIA PR250 Isolated Preview` **is already confirmed** (2026-12-02). Do NOT ask the Owner to revisit Authorized Apps merely due to an expired access token.
- The existing GitHub secret `RAILWAY_READONLY_VIEWER_TOKEN` was found expired on a live CI probe. No viable persistent refresh-token broker or current rotated token has yet been supplied. The direct Viewer log query also previously returned `FORBIDDEN` despite project scope. This is a **separate** provider API restriction.
- Therefore manual real Worker attestation and delivery remain disabled. A real trust solution must use a supported read-only provider evidence interface and a persistent secure token store. Do not elevate to `project:member`, put credentials in this repo, or mislabel the public GitHub provenance as private Worker proof.

## Actual user ZIP isolation and privacy

The public fixture pipeline does not accept, download, publish or execute user files. Docker isolation on GitHub-hosted CI is a defense-in-depth diagnostic, **not a certified adversarial code sandbox** against container/kernel escapes. A production ZIP runner requires a separate, isolated, no-secrets microVM/execution account, strict policy and independent external attestation, with a proven free/no-paid billing boundary. The real UI upload/fix/download path in private HAIA has **not** been independently demonstrated; no live release approval can be issued.
