# HAIA Dev01 Witness — public independent verification

This repository contains *only* independently written witness code, the deterministic public calculator test fixture, GitHub Actions workflows and offline tests. It includes **no customer ZIPs, HAIA private source checkout, signing seed, Worker credentials, or Railway token**.

## Current status

- Public GitHub-hosted runner executes offline unit tests on each push.
- Manual one-shot workflow is installed but **not activated**.
- Do not claim Developer 01 live ZIP end-to-end ready until separately verified.
- The witness currently verifies **only a pinned public calculator fixture**, not arbitrary customer projects.
- Neither workflow launches a Railway Sandbox or deploys to Production.

## Protect the environment before adding any secrets

1. Open GitHub repository Settings → Environments.
2. Create environment: **dev01-witness-preview**.
3. Enable **Required reviewers** and select a genuinely separate authorized GitHub account. Check **Prevent self-reviews**, and disallow admin bypass if available.
4. Restrict **Deployment branches and tags** to **Selected branches and tags → Branch: main**.
5. Protect the main branch (review + CI checks). Important: GitHub owner/admin can still modify settings, so this is operational separation, not independent organizational governance.
6. Only AFTER verifying the above, add environment variable **OWNER_REVIEW_GATE_ARMED** with value **YES_REVIEWED**. Without this variable the release job aborts before receiving signer credentials.

Do NOT add secrets before the independent reviewer protection is visibly confirmed.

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

## Manual one-shot after independent approval

Once the owner separately approves a fresh bounded Railway synthetic attempt and a valid signed grant has been issued, manually dispatch **HAIA independent witness — approved one-shot** from branch **main**. The inputs are public grant ID, public signed grant JSON (do not paste any secret, password or customer data), and an actual pinned Railway deployment UUID.

The witness rebuilds and independently tests only a known public sample (original RED → corrected GREEN → GREEN recheck), validates actual Operator event + 22 diagnostic checks + full Sandbox destruction, signs at most one evidence receipt, and delivers only to the pinned Preview Backend. Unknown acknowledgement is NOT permission to replay.

## Cost and limitations

Standard GitHub-hosted Linux Actions runners for public repos have no per-minute cost. A new Railway Worker/Sandbox is separate and might incur charges; it requires prior explicit approval. No billable Worker operations are automatically triggered here.

**Developer 01 remains unverified for real projects** until an actual Owner ZIP upload, independent Worker execution, one accepted result, same-Owner SHA-256-checked download, replay/wrong-owner rejection and cleanup are observed.

No Production deploy, branch merge in HAIA, or automatic budget authorization is performed by these files.
