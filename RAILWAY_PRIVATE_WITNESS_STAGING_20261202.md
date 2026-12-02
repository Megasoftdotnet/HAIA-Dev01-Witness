# Independent Witness — Railway staging audit (2026-12-02)

## Actual staged resources, NO deployment

The NEW private Witness is **not** the old `haia-d1-witness-reference` service based on Hey-Eli.

Railway project `HAIA D1 Witness Staging`:
- Project `4428b214-45f6-4d93-baa5-5dfeb92f4bee`, environment `040bc63f-f16b-4f54-8b01-ba49a37ccbfd`.
- NEW staged-only service `haia-dev01-private-witness-review`, id `8f4468f2-ec7a-4faf-a77d-5e394341ed67`. Its source is this repository, branch `review/dev01-private-refresh-witness-20261202`, pinned `6d42add324bdb9081c1a68d487823bfd6a74646d`.
- NEW staged-only 100 MB volume `haia-dev01-private-witness-vault` id `6f642993-f222-4011-a355-63f328d13d4c`, mount `/var/lib/haia-private-witness`.
- `HAIA_DEV01_PRIVATE_WITNESS_MODE=DISABLED_PENDING_OAUTH_AND_SIGNER_PROVISION` staged (nonsecret only).
- Patch `96edc7ec-0f19-4463-b6a9-f9c541047e2c` has **NOT been deployed**. No cost incurred by this staged-only source or volume.

**Do NOT click Accept Deploy:** `private_witness_once.py` intentionally refuses Railway/CI containers through `checked_root()` and requires a dedicated non-root host with protected 0700 persistent storage, so this source is NOT deployable as-is. The plugin cannot update configuration of an unprovisioned staged-create service (`Service Instance not found`). The staged setup reserves a place for an independent Witness, NOT a working signer.

## Security and evidence still required

1. Independently administered non-Operator host, non-root Linux identity and safe Volume initialization with 0700 directory / 0600 files. If deployed as a Railway service, first independently review and explicitly approve a dedicated secure container boundary; do **NOT** remove current deny checks with a plain environment flag.
2. Secret values must be provisioned in host-only storage with no chat/GitHub copies: separate Ed25519 signer seed, authorized grant public key, OAuth client id/secret, actual **rotated** refresh token in durable `viewer-token.json`, pinned approved deployment id. Existing connected Railway OAuth `project:viewer` does NOT provide these private bytes to this code.
3. **Actual** read-only Viewer logs must be readable for the specific Preview project/environment/deployment. Previous attempts returned 403 and Railway connector has no RailQL for this account; do not claim real independent evidence is available.
4. Signed grant must be verified before token use and consumed atomically exactly once only after OAuth scope check. The signer may sign only after verifying 22 real checks, Owner/job/attempt binding, ephemeral microVM identity, strict 300-second elapsed time and independent Sandbox deletion inventory.
5. The Witness implementation here is **public synthetic fixture limited**, not a general customer ZIP signing authorization. `releaseAllowed=false` remains mandatory after public test too.

CI evidence: https://github.com/Megasoftdotnet/HAIA-Dev01-Witness/actions/runs/46933005447 (59/59 offline).
No private VM has been tested and no real signed receipt was delivered.

## Cheapest safe handoff

Keep this stage patch uncommitted and disabled. First configure a truly independent non-root host and read-only Viewer OAuth + durable protected keys; only then enable a signed synthetic proof path. The existing legacy Hey-Eli service must not be reused or treated as this Witness. The user's previously approved risk of exceeding $2 is not an attestation of the host or token scope.
