// PUBLIC REVIEW-ONLY Supervisor resource metadata; NO private HAIA code.
// This file is never deployed or applied. Private repo source is referenced
// by immutable review metadata only; GitHub Actions does not fetch its bytes.
// A Railway service container is NOT accepted as a private signer/worker VM.
import { defineRailway, github, project, service, volume } from "railway/iac";

export const partial = "haia-dev01-supervisor-plan-only";
export default defineRailway(ctx => {
  if (
    ctx.projectId !== "2ae0b71a-3c47-4658-a744-94744b8689bb" ||
    ctx.environmentId !== "d87c9cf0-6ae2-4176-909f-c7cf95c09c64" ||
    ctx.environment !== "staging"
  ) throw new Error("DENIED_SUPERVISOR_STAGING_SCOPE");

  const journal = volume("haia-dev01-independent-cleanup-lease", {sizeMB:100});
  const svc = service("haia-dev01-cleanup-supervisor-review", {
    source: github("Megasoftdotnet/HAIA", {
      branch: "security/dev01-private-cloud-attestation-20261202",
      rootDirectory: "migration_staging/dev01/railway_sandbox",
    }),
    // Deliberately inert; never attempt to run a Supervisor or Sandbox.
    start: "node -e 'console.error(\"SUPERVISOR_REVIEW_DISABLED\");process.exit(3)'",
    env: {HAIA_DEV01_SUPERVISOR_MODE: "DISABLED_AWAITING_INDEPENDENT_EVIDENCE"},
    volumeMounts: {"/data/haia-dev01-independent-supervisor":journal},
  });
  return project("HAIA Dev01 Secure Staging",{resources:[svc,journal]});
});
