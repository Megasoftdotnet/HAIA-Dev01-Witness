// Review-only partial. This is NOT the old Hey-Eli reference witness.
// Keep signer disabled until a separately reviewed host identity + read-only
// OAuth evidence, signer seed, and protected durable store are verified.
import { defineRailway, github, project, service, volume } from "railway/iac";

export const partial = "haia-dev01-private-witness-only";
export default defineRailway((ctx) => {
  if (
    ctx.projectId !== "4428b214-45f6-4d93-baa5-5dfeb92f4bee" ||
    ctx.environmentId !== "040bc63f-f16b-4f54-8b01-ba49a37ccbfd" ||
    ctx.environment !== "staging"
  ) {
    throw new Error("DEV01_PRIVATE_WITNESS_STAGING_ONLY");
  }

  const vault = volume("haia-dev01-private-witness-vault", {
    sizeMB: 100,
  });
  const witness = service("haia-dev01-private-witness-review", {
    source: github("Megasoftdotnet/HAIA-Dev01-Witness", {
      branch: "review/dev01-private-refresh-witness-20261202",
    }),
    // Deliberately disabled: private_witness_once.py rejects Railway
    // container hosts, and no secrets or independently attested identity
    // have been provisioned. DO NOT weaken this security boundary.
    start: "python3 -c 'import sys;sys.exit(3)'",
    env: {
      HAIA_DEV01_PRIVATE_WITNESS_MODE: "DISABLED_PENDING_OAUTH_AND_SIGNER_PROVISION",
    },
    volumeMounts: {
      "/var/lib/haia-private-witness": vault,
    },
  });
  return project("HAIA D1 Witness Staging", {
    resources: [witness, vault],
  });
});
