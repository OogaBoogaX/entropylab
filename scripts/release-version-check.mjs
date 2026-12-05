// Check a signed release declaration against the PR merges visible from the
// release commit itself. Exit 0 means the patch agrees, 1 means it does not,
// and 2 means the inputs are dirty, this is not a release declaration, or git
// cannot prove the count.
import { dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { releaseVersionExpectation } from "./version.mjs";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
try {
  const { expectedPatch, declaredPatch } = releaseVersionExpectation(root);
  console.log(String(expectedPatch));
  if (expectedPatch !== declaredPatch) process.exitCode = 1;
} catch (error) {
  const message = error instanceof Error ? error.message : String(error);
  console.error(`release-version-check: ${message}`);
  process.exitCode = 2;
}
