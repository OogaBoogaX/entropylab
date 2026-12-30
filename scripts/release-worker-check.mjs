#!/usr/bin/env node
// The service-worker version a built entropylab.html embeds, checked against
// the files the version commits to (#1406). The build stamps the page with
// the first 16 hex of SHA-256(page text before the version is written in ||
// manifest.webmanifest bytes || service-worker template text) and writes it
// into the page (as service-worker.js?v=<version>) and into the worker. The
// production deploy publishes the manifest and the worker from the commit the
// signed page names; this check recomputes the version from the verified page
// and those two files, so the deploy publishes them only when they are the
// ones the signed page was built with.
//
//   node scripts/release-worker-check.mjs <entropylab.html> <manifest.webmanifest> <service-worker template>
// prints the version and exits 0, names the problem on stderr and exits 1, or
// exits 2 on wrong arguments or an unreadable file. No dependencies; reads
// only the given files.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

// The version the page embeds: 16 lowercase hex after service-worker.js?v=.
// An uppercase or otherwise different spelling is not read, so such a page is
// refused as carrying no readable version, never guessed at.
const EMBEDDED = /service-worker\.js\?v=([0-9a-f]{16})/g;
const TOKEN = "{{PWA_VERSION}}";

export function workerVersionCheck(pageText, manifestBytes, workerTemplateText) {
  const versions = new Set([...String(pageText).matchAll(EMBEDDED)].map(([, version]) => version));
  if (versions.size !== 1) return { error: `the page embeds ${versions.size} distinct service-worker versions, expected exactly one` };
  const [version] = versions;
  if (!String(workerTemplateText).includes(TOKEN)) return { error: "the worker template carries no version token" };
  // Rebuild the pre-version page text exactly as the build hashed it: every
  // occurrence of the version was a {{PWA_VERSION}} token then.
  const preVersion = String(pageText).split(version).join(TOKEN);
  const computed = createHash("sha256")
    .update(preVersion, "utf8")
    .update(manifestBytes)
    .update(String(workerTemplateText), "utf8")
    .digest("hex")
    .slice(0, 16);
  if (computed !== version) return { error: `the page's service-worker version ${version} does not match the manifest and worker template (${computed})` };
  return { version };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const files = process.argv.slice(2);
  if (files.length !== 3) {
    console.error("usage: node scripts/release-worker-check.mjs <entropylab.html> <manifest.webmanifest> <service-worker template>");
    process.exit(2);
  }
  const [pageFile, manifestFile, templateFile] = files;
  let pageBytes;
  let manifestBytes;
  let templateText;
  try {
    pageBytes = readFileSync(pageFile);
    manifestBytes = readFileSync(manifestFile);
    templateText = readFileSync(templateFile, "utf8");
  } catch (error) {
    console.error(`release-worker-check: cannot read the inputs: ${error.message}`);
    process.exit(2);
  }
  // The page is decoded strictly: an invalid UTF-8 page is refused, never
  // checked as a lossy reading grep or sed might disagree with.
  let pageText;
  try {
    pageText = new TextDecoder("utf-8", { fatal: true }).decode(pageBytes);
  } catch {
    console.error("release-worker-check: the page is not valid UTF-8");
    process.exit(1);
  }
  const result = workerVersionCheck(pageText, manifestBytes, templateText);
  if (result.error) {
    console.error(result.error);
    process.exit(1);
  }
  console.log(result.version);
}
