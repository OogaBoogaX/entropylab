import { lstatSync, readdirSync, readFileSync } from "node:fs";
import { join, posix, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const MAX_LCOV_BYTES = 50 * 1024 * 1024;
const NOTICE = "Coverage summary unavailable: no usable src/js lcov data.\n";

function normalizeSource(value) {
  const source = value.trim();
  if (!source || source.includes("\0")) throw new Error("invalid source file");
  const normalized = posix.normalize(source.replaceAll("\\", "/"));
  const marker = "src/js/";
  const at = normalized.lastIndexOf(marker);
  if (at < 0 || (at > 0 && normalized[at - 1] !== "/")) return null;
  const segments = normalized.split("/");
  if (segments.some((segment) => segment === "node_modules" || segment === "test" || segment === "scripts")) return null;
  return normalized.slice(at);
}

function mergeLcov(text, merged) {
  let current = null;
  let records = 0;
  for (const rawLine of text.replace(/^\uFEFF/, "").split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    if (line === "end_of_record") {
      if (!current) throw new Error("unexpected end_of_record");
      current = null;
      records += 1;
      continue;
    }
    if (line.startsWith("SF:")) {
      if (current) throw new Error("unterminated record");
      current = { source: normalizeSource(line.slice(3)) };
      continue;
    }
    if (line.startsWith("DA:")) {
      if (!current) throw new Error("DA line outside a record");
      const match = /^DA:([1-9]\d*),(\d+)(?:,.*)?$/.exec(line);
      if (!match) throw new Error("malformed DA line");
      const lineNumber = Number(match[1]);
      if (!Number.isSafeInteger(lineNumber)) throw new Error("invalid DA line number");
      if (current.source) {
        let lines = merged.get(current.source);
        if (!lines) {
          lines = new Map();
          merged.set(current.source, lines);
        }
        const hit = /[1-9]/.test(match[2]);
        lines.set(lineNumber, lines.get(lineNumber) === true || hit);
      }
      continue;
    }
    if (/^(?:LF|LH):/.test(line)) {
      if (!/^(?:LF|LH):\d+$/.test(line)) throw new Error("malformed line count");
      continue;
    }
    if (/^(?:TN|FN|FNDA|FNF|FNH|BRDA|BRF|BRH|VER):/.test(line)) continue;
    throw new Error("malformed lcov input");
  }
  if (current || records === 0) throw new Error("incomplete lcov input");
}

function readCoverage(directory) {
  const directoryStat = lstatSync(directory);
  if (!directoryStat.isDirectory() || directoryStat.isSymbolicLink()) throw new Error("invalid coverage directory");
  const merged = new Map();
  let inputs = 0;
  const names = readdirSync(directory).filter((name) => name.endsWith(".lcov")).sort();
  for (const name of names) {
    const path = join(directory, name);
    const stat = lstatSync(path);
    if (stat.isSymbolicLink() || !stat.isFile()) continue;
    if (stat.size > MAX_LCOV_BYTES) throw new Error("oversized lcov input");
    mergeLcov(readFileSync(path, "utf8"), merged);
    inputs += 1;
  }
  if (inputs === 0 || merged.size === 0) throw new Error("no usable coverage");
  return merged;
}

const percent = (covered, total) => (covered * 100 / total).toFixed(1);
const escapeFile = (file) => file.replaceAll("|", "\\|").replaceAll("`", "\\`");

function render(directory) {
  const rows = [...readCoverage(directory).entries()].map(([file, lines]) => {
    let covered = 0;
    for (const hit of lines.values()) if (hit) covered += 1;
    return { file, covered, total: lines.size };
  });
  rows.sort((a, b) => a.covered / a.total - b.covered / b.total || (a.file < b.file ? -1 : a.file > b.file ? 1 : 0));
  const totalCovered = rows.reduce((sum, row) => sum + row.covered, 0);
  const totalLines = rows.reduce((sum, row) => sum + row.total, 0);
  return [
    "## Line coverage",
    "",
    `Total: ${totalCovered}/${totalLines} lines covered (${percent(totalCovered, totalLines)}%).`,
    "",
    "| File | Lines covered/total | Percent |",
    "| --- | ---: | ---: |",
    ...rows.slice(0, 25).map((row) => `| ${escapeFile(row.file)} | ${row.covered}/${row.total} | ${percent(row.covered, row.total)}% |`),
    "",
    "Informational only; coverage never fails CI.",
    "",
  ].join("\n");
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    if (process.argv.length !== 3) throw new Error("a coverage directory is required");
    process.stdout.write(render(process.argv[2]));
  } catch {
    process.stdout.write(NOTICE);
  }
}
