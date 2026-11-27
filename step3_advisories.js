// STEP 3 (part 1) - get the official advisory for every vulnerability, and freeze it.
// The advisory is the "document" that explains each bug: which function is dangerous and how it is attacked.
// Source: GitHub Advisory Database (github.com/github/advisory-database), downloaded with git (about 50 MB, no login).
//   Output: advisories/snapshot/advisories.json  (only the advisories my 3 repos need)
//           advisories/snapshot/manifest.json    (which database commit, when, SHA-256 of advisories.json)
// Run once: node step3_advisories.js        (needs internet the first time)
const { execFileSync } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");
const crypto = require("crypto");

const ROOT = __dirname;
const DB = process.env.ADVISORY_DB || path.join(os.homedir(), "fyp", "advisory-database");   // outside my project
const SNAP = path.join(ROOT, "advisories", "snapshot");
const read = f => JSON.parse(fs.readFileSync(f, "utf8"));
const git = (...args) => execFileSync("git", ["-C", DB, ...args], { maxBuffer: 1 << 30 }).toString();

// 1. Download the database index once (tree only; each advisory file is fetched when it is read)
if (!fs.existsSync(path.join(DB, ".git"))) {
  console.log(`Downloading the GitHub Advisory Database index to ${DB} ...`);
  execFileSync("git", ["clone", "--depth", "1", "--filter=blob:none", "--no-checkout",
    "https://github.com/github/advisory-database", DB], { stdio: "inherit" });
}
const commit = git("rev-parse", "HEAD").trim();

// 2. Every vulnerability ID (and CVE alias) in my Step 2 results
const { repos } = read(path.join(ROOT, "testset.json"));
const wanted = new Map();                                   // id -> its CVE aliases
for (const repo of repos) {
  const s2 = read(path.join(ROOT, "output", repo.name, "vulnerabilities-step2.vex.cdx.json"));
  for (const v of s2.vulnerabilities) wanted.set(v.id, (v.references || []).map(r => r.id));
}

// 3. Find each advisory file (by GHSA id; a CVE id is matched through the advisories' aliases)
const files = git("ls-tree", "-r", "--name-only", "HEAD", "advisories/github-reviewed").split("\n").filter(Boolean);
const byGhsa = new Map(files.map(f => [path.basename(f, ".json"), f]));
const out = {};
let missing = [];
for (const id of [...wanted.keys()].sort()) {
  let file = byGhsa.get(id);
  if (!file) { missing.push(id); continue; }
  const a = JSON.parse(git("show", `HEAD:${file}`));
  out[id] = {
    id: a.id, aliases: a.aliases || [], summary: a.summary || "", details: (a.details || "").slice(0, 4000),
    affected: (a.affected || []).map(x => ({ package: x.package && x.package.name, ranges: x.ranges,
      vulnerable_functions: (x.ecosystem_specific && x.ecosystem_specific.affected_functions) || [] })),
    references: (a.references || []).map(r => r.url), modified: a.modified, source_file: file,
  };
}
fs.mkdirSync(SNAP, { recursive: true });
const body = JSON.stringify(out, null, 2);
fs.writeFileSync(path.join(SNAP, "advisories.json"), body);
fs.writeFileSync(path.join(SNAP, "manifest.json"), JSON.stringify({
  source: "https://github.com/github/advisory-database", commit, fetched: new Date().toISOString(),
  count: Object.keys(out).length, missing,
  sha256: crypto.createHash("sha256").update(body).digest("hex") }, null, 2));
console.log(`Advisory database commit ${commit.slice(0, 12)}: saved ${Object.keys(out).length} advisories` +
  (missing.length ? `, not found: ${missing.join(", ")}` : "") + `\nSaved advisories/snapshot/advisories.json + manifest.json`);
