// Which package needs each copy of a library? Reads the repo's own package-lock.json (the frozen versions).
// Usage: node whoneeds.js <repo> <library>      e.g.  node whoneeds.js dvna qs
// PROD = installed for the running app, DEV = only for developers/tests, OPTIONAL = may not be installed.
const fs = require("fs"), path = require("path");
const [repo, name] = process.argv.slice(2);
if (!repo || !name) { console.log("Usage: node whoneeds.js <repo> <library>"); process.exit(1); }
const lockFile = path.join(__dirname, "repos", repo, "package-lock.json");
const P = JSON.parse(fs.readFileSync(lockFile, "utf8")).packages || {};
const nearest = (from) => {                 // the copy Node would load when 'from' does require(name)
  let base = from;
  for (;;) {
    const c = (base ? base + "/" : "") + "node_modules/" + name;
    if (P[c]) return c;
    if (!base) return null;
    const i = base.lastIndexOf("/node_modules/");
    base = i < 0 ? "" : base.slice(0, i);
  }
};
let found = 0;
for (const [loc, info] of Object.entries(P)) {
  if (!loc.endsWith("node_modules/" + name)) continue;
  found++;
  const users = [];
  for (const [p, pi] of Object.entries(P)) {
    const deps = { ...pi.dependencies, ...pi.optionalDependencies };
    if (deps[name] && p !== loc && nearest(p) === loc) users.push(p === "" ? "THE APP ITSELF (package.json)" : p.replace(/.*node_modules\//, "") + (pi.dev ? " (dev)" : ""));
  }
  const tag = info.dev ? "DEV" : info.optional ? "PROD, OPTIONAL" : "PROD";
  console.log(`  ${name} ${info.version}  [${tag}]  needed by: ${[...new Set(users)].join(", ") || "-"}`);
}
if (!found) console.log(`  ${name} is not in ${repo}/package-lock.json`);
