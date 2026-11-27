// ACCURACY - how often did each LLM prompt version match a reference?
// Reference 1 = MY SIGN-OFF: the "decision" columns in review.csv (agree / change). Only rows with a decision count.
// Reference 2 = THE CODE CHECK before my sign-off (code_checks.js, prepared with Claude's help) - shows how many I changed.
// Older prompt versions are read from llm-v1.json, llm-v2.json ...; the current one from llm.json.
// Run: node accuracy.js
const fs = require("fs");
const path = require("path");
const { readReview } = require("./review_csv");

const ROOT = __dirname;
const read = f => JSON.parse(fs.readFileSync(f, "utf8"));
const pct = (a, n) => (n ? (100 * a / n).toFixed(1) + "%" : "-");
const { repos } = read(path.join(ROOT, "testset.json"));

const CHECKS = require("./code_checks");
const proposed = (repo, r) => { const c = CHECKS.find(x => x.repo === repo && x.package === r.package); return c ? ((c.per_finding || {})[r.vulnerability] || c).state : null; };
const rowsOut = [], versions = new Set();
for (const repo of repos) {
  const dir = path.join(ROOT, "output", repo.name);
  const answers = {};                                   // version -> Map(rank|id -> state)
  for (const f of fs.readdirSync(dir).filter(f => /^llm(-v\d+)?\.json$/.test(f))) {
    const j = read(path.join(dir, f)), v = `v${j.prompt_version || 1}`;
    versions.add(v);
    answers[v] = new Map(j.results.map(r => [`${r.rank}|${r.id}`, r.answer.state]));
  }
  for (const r of readReview(path.join(dir, "review.csv")).rows) {
    const d = (r.decision || "").toLowerCase();
    const row = { repo: repo.name, p: r.priority.slice(0, 2), reviewed: Boolean(d),
      mine: d === "agree" ? r.llm_state : d === "change" ? r.final_state.toLowerCase() : null,
      claude: proposed(repo.name, r) };
    for (const v of Object.keys(answers)) row[v] = answers[v].get(`${r.rank}|${r.vulnerability}`);
    rowsOut.push(row);
  }
}
const vs = [...versions].sort();
const latest = vs[vs.length - 1];
function report(title, ref) {
  const done = rowsOut.filter(r => r[ref]);
  if (!done.length) return;
  const cell = (list, v) => { const n = list.filter(r => r[v] === r[ref]).length; return `${String(n).padStart(3)}/${String(list.length).padEnd(3)} ${pct(n, list.length).padStart(6)}`; };
  const line = (label, list) => console.log(label.padEnd(22) + vs.map(v => cell(list, v).padEnd(18)).join(""));
  console.log(`\n=========== LLM VERDICT vs ${title} ===========`);
  console.log(`Findings with a decision: ${done.length} of ${rowsOut.length}\n`);
  console.log("".padEnd(22) + vs.map(v => v.padEnd(18)).join(""));
  line("Matched", done);
  console.log("By priority:");
  for (const p of ["P1", "P2", "P3", "P4", "P5"]) { const l = done.filter(r => r.p === p); if (l.length) line(`  ${p} (${l.length})`, l); }
  console.log("By repo:");
  for (const repo of repos) { const l = done.filter(r => r.repo === repo.name); if (l.length) line(`  ${repo.name} (${l.length})`, l); }
  const pairs = {};
  for (const r of done) { const k = `${r[latest]} -> ${r[ref]}`; pairs[k] = (pairs[k] || 0) + 1; }
  console.log(`${latest} LLM said -> ${title.toLowerCase()} decided:`);
  for (const [k, n] of Object.entries(pairs).sort((a, b) => b[1] - a[1])) console.log(`  ${k.padEnd(32)} ${n}`);
}
report("MY SIGN-OFF", "mine");
report("CODE CHECK (before my sign-off)", "claude");
const signed = rowsOut.filter(r => r.mine);
if (signed.length) console.log(`\nMy sign-off changed the code check's state on ${signed.filter(r => r.mine !== r.claude).length} of ${signed.length} findings.`);
const st = v => ["exploitable", "not_affected", "in_triage"].map(s => `${s} ${rowsOut.filter(r => r[v] === s).length}`).join(" / ");
console.log("\nAll findings, what each version said:");
for (const v of vs) console.log(`  ${v}: ${st(v)}`);
