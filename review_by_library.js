// STEP 3 sign-off - check EVERY finding in the app's code, one library at a time (same idea as Khine's 17 code checks).
// Same library in the same repo = same code, so one check covers all its findings (74 checks for the 234 findings).
// For each check it shows:
//   - the 4 questions (the same 4 checks as the LLM prompt) with the answer found in the code
//   - the EVIDENCE: it RUNS the grep / whoneeds commands on this laptop now, so I see the real file:line (red = match)
//   - each finding: what the LLM said, and what the code check says
// I press  a = agree (the code check's states are used)   c = change one finding (I pick the state and write why)
//          s = skip for now   q = save and quit
// The checks (questions, commands, answers) are in code_checks.js. My decisions go into output/<repo>/review.csv
// (saved after every check) and output/code_review.csv (all findings, LLM vs my code review, like Khine's llm_code_review.csv).
// Run:   node review_by_library.js            (only checks not done yet)
//        node review_by_library.js --again    (go through every check again)
//        node review_by_library.js --fresh    (start the sign-off again: clears all my decisions, keeps a backup)
//        node review_by_library.js --list     (just print the 74 checks and how many findings each covers)
const fs = require("fs");
const path = require("path");
const readline = require("readline");
const { execSync } = require("child_process");
const { readReview, writeReview } = require("./review_csv");
const CHECKS = require("./code_checks");

const ROOT = __dirname;
const OUT = path.join(ROOT, "output");
const AGAIN = process.argv.includes("--again");
const FRESH = process.argv.includes("--fresh");
const LIST = process.argv.includes("--list");
const STATES = ["exploitable", "not_affected", "in_triage"];
const JUSTIFICATIONS = ["code_not_present", "code_not_reachable", "requires_configuration", "requires_dependency", "requires_environment",
  "protected_by_compiler", "protected_at_runtime", "protected_at_perimeter", "protected_by_mitigating_control"];
const C = { bold: s => `\x1b[1m${s}\x1b[0m`, dim: s => `\x1b[2m${s}\x1b[0m`, green: s => `\x1b[32m${s}\x1b[0m`, yellow: s => `\x1b[33m${s}\x1b[0m`, cyan: s => `\x1b[36m${s}\x1b[0m` };
const read = f => JSON.parse(fs.readFileSync(f, "utf8"));
const { repos } = read(path.join(ROOT, "testset.json"));

// ---------- load review.csv of every repo and link each finding to its check ----------
const data = {};
for (const repo of repos) {
  const file = path.join(OUT, repo.name, "review.csv");
  if (!fs.existsSync(file)) { console.error(`Missing ${file} - run node step3_llm.js first.`); process.exit(1); }
  data[repo.name] = { file, rows: readReview(file).rows };
}
const proposal = (check, row) => (check.per_finding || {})[row.vulnerability] || check;
const findingsOf = check => data[check.repo].rows.filter(r => r.package === check.package);
const decided = r => Boolean((r.decision || "").trim());
for (const repo of repos) for (const r of data[repo.name].rows)
  if (!CHECKS.find(c => c.repo === repo.name && c.package === r.package)) { console.error(`No code check for ${repo.name} ${r.package} - add one to code_checks.js`); process.exit(1); }

function saveAll() {
  for (const repo of repos) writeReview(data[repo.name].file, data[repo.name].rows);
  writeCodeReview();
}
// The final state I signed off for a row (or null if not decided yet)
function finalOf(r) {
  const d = (r.decision || "").toLowerCase();
  if (d === "agree") return { state: r.llm_state, justification: r.llm_state === "not_affected" ? r.llm_justification : "" };
  if (d === "change") return { state: (r.final_state || "").toLowerCase(), justification: (r.final_justification || "").toLowerCase() };
  return null;
}
const cell = v => { const s = v === undefined || v === null ? "" : String(v); return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; };
function writeCodeReview() {
  const cols = ["repo", "rank", "priority", "library", "version", "vuln_id", "check", "app_code_calls", "llm_state", "llm_justification", "llm_reason",
    "review_state", "review_justification", "agree_with_llm", "review_reason", "reviewed_by"];
  const lines = [cols.join(",")];
  for (const repo of repos) for (const r of data[repo.name].rows) {
    const check = CHECKS.find(c => c.repo === repo.name && c.package === r.package);
    const f = finalOf(r);
    const note = (r.my_note || "").replace(/^\[[^\]]*\]\s*/, "");
    lines.push([repo.name, r.rank, r.priority.slice(0, 2), r.package, r.version, r.vulnerability, check.id, r.imported_by_app_code,
      r.llm_state, r.llm_justification === "none" ? "" : r.llm_justification, r.llm_reason,
      f ? f.state : "", f ? f.justification : "", f ? (f.state === r.llm_state ? "yes" : "no") : "", note, f ? "Fadiah" : ""].map(cell).join(","));
  }
  fs.writeFileSync(path.join(OUT, "code_review.csv"), lines.join("\r\n") + "\r\n");
}

// ---------- --list ----------
if (LIST) {
  for (const c of CHECKS) {
    const rows = findingsOf(c);
    const states = STATES.map(s => [s, rows.filter(r => proposal(c, r).state === s).length]).filter(x => x[1]).map(x => `${x[0]} ${x[1]}`).join(", ");
    console.log(`${c.id.padEnd(4)} ${c.repo.padEnd(11)} ${c.package.padEnd(22)} ${String(rows.length).padStart(3)} finding(s)  ${states}  ${rows.every(decided) ? C.green("done") : ""}`);
  }
  console.log(`\n${CHECKS.length} checks, ${CHECKS.reduce((n, c) => n + findingsOf(c).length, 0)} findings.`);
  process.exit(0);
}

(async () => {
  const rl = readline.createInterface({ input: process.stdin, terminal: false });
  const lines = [], waiting = [];
  let ended = false;
  rl.on("line", l => (waiting.length ? waiting.shift()(l) : lines.push(l)));
  const stop = () => { saveAll(); console.log("\nStopped. Everything so far is saved. Run node review_by_library.js again to continue."); process.exit(0); };
  rl.on("close", () => { ended = true; if (waiting.length) stop(); });
  const ask = q => { process.stdout.write(q); return lines.length ? Promise.resolve(lines.shift()) : ended ? stop() : new Promise(r => waiting.push(r)); };
  const askChoice = async (q, list) => {
    for (;;) {
      const a = (await ask(q)).trim();
      const n = Number(a);
      if (n >= 1 && n <= list.length) return list[n - 1];
      if (list.includes(a)) return a;
      console.log(`  Type a number from 1 to ${list.length}.`);
    }
  };

  // ---------- --fresh: start the sign-off again ----------
  if (FRESH) {
    const yes = (await ask("This clears ALL my decisions in review.csv (a copy is kept as review-before-fresh.csv). Type yes to continue: ")).trim().toLowerCase();
    if (yes !== "yes") { console.log("Nothing changed."); process.exit(0); }
    for (const repo of repos) {
      fs.copyFileSync(data[repo.name].file, path.join(OUT, repo.name, "review-before-fresh.csv"));
      for (const r of data[repo.name].rows) { r.decision = ""; r.final_state = ""; r.final_justification = ""; r.my_note = ""; }
    }
    saveAll();
    console.log("Done: every decision is cleared. Now run: node review_by_library.js");
    process.exit(0);
  }

  const todo = CHECKS.filter(c => AGAIN || !findingsOf(c).every(decided));
  const total = CHECKS.reduce((n, c) => n + findingsOf(c).length, 0);
  const doneNow = () => repos.reduce((n, repo) => n + data[repo.name].rows.filter(decided).length, 0);
  console.log(C.bold(`\nCode review by library: ${todo.length} check(s) to do. Signed off so far: ${doneNow()} of ${total} findings.`));
  console.log("For each check: read the evidence (red = the match in the code), compare with the answer, then a / c / s / q.\n");

  for (const [i, check] of todo.entries()) {
    const rows = findingsOf(check);
    const override = new Map();                          // vulnerability id -> my own state (when I press c)
    console.log("\n" + "=".repeat(100));
    console.log(C.bold(`[${i + 1}/${todo.length}] ${check.id}   ${check.repo}   library: ${check.package}   (${rows.length} finding${rows.length > 1 ? "s" : ""})`));
    console.log("=".repeat(100));
    console.log(`${C.cyan("Q1 Used when the app runs?")}      ${check.q1}`);
    console.log(`${C.cyan("Q2 Vulnerable part used?")}        ${check.q2}`);
    console.log(`${C.cyan("Q3 Attacker input reaches it?")}   ${check.q3}`);
    console.log(`${C.cyan("Q4 Special setting needed?")}      ${check.q4}`);
    console.log(C.bold("\nEVIDENCE - commands run now on this laptop:"));
    for (const cmd of check.commands) {
      console.log(C.dim("$ " + cmd));
      let out;
      try { out = execSync(cmd, { cwd: ROOT, shell: "/bin/bash", encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }); }
      catch (e) { out = (e.stdout || "") + (e.stderr || "") || "  (the command printed nothing)"; }
      const ls = out.replace(/\s+$/, "").split("\n");
      console.log(ls.slice(0, 15).join("\n") + (ls.length > 15 ? C.dim(`\n  ... ${ls.length - 15} more line(s)`) : ""));
    }
    const show = () => {
      console.log(C.bold("\nFINDINGS:   rank  priority  vulnerability           LLM said        code check says"));
      for (const r of rows) {
        const p = override.get(r.vulnerability) || proposal(check, r);
        const same = p.state === r.llm_state;
        console.log(`            ${String(r.rank).padEnd(5)} ${r.priority.slice(0, 2).padEnd(9)} ${r.vulnerability.padEnd(23)} ${r.llm_state.padEnd(15)} ` +
          `${(same ? C.green : C.yellow)(p.state + (p.justification ? ` (${p.justification})` : ""))}${override.has(r.vulnerability) ? C.bold("  <- my change") : ""}`);
      }
      const perFinding = rows.some(r => (check.per_finding || {})[r.vulnerability]) || override.size;
      console.log(C.bold("\nWHY (from the code):"));
      if (!perFinding) console.log("  " + check.reason);
      else for (const r of rows) console.log(`  ${r.vulnerability}: ${(override.get(r.vulnerability) || proposal(check, r)).reason}`);
      const llmOne = rows[0];
      console.log(C.dim(`\n  LLM's reason (rank ${llmOne.rank}): ${(llmOne.llm_reason || "-").slice(0, 300)}`));
    };
    show();

    for (;;) {
      const a = (await ask(C.bold(`\n[a] agree with the code check   [c] change one finding   [s] skip   [q] save and quit : `))).trim().toLowerCase();
      if (a === "q") stop();
      if (a === "s") break;
      if (a === "c") {
        let r = rows[0];
        if (rows.length > 1) {
          const rank = (await ask(`  Which rank? (${rows.map(x => x.rank).join(", ")}): `)).trim();
          r = rows.find(x => x.rank === rank);
          if (!r) { console.log("  That rank is not in this check."); continue; }
        }
        console.log("  States: 1 exploitable   2 not_affected   3 in_triage");
        const state = await askChoice("  My state (1-3): ", STATES);
        let justification = "";
        if (state === "not_affected") {
          JUSTIFICATIONS.forEach((j, k) => console.log(`    ${k + 1} ${j}`));
          justification = await askChoice("  Why not affected (1-9): ", JUSTIFICATIONS);
        }
        let reason = "";
        while (!reason) reason = (await ask("  My reason (the file:line / setting that shows it): ")).trim();
        override.set(r.vulnerability, { state, justification, reason, mine: true });
        show();
        continue;
      }
      if (a === "a") {
        for (const r of rows) {
          const p = override.get(r.vulnerability) || proposal(check, r);
          const note = `[${check.id}${p.mine ? ", my change" : ""}] ${p.reason}`;
          const sameAsLlm = p.state === r.llm_state && (p.state !== "not_affected" || p.justification === r.llm_justification);
          if (sameAsLlm) Object.assign(r, { decision: "agree", final_state: "", final_justification: "", my_note: note });
          else Object.assign(r, { decision: "change", final_state: p.state, final_justification: p.justification || "", my_note: note });
        }
        saveAll();
        console.log(C.green(`  Saved ${rows.length} finding(s). Signed off: ${doneNow()} of ${total}.`));
        break;
      }
      console.log("  Type a, c, s or q.");
    }
  }
  saveAll();
  console.log(C.bold(`\nFinished this round. Signed off: ${doneNow()} of ${total} findings.`));
  console.log(doneNow() === total ? "Next: node step3_vex.js   then   node accuracy.js" : "Run node review_by_library.js again for the ones you skipped.");
  process.exit(0);
})();
