// STEP 3 (part 2) - the local LLM decides, for every vulnerability, whether it can really be exploited in the app,
// and writes the VEX analysis. Team method (Khine's prompt and evidence):
//   1. read the official ADVISORY for the bug (advisories/snapshot, from step3_advisories.js)
//      -> which function of the library is dangerous
//   2. find every place the app's own code calls that library (file + line + the call),
//      mark the calls that match the dangerous function, and mark lines that take user input (req.body, req.query ...)
//   3. ask the LLM the 4 checks (used? vulnerable part? attacker can reach it? special setting?) with strict rules
//   Output: output/<repo>/llm.json            (every prompt + answer, saved after each answer)
//           output/<repo>/review.csv          (one row per vulnerability, for my sign-off with review.js)
//           output/step3_all_findings.csv     (all 3 repos + the evidence, to check the LLM against a reference)
// Run: node step3_advisories.js   (once)   then   node step3_llm.js   (needs Ollama, model llama3.2:3b)
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { readReview, writeReview } = require("./review_csv");

const ROOT = __dirname;
const OUT = path.join(ROOT, "output");
const REPOS = path.join(ROOT, "repos");
const OLLAMA = process.env.OLLAMA_URL || "http://localhost:11434";
const MODEL = "llama3.2:3b";
const OPTIONS = { temperature: 0, seed: 42, top_k: 1, num_ctx: 4096 };   // same question -> same answer
const PROMPT_VERSION = 4;   // v1 facts only; v2 my files + code; v3 + strict rules; v4 team method: advisory + dangerous calls (Khine)
const read = f => JSON.parse(fs.readFileSync(f, "utf8"));
const sha256 = s => crypto.createHash("sha256").update(s).digest("hex");
const prop = (props, name) => ((props || []).find(p => p.name === name) || {}).value;

// ---------- Khine's prompt (team version), with "the framework" written for Node.js / Express ----------
const SYSTEM = `You are a software security analyst helping check whether ONE known vulnerability
can actually be exploited in ONE repo.

You are given below:
- THE REPO: which repo it is and how users send input to it
- THE VULNERABILITY: the library, version, ID, severity, description, CISA KEV status,
  EPSS score, and fix version, and the dangerous function named in the official advisory
- WHERE THE REPO USES THIS LIBRARY: the important lines of the repo's own code
- THE REPO'S SETTINGS FOR THIS LIBRARY: the settings that turn a feature on or off

CHECK THESE 4 THINGS, ONE BY ONE, USING ONLY THE LINES BELOW
1. USED: Does the repo's code use this library?
2. VULNERABLE PART: Does the repo use the exact part of the library that has
   this vulnerability?
3. ATTACKER CAN REACH IT: Can an attacker send their own data (typing, web
   address, cookie, file upload, or data sent to the website) into that
   vulnerable part? You must be able to point to the exact line that takes the
   attacker's data.
4. SPECIAL SETTING: Does this vulnerability need a specific setting to work?
   If yes, is that setting turned on in the repo? (Look at the settings below.)

IMPORTANT - a library can be reached even if the repo's own code never imports it:
the framework (for example Express, a template engine or a database driver) may use the library behind
the scenes. So "not imported in my code" does NOT always mean safe. If the code
does not show the use but the framework probably uses it, choose "in_triage",
not "not_affected".

CHOOSE EXACTLY ONE STATE
- "exploitable": checks 1, 2 and 3 are YES, and 4 is OK (no special setting is
  needed, or the needed setting is on). You MUST be able to point to the exact
  line where the attacker's data reaches the vulnerable part. If you cannot point
  to that line, do NOT say "exploitable" - say "in_triage" instead.
- "not_affected": the lines below clearly show check 1, 2, 3 or 4 is NO, AND the
  framework is not using the library behind the scenes. You MUST give a justification.
- "in_triage": there is not enough information in the lines below to decide, or you
  cannot point to the exact line where the attacker's data reaches the vulnerable part.
Do NOT say "exploitable" just because the library is used or the vulnerability is famous.

IF THE STATE IS "not_affected", CHOOSE THE JUSTIFICATION THAT FITS BEST
- code_not_present: the repo does not use the vulnerable code at all
- code_not_reachable: the vulnerable code is used, but an attacker cannot reach it
- requires_configuration: exploitation needs a setting that is turned off
- requires_dependency: exploitation needs another package the repo does not have
- requires_environment: exploitation needs an environment the repo does not have
- protected_by_compiler / protected_at_runtime / protected_at_perimeter /
  protected_by_mitigating_control: something blocks the attack
For "exploitable" or "in_triage", use "".

ANSWER (in JSON)
- state: exploitable / not_affected / in_triage
- justification: one of the words above (only for not_affected; otherwise "")
- reason: 1-2 sentences: which check (1-4) decided it, and the exact file and line you used.
- summary: 1-2 easy sentences for someone who does not know coding - say what could
  happen if it is exploited (for example: an attacker could run commands on the server,
  read private files, or crash the app) and what to do. No code words.`;

const JUSTIFICATIONS = ["code_not_present", "code_not_reachable", "requires_configuration", "requires_dependency", "requires_environment",
  "protected_by_compiler", "protected_at_runtime", "protected_at_perimeter", "protected_by_mitigating_control"];
const SCHEMA = {
  type: "object",
  properties: {
    state: { type: "string", enum: ["exploitable", "not_affected", "in_triage"] },
    justification: { type: "string", enum: ["", ...JUSTIFICATIONS] },
    reason: { type: "string" },
    summary: { type: "string" },
  },
  required: ["state", "justification", "reason", "summary"],
};

// ---------- 1. The dangerous function(s) named in the official advisory ----------
const STOP = new Set(("the a an and or of to in on for via with when from into this that is are was be by as at it its if not " +
  "function functions method methods package packages library module version versions value values object objects string strings " +
  "user users input inputs data attacker attackers payload request requests response node npm javascript code option options " +
  "property properties key keys file files path paths url urls json html prototype pollution injection denial service regular " +
  "expression redos impact patches workarounds references affected vulnerable vulnerability issue issues fix fixed patch release " +
  "github com https http www null undefined true false new let var const return console log error warn info process hrtime " +
  "require exports module window document global globalThis bashrc which resolve entry entries name names type types test tests " +
  "example examples poc exploit result results callback args arguments self constructor").split(" "));
function dangerousNames(adv, pkg) {
  if (!adv) return [];
  const text = `${adv.summary}\n${adv.details}`.replace(/```[\s\S]*?```/g, " ");   // leave out example attack code
  const names = new Set();
  const add = w => { for (const part of String(w).replace(/\(.*$/, "").split(/[.#\s[\]'"]+/)) {
    const n = part.trim();
    if (/^[A-Za-z_$][\w$]{2,40}$/.test(n) && !STOP.has(n.toLowerCase()) && n.toLowerCase() !== pkg.toLowerCase().replace(/[^a-z0-9]/g, ""))
      names.add(n);
  } };
  for (const f of adv.affected || []) for (const fn of f.vulnerable_functions || []) add(fn);
  for (const m of text.matchAll(/`([^`\n]{2,60})`/g)) if (/\(|\.|[a-z][A-Z]/.test(m[1])) add(m[1]);                 // `unserialize()`, `_.template`
  for (const m of text.matchAll(/\b([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+)\s*\(/g)) add(m[1]);                      // moment.locale(
  for (const m of text.matchAll(/\b([A-Za-z_$][\w$]{2,})\s*\(\s*\)/g)) add(m[1]);                                    // unserialize()
  for (const m of text.matchAll(/\bthe\s+`?([A-Za-z_$][\w$.]{2,})`?\s+(?:function|method)\b/gi)) add(m[1]);         // the template function
  for (const m of text.matchAll(/\b(?:function|method)\s+`?([A-Za-z_$][\w$.]{2,})`?/gi)) add(m[1]);               // function zipObjectDeep
  for (const m of text.matchAll(/\bin\s+([a-z][\w$]*\.[a-z][\w$]*)\b/g)) add(m[1]);                                  // in moment.locale
  return [...names].slice(0, 8);
}

// ---------- 2. Where the app's own code calls the library ----------
const CODE_EXT = /\.(js|mjs|cjs|ts|jsx|tsx|ejs|html)$/;
const SKIP_DIR = new Set(["node_modules", ".git", "dist", "build", "coverage", ".angular"]);
const isTest = f => /(^|\/)(test|tests|spec|cypress|__tests__)\//.test(f) || /\.(spec|test)\.[jt]s$/.test(f);
const USER_INPUT = /\breq(uest)?\.(body|query|params|files?|cookies|headers|get\()|\bctx\.request\b/;
const CONFIG_FILE = /(^|\/)(config|conf|settings?)(\/|\.)|(^|\/)\.env|(^|\/)(server|app|index)\.(js|ts)$/;
function codeFiles(dir, base = dir, list = []) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    if (e.isDirectory()) { if (!SKIP_DIR.has(e.name)) codeFiles(path.join(dir, e.name), base, list); }
    else if (CODE_EXT.test(e.name) || /\.(json|ya?ml|env)$/.test(e.name) && !/package(-lock)?\.json$/.test(e.name)) {
      const f = path.join(dir, e.name);
      if (fs.statSync(f).size < 2_000_000) list.push({ file: path.relative(base, f), text: fs.readFileSync(f, "utf8") });
    }
  }
  return list;
}
const esc = s => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const importRe = name => new RegExp(`(require\\(\\s*['"\`]|from\\s+['"\`]|import\\s+['"\`]|import\\(\\s*['"\`])${esc(name)}(/[^'"\`]*)?['"\`]`);

// Every call of the library in the app's own code (tests left out): { file, line, call, text, dangerous, userInput }
function libraryCalls(files, pkg, danger) {
  const imp = importRe(pkg), calls = [], dl = danger.map(d => d.toLowerCase());
  for (const f of files.filter(f => CODE_EXT.test(f.file) && !isTest(f.file) && imp.test(f.text))) {
    const lines = f.text.split("\n");
    const ids = new Set(), named = new Set();
    for (const l of lines.filter(l => imp.test(l))) {
      for (const m of l.matchAll(/(?:const|let|var)\s+([\w$]+)\s*=\s*require/g)) ids.add(m[1]);
      for (const m of l.matchAll(/import\s+(?:\*\s+as\s+)?([\w$]+)\s*(?:,|from)/g)) ids.add(m[1]);
      for (const m of l.matchAll(/\{([^}]+)\}\s*(?:=\s*require|from)/g)) for (const n of m[1].split(",")) named.add(n.split(/\s+as\s+|:/).pop().trim());
    }
    lines.forEach((l, i) => {
      const hit = (call, method) => calls.push({ file: f.file, line: i + 1, call, text: l.trim().slice(0, 170),
        dangerous: dl.includes(String(method).toLowerCase()), userInput: USER_INPUT.test(l) });
      if (imp.test(l)) { const m = l.match(/require\([^)]*\)\s*\.\s*([\w$]+)\s*\(/); if (m) hit(`${pkg}.${m[1]}`, m[1]); return; }
      for (const id of ids) {
        for (const m of l.matchAll(new RegExp(`\\b${esc(id)}\\s*\\.\\s*([\\w$]+)\\s*\\(`, "g"))) hit(`${id}.${m[1]}`, m[1]);
        if (new RegExp(`\\b${esc(id)}\\s*\\(`).test(l)) hit(`${id}()`, id);
      }
      for (const n of named) if (new RegExp(`(^|[^.\\w$])${esc(n)}\\s*\\(`).test(l)) hit(`${n}()`, n);
    });
  }
  return calls;
}

// Code shown to the LLM: dangerous calls first, then the others, each with 2 lines around it (max ~1800 characters)
function codeBlock(files, calls) {
  const order = [...calls].sort((a, b) => (b.dangerous - a.dangerous) || (b.userInput - a.userInput));
  let out = "", size = 0, shown = 0;
  for (const c of order) {
    const lines = files.find(f => f.file === c.file).text.split("\n");
    let block = `--- ${c.file} line ${c.line}: ${c.call}${c.dangerous ? "   [DANGEROUS FUNCTION from the advisory]" : ""}\n`;
    for (let j = Math.max(0, c.line - 3); j <= Math.min(lines.length - 1, c.line + 1); j++)
      block += `${String(j + 1).padStart(5)}: ${lines[j].slice(0, 150)}${USER_INPUT.test(lines[j]) ? "   <-- user input" : ""}\n`;
    if (size + block.length > 1800) break;
    out += block; size += block.length; shown++;
  }
  if (shown < calls.length) out += `(${calls.length - shown} more calls of this library not shown)\n`;
  return out;
}

// Settings: lines in config / start-up files that mention the library (options switched on or off)
function settingsLines(files, pkg, calls) {
  const out = [], named = new RegExp(`['"\`]${esc(pkg)}(['"\`/])`);      // the package name in quotes, e.g. 'ejs'
  for (const f of files.filter(f => CONFIG_FILE.test(f.file) && !isTest(f.file) && !/(^|\/)\.(?!env)/.test(f.file) && named.test(f.text)))
    f.text.split("\n").forEach((l, i) => { if (named.test(l) && !/^\s*(\/\/|#|\*)/.test(l) && out.length < 4) out.push(`${f.file}:${i + 1}: ${l.trim().slice(0, 150)}`); });
  for (const c of calls) if (/\bapp\.(use|set)\(|\{\s*\w+\s*:/.test(c.text) && out.length < 6) out.push(`${c.file}:${c.line}: ${c.text}`);
  return [...new Set(out)];
}

function dependencyFacts(lock, pkgJson, comp, sbomComps, parentsOf) {
  const name = comp.name, version = comp.version;
  const loc = prop(comp.properties, "syft:location:0:path") || "";
  const pj = pkgJson.get(path.dirname(loc).replace(/^\//, "") || ".") || pkgJson.get(".") || {};
  const type = pj.dependencies && pj.dependencies[name] ? "direct production dependency"
    : pj.devDependencies && pj.devDependencies[name] ? "direct development dependency" : "indirect dependency (pulled in by another package)";
  const top = new Set([...Object.keys(pj.dependencies || {}), ...Object.keys(pj.devDependencies || {})]);
  let chain = null;
  const start = comp["bom-ref"], queue = [[start]], seen = new Set([start]);
  while (queue.length && !chain) {
    const p = queue.shift(), c = sbomComps.get(p[p.length - 1]);
    if (c && top.has(c.name)) { chain = p.map(r => (sbomComps.get(r) || {}).name).reverse().join(" -> "); break; }
    for (const parent of parentsOf.get(p[p.length - 1]) || []) if (!seen.has(parent) && p.length < 8) { seen.add(parent); queue.push([...p, parent]); }
  }
  return { type, chain: chain || "unknown", loc };
}

async function ask(prompt) {
  const res = await fetch(`${OLLAMA}/api/chat`, {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ model: MODEL, stream: false, format: SCHEMA, options: OPTIONS,
      messages: [{ role: "system", content: SYSTEM }, { role: "user", content: prompt }] }),
  });
  if (!res.ok) throw new Error(`Ollama answered ${res.status}: ${await res.text()}`);
  const a = JSON.parse((await res.json()).message.content);
  if (a.state !== "not_affected") a.justification = "";
  else if (!JUSTIFICATIONS.includes(a.justification)) { a.state = "in_triage"; a.justification = ""; }
  return a;
}

const csvCell = v => { const s = v === undefined || v === null ? "" : String(v); return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; };

(async () => {
  const advFile = path.join(ROOT, "advisories", "snapshot", "advisories.json");
  if (!fs.existsSync(advFile)) { console.error("STOP: no advisories yet. Run first: node step3_advisories.js"); process.exit(1); }
  const advisories = read(advFile);
  let tags;
  try { tags = await (await fetch(`${OLLAMA}/api/tags`)).json(); }
  catch { console.error(`STOP: Ollama is not running at ${OLLAMA}. Start it with: ollama serve`); process.exit(1); }
  const model = (tags.models || []).find(m => m.name === MODEL || m.model === MODEL);
  if (!model) { console.error(`STOP: model ${MODEL} not found. Run: ollama pull ${MODEL}`); process.exit(1); }
  const { version: ollamaVersion } = await (await fetch(`${OLLAMA}/api/version`)).json();
  console.log(`Ollama ${ollamaVersion}, model ${MODEL} (digest ${model.digest.slice(0, 12)}), options ${JSON.stringify(OPTIONS)}, prompt v${PROMPT_VERSION} (team prompt)`);

  const { repos } = read(path.join(ROOT, "testset.json"));
  const allRows = [];
  for (const repo of repos) {
    const dir = path.join(OUT, repo.name), repoDir = path.join(REPOS, repo.name);
    const step2 = read(path.join(dir, "vulnerabilities-step2.vex.cdx.json"));
    const sbom = read(path.join(dir, "sbom-step1.cdx.json"));
    const llmFile = path.join(dir, "llm.json");
    if (fs.existsSync(llmFile)) {                      // keep each older prompt version's answers (llm-v1.json, llm-v2.json ...)
      const oldV = read(llmFile).prompt_version || 1, keep = path.join(dir, `llm-v${oldV}.json`);
      if (oldV < PROMPT_VERSION && !fs.existsSync(keep)) fs.renameSync(llmFile, keep);
    }
    const old = fs.existsSync(llmFile) ? read(llmFile) : { results: [] };
    const cache = new Map(old.model && old.model.digest === model.digest ? old.results.map(r => [r.prompt_sha256, r.answer]) : []);

    const files = codeFiles(repoDir);
    const pkgJson = new Map(), lock = new Map();
    for (const c of sbom.components) {
      const loc = prop(c.properties, "syft:location:0:path");
      if (!loc || lock.has(loc)) continue;
      const f = path.join(repoDir, loc);
      lock.set(loc, null);
      const pj = path.join(path.dirname(f), "package.json"), key = path.dirname(loc).replace(/^\//, "") || ".";
      if (fs.existsSync(pj) && !pkgJson.has(key)) pkgJson.set(key, read(pj));
    }
    if (!pkgJson.has(".") && fs.existsSync(path.join(repoDir, "package.json"))) pkgJson.set(".", read(path.join(repoDir, "package.json")));
    const sbomComps = new Map(sbom.components.map(c => [c["bom-ref"], c]));
    const parentsOf = new Map();
    for (const d of sbom.dependencies || []) for (const child of d.dependsOn || []) parentsOf.set(child, [...(parentsOf.get(child) || []), d.ref]);

    const total = step2.vulnerabilities.length;
    console.log(`\n== ${repo.name}: ${total} vulnerabilities`);
    const results = [];
    let fromCache = 0;
    const save = () => fs.writeFileSync(llmFile, JSON.stringify({
      repo: repo.name, prompt_version: PROMPT_VERSION, created: new Date().toISOString(),
      model: { name: MODEL, digest: model.digest, ollama_version: ollamaVersion, options: OPTIONS },
      inputs: ["advisories/snapshot/advisories.json", `output/${repo.name}/vulnerabilities-step2.vex.cdx.json`,
        `output/${repo.name}/sbom-step1.cdx.json`, `repos/${repo.name} (library calls in the app's code)`],
      system_prompt: SYSTEM, answer_schema: SCHEMA, results }, null, 2));

    for (const v of step2.vulnerabilities) {
      const comp = sbomComps.get((v.affects || [{}])[0].ref) || {};
      const adv = advisories[v.id];
      const danger = dangerousNames(adv, comp.name || "");
      const calls = libraryCalls(files, comp.name, danger);
      const dep = dependencyFacts(lock, pkgJson, comp, sbomComps, parentsOf);
      const settings = settingsLines(files, comp.name, calls);
      const cves = (v.references || []).map(r => r.id).join(", ");
      const fixes = (v.recommendation || "").replace(/^Upgrade \S+ to /, "");
      const advText = adv ? `${adv.summary}\n${adv.details.replace(/\n{2,}/g, "\n").slice(0, 900)}` : (v.description || "");
      const prompt =
`THE REPO
${repo.name} (${repo.upstream || repo.url}): a Node.js web application built on Express.
Users send input through web requests: forms and JSON (req.body), web addresses (req.query, req.params),
file uploads (req.files), cookies and headers.

THE VULNERABILITY
- Library: ${comp.name} version ${comp.version} (${dep.type}${dep.chain !== comp.name && dep.chain !== "unknown" ? `, pulled in by: ${dep.chain}` : ""})
- ID: ${v.id}${cves ? ` (${cves})` : ""}, severity ${v.ratings[0].severity}
- In CISA KEV (already used in real attacks): ${prop(v.properties, "fyp:kev:in_kev") === "true" ? "yes" : "no"}
- EPSS (chance of attack in the next 30 days): ${prop(v.properties, "fyp:epss:score") || "no score"}
- Fixed in: ${fixes}
- Dangerous function named in the advisory: ${danger.length ? danger.join(", ") : "not named"}
- Official advisory:
${advText}

WHERE THE REPO USES THIS LIBRARY (the repo's own code, tests not included)
${calls.length ? codeBlock(files, calls) : `The library is NOT called anywhere in the repo's own code${dep.type.startsWith("indirect") ? ` (it is only pulled in by another library: ${dep.chain})` : ""}.`}
THE REPO'S SETTINGS FOR THIS LIBRARY
${settings.length ? settings.join("\n") : "No settings lines found for this library."}`;
      const key = sha256(SYSTEM + "\n" + prompt);
      const t0 = Date.now();
      let answer = cache.get(key), reused = Boolean(answer);
      if (reused) fromCache++; else answer = await ask(prompt);
      const evidence = { dependency: dep.type, chain: dep.chain, dangerous_functions: danger,
        calls: calls.map(c => `${c.file}:${c.line} ${c.call}${c.dangerous ? " [dangerous]" : ""}${c.userInput ? " [user input]" : ""}`),
        settings };
      results.push({ "bom-ref": v["bom-ref"], id: v.id, rank: Number(prop(v.properties, "fyp:exploitability_rank")),
        component: { name: comp.name, version: comp.version, purl: comp.purl }, evidence, prompt, prompt_sha256: key, answer });
      save();                                             // after EVERY answer: a crash or out-of-memory loses nothing
      const dc = calls.filter(c => c.dangerous).length;
      console.log(`  [${String(results.length).padStart(3)}/${total}] ${comp.name} ${comp.version}  ${v.id}  calls:${calls.length}${dc ? ` dangerous:${dc}` : ""}` +
        `  -> ${answer.state}  ${reused ? "(saved answer)" : `(${Math.round((Date.now() - t0) / 1000)}s)`}`);
    }

    // review.csv for my sign-off: my earlier decisions are kept as the state I chose
    const reviewFile = path.join(dir, "review.csv");
    const before = new Map();
    if (fs.existsSync(reviewFile)) for (const r of readReview(reviewFile).rows) before.set(`${r.rank}|${r.vulnerability}`, r);
    const rows = results.map(r => {
      const v = step2.vulnerabilities.find(x => x["bom-ref"] === r["bom-ref"]);
      const row = { rank: r.rank, priority: prop(v.properties, "fyp:priority"), vulnerability: r.id,
        package: r.component.name, version: r.component.version, dependency_type: r.evidence.dependency,
        lock_file_scope: "production", imported_by_app_code: r.evidence.calls.length ? `yes, ${r.evidence.calls.length} call(s): ${r.evidence.calls.slice(0, 3).join("; ")}` : "no calls in the app's own code",
        llm_state: r.answer.state, llm_justification: r.answer.justification || "none", llm_reason: r.answer.reason,
        llm_explanation: r.answer.summary, decision: "", final_state: "", final_justification: "", my_note: "" };
      const b = before.get(`${r.rank}|${r.id}`);
      if (b && b.decision) {
        const mine = b.decision.toLowerCase() === "agree" ? b.llm_state : b.final_state;
        const mineJ = b.decision.toLowerCase() === "agree" ? b.llm_justification : b.final_justification;
        Object.assign(row, mine === r.answer.state
          ? { decision: "agree", my_note: b.my_note }
          : { decision: "change", final_state: mine, final_justification: mineJ === "none" ? "" : mineJ, my_note: b.my_note || "My earlier decision, kept" });
      }
      allRows.push({ repo: repo.name, row, r });
      return row;
    });
    writeReview(reviewFile, rows);
    const n = s => results.filter(r => r.answer.state === s).length;
    console.log(`  LLM: exploitable ${n("exploitable")} / not_affected ${n("not_affected")} / in_triage ${n("in_triage")}  (${fromCache} saved answers reused)`);
  }

  // One CSV with every finding + its evidence, to check the LLM against a reference (opens in Excel)
  const COLS = ["repo", "rank", "priority", "vulnerability", "package", "version", "dependency", "dangerous_functions", "calls_in_app_code",
    "llm_state", "llm_justification", "llm_reason", "llm_summary", "reference_state", "reference_reason"];
  const lines = [COLS.join(",")];
  for (const { repo, row, r } of allRows)
    lines.push([repo, row.rank, row.priority, row.vulnerability, row.package, row.version, r.evidence.dependency + (r.evidence.chain !== row.package ? ` (${r.evidence.chain})` : ""),
      r.evidence.dangerous_functions.join(" "), r.evidence.calls.join(" | "), r.answer.state, r.answer.justification, r.answer.reason, r.answer.summary, "", ""].map(csvCell).join(","));
  fs.writeFileSync(path.join(OUT, "step3_all_findings.csv"), lines.join("\r\n") + "\r\n");
  console.log("\nStep 3a done: output/<repo>/llm.json, review.csv and output/step3_all_findings.csv (send this one for the reference check)." +
    "\nNext: node review.js --again (my sign-off), then node step3_vex.js");
})();
