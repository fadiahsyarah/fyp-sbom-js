// STEP 3b - write the CycloneDX VEX file for each repo: the LLM's analysis + my sign-off.
// VEX = Vulnerability Exploitability eXchange: for each vulnerability, does it really affect this app?
// Also writes vex-summary.md: the same findings explained in plain English for the developers.
//   Input : output/<repo>/vulnerabilities-step2.vex.cdx.json, sbom-step1.cdx.json, llm.json, review.csv (with my decisions from review.js)
//   Rule  : every finding is signed off by me with review_by_library.js (code check per library); P1 + P2 at least must be done.
//           Any row I did not review uses the LLM suggestion, marked "LLM only - not reviewed"
//   Output: output/<repo>/vulnerabilities-step3.vex.cdx.json (CycloneDX 1.7 VEX, linked to sbom-step1.cdx.json)
//           output/<repo>/vex-summary.md (plain-English report: what could happen + what to do, most urgent first)
// Run: node step3_vex.js
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { readReview } = require("./review_csv");

const ROOT = __dirname;
const OUT = path.join(ROOT, "output");
const REVIEWER = "Fadiah (github.com/fadiahsyarah)";       // the person who reviews and signs off
const read = f => JSON.parse(fs.readFileSync(f, "utf8"));
const prop = (props, name) => (props.find(p => p.name === name) || {}).value;
const P = (name, value) => (value === null || value === undefined || value === "" ? null : { name, value: String(value) });

const STATES = ["exploitable", "not_affected", "in_triage", "false_positive", "resolved"];
const RESPONSES = ["update", "workaround_available", "can_not_fix", "will_not_fix", "rollback"];
const why = a => a.detail || a.reason || "";
const JUSTIFICATIONS = ["code_not_present", "code_not_reachable", "requires_configuration", "requires_dependency", "requires_environment",
  "protected_by_compiler", "protected_at_runtime", "protected_at_perimeter", "protected_by_mitigating_control"];

const now = new Date().toISOString();
const errors = [];
const { repos } = read(path.join(ROOT, "testset.json"));
const summary = [];

for (const repo of repos) {
  const dir = path.join(OUT, repo.name);
  const ranked = read(path.join(dir, "vulnerabilities-step2.vex.cdx.json"));
  const sbom = read(path.join(dir, "sbom-step1.cdx.json"));
  const llm = read(path.join(dir, "llm.json"));
  const { rows } = readReview(path.join(dir, "review.csv"));
  const review = new Map(rows.map(r => [`${r.rank}|${r.vulnerability}`, r]));
  const llmById = new Map(llm.results.map(r => [r["bom-ref"], r]));
  const oldVex = fs.existsSync(path.join(dir, "vulnerabilities-step3.vex.cdx.json")) ? read(path.join(dir, "vulnerabilities-step3.vex.cdx.json")) : null;
  const firstIssued = new Map(((oldVex && oldVex.vulnerabilities) || []).map(v => [`${v.id}|${(v.affects || [{}])[0].ref}`, v.analysis && v.analysis.firstIssued]));
  // BOM-Link: points from this VEX to the exact component inside sbom-step1.cdx.json
  const sbomSerial = sbom.serialNumber.replace("urn:uuid:", "");
  const bomLink = ref => `urn:cdx:${sbomSerial}/${sbom.version || 1}#${encodeURIComponent(ref)}`;

  let reviewed = 0, agreed = 0, changed = 0;
  const vulnerabilities = ranked.vulnerabilities.map(v => {
    const props = v.properties || [];
    const rank = prop(props, "fyp:exploitability_rank");
    const ai = llmById.get(v["bom-ref"]);
    const where = `${repo.name} rank ${rank} ${v.id}`;
    if (!ai) { errors.push(`${where}: no LLM answer - run node step3_llm.js first`); return null; }
    const r = review.get(`${rank}|${v.id}`) || {};
    const decision = (r.decision || "").toLowerCase();

    // My decision decides the final state; the LLM's suggestion is kept as a property
    let state, justification, detail, decisionLabel;
    if (decision === "agree") {
      state = ai.answer.state; justification = ai.answer.justification; detail = r.my_note || why(ai.answer);
      decisionLabel = "agreed with LLM"; reviewed++; agreed++;
    } else if (decision === "change") {
      state = (r.final_state || "").toLowerCase(); justification = (r.final_justification || "").toLowerCase();
      detail = r.my_note;
      decisionLabel = "changed by reviewer"; reviewed++; changed++;
      if (!STATES.includes(state)) errors.push(`${where}: decision is "change" but final_state "${r.final_state}" is not one of ${STATES.join(", ")}`);
      if (!detail) errors.push(`${where}: decision is "change" - write why in my_note`);
    } else if (decision === "") {
      // Not checked by me: the LLM's suggestion is used, and the VEX says clearly that no person checked it
      state = ai.answer.state; justification = ai.answer.justification;
      detail = `Written by the LLM, not reviewed by a person: ${why(ai.answer)}`;
      decisionLabel = "LLM only - not reviewed";
    } else errors.push(`${where}: decision must be agree, change or empty, not "${r.decision}"`);

    if (state === "not_affected" && !JUSTIFICATIONS.includes(justification))
      errors.push(`${where}: not_affected needs a justification (one of ${JUSTIFICATIONS.join(", ")})`);
    const fixes = /^Upgrade /.test(v.recommendation || "");
    const response = state === ai.answer.state && RESPONSES.includes(ai.answer.response) ? ai.answer.response : fixes ? "update" : "can_not_fix";
    const analysis = {
      state,
      ...(state === "not_affected" ? { justification } : {}),
      ...(state === "exploitable" || state === "in_triage" ? { response: [response] } : {}),
      detail,
      firstIssued: firstIssued.get(`${v.id}|${bomLink((v.affects || [{}])[0].ref)}`) || now,
      lastUpdated: now,
    };
    const out = {
      "bom-ref": v["bom-ref"], id: v.id, source: v.source,
      ...(v.references ? { references: v.references } : {}),
      ratings: v.ratings, recommendation: v.recommendation,
      analysis,
      affects: (v.affects || []).map(a => ({ ref: bomLink(a.ref), versions: a.versions })),
      properties: [
        P("fyp:exploitability_rank", rank), P("fyp:priority", prop(props, "fyp:priority")),
        P("fyp:epss:score", prop(props, "fyp:epss:score")), P("fyp:kev:in_kev", prop(props, "fyp:kev:in_kev")),
        P("fyp:llm:state", ai.answer.state), P("fyp:llm:justification", ai.answer.justification), P("fyp:llm:detail", why(ai.answer)),
        P("fyp:llm:explanation", ai.answer.explanation || ai.answer.summary), P("fyp:llm:action", ai.answer.action),
        P("fyp:llm:prompt_version", llm.prompt_version || 1), P("fyp:llm:prompt_sha256", ai.prompt_sha256),
        P("fyp:review:decision", decisionLabel), P("fyp:review:by", decision ? REVIEWER : null),
        P("fyp:review:code_check", ((r.my_note || "").match(/^\[(C\d+)/) || [])[1]),
      ].filter(Boolean),
    };
    return out;
  }).filter(Boolean);

  const total = ranked.vulnerabilities.length;
  const vex = {
    $schema: "http://cyclonedx.org/schema/bom-1.7.schema.json",
    bomFormat: "CycloneDX", specVersion: "1.7",
    serialNumber: `urn:uuid:${crypto.randomUUID()}`, version: 1,
    metadata: {
      timestamp: now,
      authors: [{ name: REVIEWER }],
      tools: { components: [
        { type: "application", name: "ollama", version: llm.model.ollama_version },
        { type: "machine-learning-model", name: llm.model.name, version: llm.model.digest },
        { type: "application", name: "fyp-sbom-js step3_llm.js + step3_vex.js", version: "1.0" },
      ] },
      component: ranked.metadata.component,
      properties: [
        P("fyp:vex:applies_to_sbom", `urn:cdx:${sbomSerial}/${sbom.version || 1}`),
        P("fyp:llm:model", llm.model.name), P("fyp:llm:model_digest", llm.model.digest),
        P("fyp:llm:options", JSON.stringify(llm.model.options)),
        P("fyp:llm:role", "first verdict for each finding, from the official advisory, the Step 2 finding and the library calls in the app's code (team prompt)"),
        P("fyp:review:method", "code check per library (code_checks.js: 74 checks, the 4 questions + grep/whoneeds commands, prepared with Claude's help); the reviewer runs each check's commands on her laptop and agrees or changes every finding (review_by_library.js)"),
        P("fyp:llm:input", (llm.inputs || ["facts summary (prompt v1)"]).join(" + ")),
        P("fyp:signoff:by", REVIEWER), P("fyp:signoff:date", now),
        P("fyp:signoff:status", reviewed === total ? "complete - every vulnerability reviewed"
          : `${reviewed} of ${total} reviewed by me (all P1 + P2 first); the other ${total - reviewed} use the LLM suggestion, marked "LLM only - not reviewed"`),
        P("fyp:review:agreed_with_llm", agreed), P("fyp:review:changed", changed), P("fyp:review:llm_only", total - reviewed),
      ].filter(Boolean),
    },
    externalReferences: [{ type: "bom", url: `urn:cdx:${sbomSerial}/${sbom.version || 1}`, comment: `The SBOM this VEX is about: output/${repo.name}/sbom-step1.cdx.json` }],
    vulnerabilities,
  };
  const count = s => vulnerabilities.filter(v => v.analysis.state === s).length;
  const p12 = ranked.vulnerabilities.filter(v => /^P[12]/.test(prop(v.properties || [], "fyp:priority")));
  const p12left = p12.filter(v => !((review.get(`${prop(v.properties, "fyp:exploitability_rank")}|${v.id}`) || {}).decision)).length;
  if (p12left) errors.push(`${repo.name}: ${p12left} of the ${p12.length} P1/P2 vulnerabilities are not reviewed yet - run node review.js`);
  summary.push({ repo: repo.name, vex, total, reviewed, agreed, changed, counts: STATES.map(s => `${s} ${count(s)}`).join(" / ") });
}

if (errors.length) {
  console.error(`STOP: ${errors.length} problem(s) in review.csv - nothing was written. Fix these and run again:`);
  for (const e of errors.slice(0, 30)) console.error("  - " + e);
  process.exit(1);
}
// Plain-English report for the developers of each app, most urgent first
const md = s => String(s || "").replace(/\|/g, "/").replace(/\s+/g, " ").trim();
function summaryMarkdown(s) {
  const pr = v => prop(v.properties, "fyp:priority") || "";
  const vs = s.vex.vulnerabilities;
  const count = st => vs.filter(v => v.analysis.state === st).length;
  const comp = v => decodeURIComponent((v.affects[0] || {}).ref.split("#")[1] || "").replace(/^pkg:npm\//, "").split("?")[0];
  const lines = [
    `# Vulnerability summary: ${s.repo}`, "",
    `Made from \`vulnerabilities-step3.vex.cdx.json\` on ${now.slice(0, 10)}. Written by a local AI (${s.vex.metadata.tools.components[1].name}), signed off by ${REVIEWER}.`, "",
    `**${s.total} known vulnerabilities:** ${count("exploitable")} exploitable, ${count("in_triage")} still being checked, ${count("not_affected")} not affected, ${count("false_positive")} false positive.`,
    `**Checked by a person in the code:** ${s.reviewed} of ${s.total}.` + (s.reviewed < s.total ? ` The rest are the AI's answer and are marked "AI only".` : ""), "",
    "| Rank | Priority | Package | Vulnerability | State | What could happen | What to do | Checked by |",
    "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ...vs.map(v => `| ${prop(v.properties, "fyp:exploitability_rank")} | ${pr(v).slice(0, 2)} | ${md(comp(v))} | ${v.id} | ${v.analysis.state} | ` +
      `${md(prop(v.properties, "fyp:llm:explanation") || v.analysis.detail)} | ${md(prop(v.properties, "fyp:llm:action") || v.recommendation)} | ` +
      `${/^LLM only/.test(prop(v.properties, "fyp:review:decision")) ? "AI only" : "me"} |`),
    "",
  ];
  return lines.join("\n");
}
for (const s of summary) {
  fs.writeFileSync(path.join(OUT, s.repo, "vulnerabilities-step3.vex.cdx.json"), JSON.stringify(s.vex, null, 2));
  fs.writeFileSync(path.join(OUT, s.repo, "vex-summary.md"), summaryMarkdown(s));
  console.log(`== ${s.repo}: reviewed by me ${s.reviewed}/${s.total} (agreed ${s.agreed}, changed ${s.changed}), LLM only ${s.total - s.reviewed} | ${s.counts}`);
}
console.log("\nStep 3b done: output/<repo>/vulnerabilities-step3.vex.cdx.json + vex-summary.md - now sign everything: node sign.js");
