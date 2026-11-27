# fyp-sbom-js - SBOM vulnerability pipeline (JavaScript / Node.js)

![Verify signatures](https://github.com/fadiahsyarah/fyp-sbom-js/actions/workflows/verify.yml/badge.svg)

C300 FYP: AI-Enhanced Software Vulnerability Management with Software Bill of Materials.
Scans 3 JavaScript repos, makes a CycloneDX SBOM for each, finds their known vulnerabilities,
ranks them by how likely they are to be exploited (CISA KEV + EPSS), and records a reviewed and
signed VEX statement for every vulnerability (local LLM suggestion + my sign-off).

## How to run

    node step1.js        # download each repo at its frozen commit -> SBOM (Syft) -> vulnerabilities (Grype)
    node step2.js        # add EPSS + CISA KEV, set priority P1-P5, rank -> CycloneDX
    node step3_advisories.js  # once: official advisory of every bug (GitHub Advisory Database), frozen
    node step3_llm.js    # dangerous-function calls in the app + team prompt -> the LLM decides each VEX state
    node review_by_library.js  # code check per library: runs grep on the code, I agree / change EVERY finding
    node step3_vex.js    # LLM analysis + my sign-off -> CycloneDX VEX (linked to the SBOM) + plain-English summary
    node accuracy.js     # how often the LLM matched my sign-off
    node sign.js         # sign every output file with my private key (Ed25519)
    node verify.js       # anyone: check the signatures and the frozen KEV/EPSS data

## Output (one folder per repo, so each repo's owners can fix their own repo)
File names follow the team standard (`sbom-step1`, `vulnerabilities-step1/2/3`), the same as in fyp-team-sbom.

| File | Made by | What it is |
|---|---|---|
| `output/<repo>/sbom-step1.cdx.json` | Syft (step1.js) | The SBOM: every component (library + version) in the repo, CycloneDX |
| `output/<repo>/grype.json` | Grype (step1.js) | The known vulnerabilities Grype matched to the SBOM (Grype's own JSON, read by step2.js) |
| `output/<repo>/vulnerabilities-step1.vex.cdx.json` | Grype (step1.js) | The same Step 1 findings in CycloneDX |
| `output/<repo>/vulnerabilities-step2.vex.cdx.json` | step2.js | The components + vulnerabilities, ranked, with EPSS, KEV and priority, CycloneDX 1.7 |
| `output/<repo>/llm.json` | step3_llm.js | For each vulnerability: the evidence, the prompt and the LLM's suggestion + the model's exact version |
| `output/<repo>/review.csv` | step3_llm.js + review.js | The LLM suggestions and my decision for each one I checked (agree / change) |
| `output/<repo>/vex-summary.md` | step3_vex.js | The findings in plain English for developers: what could happen and what to do |
| `output/<repo>/vulnerabilities-step3.vex.cdx.json` | step3_vex.js | The VEX: final state of each vulnerability (exploitable / not_affected / in_triage ...), CycloneDX 1.7 |
| `output/<repo>/signatures.json` | sign.js | SHA-256 + my Ed25519 signature for every file above |

## Repos scanned (`testset.json`)
Juice Shop, NodeGoat and DVNA - each forked to my account and pinned to one exact commit,
so the scan always uses the same code.

## Frozen inputs (so the results never change by themselves)
- **Code:** each repo pinned to an exact commit (`testset.json`); npm lock files saved in `locks/`
- **Tools:** Syft 1.55.0, Grype 0.121.0
- **Grype vulnerability database:** built 2026-10-22T18:51:21Z, auto-update turned off in `~/.grype.yaml`
- **KEV + EPSS data:** `kev-epss-snapshot/2026-10-29/` (KEV catalog 2026.10.28, EPSS score date 2026-10-28).
  `step2.js` checks the SHA-256 fingerprint of both files on every run and stops if either has changed.
- **LLM:** Ollama, model `llama3.2:3b`, temperature 0, seed 42; the model digest is saved in `llm.json` and `vulnerabilities-step3.vex.cdx.json`.
  Answers are cached by prompt SHA-256, so re-running gives the same suggestions.

## Priority and ranking
P1 - in CISA KEV (being exploited) / P2 - EPSS >= 10% / P3 - EPSS 1-10% / P4 - EPSS < 1% / P5 - no EPSS score.
Within each repo: in KEV first, then higher EPSS score, then higher EPSS percentile, then higher severity.
In `vulnerabilities-step2.vex.cdx.json` each vulnerability carries these as properties: `fyp:exploitability_rank`, `fyp:priority`,
`fyp:epss:score`, `fyp:epss:percentile`, `fyp:epss:cve`, `fyp:kev:in_kev`, `fyp:kev:date_added`,
`fyp:kev:due_date`, `fyp:kev:ransomware_use`, `fyp:fix_state`.

## Step 3 - the LLM decides each VEX state, I sign it off
Team method (Khine's prompt and evidence), for every vulnerability:
1. `step3_advisories.js` downloads the **official advisory** of each bug from the GitHub Advisory Database and freezes it in
   `advisories/snapshot/` (database commit + SHA-256 in `manifest.json`). The advisory names the **dangerous function**
   (for example `unserialize()` in node-serialize, `template` in lodash).
2. `step3_llm.js` finds **every call the app's own code makes to that library** (file + line + call, tests left out), marks
   the calls that match the dangerous function, marks lines that take **user input** (`req.body`, `req.query`, `req.files`...),
   and collects the **settings** lines for the library.
3. The local LLM (Ollama, llama3.2:3b, temperature 0, seed 42) answers the team prompt: 4 checks (used? vulnerable part?
   attacker can reach it - the exact line? special setting?) with strict rules: "exploitable" only with the exact line where
   the attacker's data reaches the vulnerable part; "not called in my code" is not "safe" (another library may use it).
   It answers `state`, `justification`, `reason` (which check, which file and line) and a plain-English `summary`.
   Every prompt and answer is saved in `llm.json`; older prompt versions in `llm-v1.json`, `llm-v2.json`...
4. `output/step3_all_findings.csv` lists all findings with their evidence, to check the LLM against a reference.

**Code review + sign-off of EVERY finding** (required by the brief, same idea as Khine's code checks):
`code_checks.js` holds 74 code checks, one per library per repo (same library in the same repo = same code, so one check
covers all its findings). Each check answers the same 4 questions as the LLM prompt and lists the commands that prove it:
`grep -rn` on the app's code (file:line, red = match) and `node whoneeds.js <repo> <library>` (reads package-lock.json and
prints which package needs each copy of the library: PROD / DEV). The checks were prepared with Claude's help.
`node review_by_library.js` shows each check, **runs its commands on my laptop**, shows what the LLM said and what the code
says for each finding, and I press `a` (agree) or `c` (change one finding: my state + my reason). My decisions go into
`output/<repo>/review.csv` and `output/code_review.csv` (all findings: LLM vs my code review).
`--fresh` clears all decisions (backup kept), `--again` goes through every check again, `--list` prints the 74 checks.

`step3_vex.js` writes `vulnerabilities-step3.vex.cdx.json` (CycloneDX 1.7 VEX, each finding linked to its SBOM component)
and `vex-summary.md` (plain English for developers). `node accuracy.js` compares every prompt version with my sign-off
(the LLM's verdict accuracy), and shows how many of the prepared code-check answers I changed. `sign.js` signs every output file;
`verify.js` checks them, and GitHub Actions runs it after every push.
