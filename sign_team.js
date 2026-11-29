// Sign my results in the TEAM repo with one signatures.json at the top (same layout as the rest of the team).
//   Private key: ~/.fyp-keys/fadiah-ed25519.pem        (stays on my laptop - NEVER upload it)
//   Public key : <team folder>/signer_public_key.pem   (on GitHub, anyone can check with it)
//   Output     : <team folder>/signatures.json
// Sign : node sign_team.js ~/fyp/fyp-team-sbom/javascript-fadiah
// Check: node sign_team.js ~/fyp/fyp-team-sbom/javascript-fadiah --verify
const fs = require("fs");
const os = require("os");
const path = require("path");
const crypto = require("crypto");

const DIR = process.argv[2];
const VERIFY = process.argv.includes("--verify");
if (!DIR || !fs.existsSync(DIR)) { console.error("Give the team folder, e.g. node sign_team.js ~/fyp/fyp-team-sbom/javascript-fadiah"); process.exit(1); }

const SIGNER = "Fadiah";
const PUBLIC = path.join(DIR, "signer_public_key.pem");
const OUT = path.join(DIR, "signatures.json");
const sha256 = buf => crypto.createHash("sha256").update(buf).digest("hex");

// Every file inside the app folders (dvna/, juice-shop/, nodegoat/), as paths like "dvna/sbom-step1.cdx.json"
const list = [];
for (const app of fs.readdirSync(DIR).sort()) {
  const appDir = path.join(DIR, app);
  if (!fs.statSync(appDir).isDirectory()) continue;
  // the old per-app signatures.json files are not results, so they are left out
  for (const f of fs.readdirSync(appDir).sort()) if (f !== "signatures.json") list.push(`${app}/${f}`);
}

const publicKey = crypto.createPublicKey(fs.readFileSync(PUBLIC));
const publicDer = publicKey.export({ type: "spki", format: "der" });
const fingerprint = sha256(publicDer).slice(0, 16);   // short fingerprint, same style as the team
console.log(`Public key fingerprint (SHA-256): ${fingerprint}`);

if (!VERIFY) {
  const privateKey = crypto.createPrivateKey(fs.readFileSync(path.join(os.homedir(), ".fyp-keys", "fadiah-ed25519.pem")));
  if (crypto.createPublicKey(privateKey).export({ type: "spki", format: "pem" }) !== publicKey.export({ type: "spki", format: "pem" }))
    { console.error("STOP: my private key does not match signer_public_key.pem"); process.exit(1); }
  const files = list.map(file => {
    const buf = fs.readFileSync(path.join(DIR, file));
    return { path: file, sha256: sha256(buf), signature: crypto.sign(null, buf, privateKey).toString("base64") };
  });
  // time in Singapore time, e.g. 2026-11-29T15:50:00+08:00
  const t = new Date(Date.now() + 8 * 3600e3).toISOString().slice(0, 19) + "+08:00";
  fs.writeFileSync(OUT, JSON.stringify({
    signed_by: SIGNER, signed_at: t, algorithm: "Ed25519",
    public_key: publicDer.toString("base64"), public_key_fingerprint: fingerprint,
    note: "Each signature is over the exact bytes of the file. Check with: node sign_team.js <this folder> --verify",
    files }, null, 2) + "\n");
  console.log(`Signed ${files.length} files -> signatures.json`);
} else {
  const sigs = JSON.parse(fs.readFileSync(OUT, "utf8"));
  let bad = 0;
  const listed = new Set(sigs.files.map(f => f.path));
  for (const f of sigs.files) {
    const p = path.join(DIR, f.path);
    const good = fs.existsSync(p) && (b => sha256(b) === f.sha256 && crypto.verify(null, b, publicKey, Buffer.from(f.signature, "base64")))(fs.readFileSync(p));
    console.log(`  ${good ? "OK  " : "FAIL"} ${f.path}`); if (!good) bad++;
  }
  for (const f of list) if (!listed.has(f)) { console.log(`  FAIL ${f} is not signed`); bad++; }
  console.log(bad ? `\n${bad} FAILED - a file was changed after it was signed.` : `\nALL ${sigs.files.length} FILES OK`);
  process.exit(bad ? 1 : 0);
}
