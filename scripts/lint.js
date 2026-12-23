// SPDX-License-Identifier: Apache-2.0
/* Lint: every source file parses, carries the license header, and the library code avoids the patterns this
   add-on forbids (local clock, non-crypto randomness, floats for money, dynamic code, console output). */
import fs from "fs"; import path from "path"; import { execFileSync } from "child_process";
const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");
const files = ["blocks", "demo", "scripts", "test"].flatMap(d => fs.readdirSync(path.join(ROOT, d)).filter(f => f.endsWith(".js")).map(f => path.join(d, f)));
const problems = [];
for (const f of files) {
  const src = fs.readFileSync(path.join(ROOT, f), "utf8");
  try { execFileSync(process.execPath, ["--check", path.join(ROOT, f)], { stdio: "pipe" }); } catch (e) { problems.push(`${f}: doesn't parse: ${String(e.stderr).split("\n")[0]}`); }
  if (!src.startsWith("// SPDX-License-Identifier: Apache-2.0")) problems.push(`${f}: missing the SPDX license header`);
  if (/\beval\s*\(|new Function\s*\(/.test(src)) problems.push(`${f}: dynamic code (eval / new Function)`);
  if (f.startsWith("blocks/")) {
    const code = src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "");
    // One file may read this computer's clock: the lying-server guard compares each server's newest ledger with it,
    // because a server stuck in the past is one way to lie. Nothing about money or deadlines is decided from it.
    if (f !== "blocks/ledger-quorum.js" && /Date\.now\(\)|new Date\(\)/.test(code)) problems.push(`${f}: uses the local clock (use ledger close time)`);
    if (/Math\.random/.test(code)) problems.push(`${f}: uses Math.random (use a crypto random source)`);
    if (/parseFloat|toFixed\(/.test(code)) problems.push(`${f}: floating-point money handling`);
    if (/console\.(log|error|warn|info)/.test(code)) problems.push(`${f}: writes to the console (use the redacting logger)`);
  }
}
if (problems.length) { console.log(problems.join("\n")); process.exit(1); }
console.log(`lint: ${files.length} files clean`);
