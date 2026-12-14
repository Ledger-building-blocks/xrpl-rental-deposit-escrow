// SPDX-License-Identifier: Apache-2.0
/* The same harness as the other add-ons: an "attack" passes when it is BLOCKED; a "control" (honest use) passes when it WORKS. */
const results = [], controls = [];
export async function attack(area, name, fn) {
  let v;
  try { v = (await fn()) ? "GOT THROUGH" : "BLOCKED"; }
  catch (e) { v = "BLOCKED"; if (process.env.WHY) console.log("   why: " + e.message); }
  results.push(v);
  console.log(`${v === "BLOCKED" ? "✓ BLOCKED    " : "✗ GOT THROUGH"}  [${area}] ${name}`);
}
export async function control(name, fn) {
  let ok = false;
  try { ok = !!(await fn()); } catch (e) { console.log("   why: " + e.message); }
  controls.push(ok);
  console.log(`${ok ? "✓ WORKS      " : "✗ BROKEN     "}  [honest] ${name}`);
}
/** Run fn and report whether it threw with the given error code (so an attack is only "blocked" for the right reason). */
export async function refusedWith(code, fn) { try { await fn(); return false; } catch (e) { if (e.code !== code && process.env.WHY) console.log(`   (refused with ${e.code}: ${e.message})`); return e.code === code; } }
export function finish(label) {
  const t = results.filter(v => v !== "BLOCKED").length, b = controls.filter(x => !x).length;
  console.log(`\n${label}: ${results.length} attacks: ${results.length - t} blocked, ${t} got through · ${controls.length} honest checks: ${controls.length - b} work`);
  process.exit(t || b ? 1 : 0);
}
