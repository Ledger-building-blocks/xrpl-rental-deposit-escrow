// SPDX-License-Identifier: Apache-2.0
/* Round 5: retries after failures, what ends up public on the ledger, letter-case and encoding tricks, photo input,
   and the repository itself (secrets, mainnet endpoints, CI permissions, pinned dependencies). "BLOCKED" is good. */
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { attack, control, finish, refusedWith } from "./harness.js";
import { lease, toSettleWindow, toRefundable } from "./setup-helpers.js";
import * as de from "../blocks/deposit-escrow.js";
import * as pp from "../blocks/photo-proof.js";
import { ProcessedIds, readMemo } from "../blocks/xrpl-safe.js";

const go = async (c, split = ["1500000000", "500000000"], signers = ["tenant", "landlord"]) => {
  const p = await de.proposeSettlement(c.L, { ref: c.ref, terms: c.terms, toTenantDrops: split[0], toLandlordDrops: split[1] });
  const sigs = []; for (const s of signers) sigs.push(await de.signSettlement(c.L, p, s === "arbiter" ? c.arb : c[s], c.terms));
  return { p, sigs };
};
const settleArgs = (c, p, sigs, extra = {}) => ({ proposal: p, signatures: sigs, releaseSecret: c.lz.releaseSecret, terms: c.terms, ...extra });
const ROOT = new URL("..", import.meta.url).pathname;
const files = (d = ROOT) => readdirSync(d).flatMap(f => { const p = join(d, f);
  if ([".git", "node_modules"].includes(f)) return []; return statSync(p).isDirectory() ? files(p) : [p]; });
const text = p => readFileSync(p, "utf8");

/* ---- retries ---- */
await attack("retry", "A fee spike refuses the finish before sending, and a later retry is wrongly blocked as a duplicate", async () => {
  const c = await lease(); toSettleWindow(c); const { p, sigs } = await go(c); const processed = new ProcessedIds();
  c.L.feeOverride = 999999n;
  const first = await refusedWith("FEE_TOO_HIGH", () => de.settle(c.L, c.tenant, settleArgs(c, p, sigs), { processed }));
  c.L.feeOverride = null;
  try { await de.settle(c.L, c.tenant, settleArgs(c, p, sigs), { processed }); return !first; } catch (_) { return true; }
});
await attack("retry", "A refund of a deposit that was settled is reported as a refund", async () => {
  const c = await lease(); toSettleWindow(c); const { p, sigs } = await go(c);
  await de.settle(c.L, c.tenant, settleArgs(c, p, sigs)); toRefundable(c);
  const r = await de.refund(c.L, c.landlord, c.ref);
  return !r.alreadyClosed || r.refundedDrops !== null;
});

/* ---- what is public on the ledger ---- */
await attack("public", "Settlement payouts carry the reason, the split's terms or anything beyond the lease and proposal IDs", async () => {
  const c = await lease(); toSettleWindow(c);
  const p = await de.proposeSettlement(c.L, { ref: c.ref, terms: c.terms, toTenantDrops: "1500000000", toLandlordDrops: "500000000", reasonHash: "AB".repeat(32) });
  const sigs = [await de.signSettlement(c.L, p, c.tenant, c.terms), await de.signSettlement(c.L, p, c.landlord, c.terms)];
  await de.settle(c.L, c.tenant, settleArgs(c, p, sigs));
  return [...c.L.txs.values()].some(t => { const m = readMemo(t.tx); return m && m.t === "settle" && Object.keys(m).sort().join() !== "l,p,t,v"; })
    || JSON.stringify([...c.L.txs.values()].map(t => t.tx)).includes("AB".repeat(32));
});
await attack("public", "The deposit's or the arbiter's on-ledger notes carry anything beyond a lease ID and public fingerprints", async () => {
  const c = await lease();
  const ours = [...c.L.txs.values()].map(t => readMemo(t.tx)).filter(Boolean);
  return ours.some(m => (m.t === "deposit" && Object.keys(m).sort().join() !== "l,t,v") || (m.t === "secret-ok" && Object.keys(m).sort().join() !== "c,l,t,v"));
});

/* ---- letter case and encoding ---- */
await attack("encoding", "The same lease ID in lower case is treated as a different lease (a second deposit for one lease)", async () => {
  const c = await lease(); const t2 = { ...c.terms, leaseId: c.terms.leaseId.toLowerCase() };
  try { await de.createDeposit(c.L, c.tenant, t2); return true; } catch (_) { return false; }
});
await attack("encoding", "A release secret in lower case, or with stray characters, is treated differently by the library and the ledger", async () => {
  const c = await lease(); toSettleWindow(c); const { p, sigs } = await go(c);
  const bad = [c.lz.releaseSecret + "00", " " + c.lz.releaseSecret, c.lz.releaseSecret.slice(0, -2)];
  for (const r of bad) if (!(await refusedWith("BAD_SECRET", () => de.settle(c.L, c.tenant, settleArgs(c, p, sigs, { releaseSecret: r }))))) return true;
  // lower case: the library either accepts it (the same secret) or refuses before sending anything; both are safe
  try { await de.settle(c.L, c.tenant, settleArgs(c, p, sigs, { releaseSecret: c.lz.releaseSecret.toLowerCase() })); } catch (e) { if (e.code !== "BAD_SECRET") return true; }
  return false;
});

/* ---- photo input ---- */
await attack("photos", "Photos given as text, as empty bytes, or as a hash pretending to be a photo", async () => {
  const r = [() => pp.hashPhoto("data"), () => pp.hashPhoto(new Uint8Array(0)), () => pp.commitPhotoSet(["not-a-hash"]), () => pp.commitPhotoSet([pp.hashPhoto(new Uint8Array([1]))], "short-salt")];
  return r.some(f => { try { f(); return true; } catch (_) { return false; } });
});
await attack("photos", "Proofs for positions outside the set", async () => {
  const set = [1, 2, 3].map(i => pp.hashPhoto(new Uint8Array([i])));
  return [-1, 3, 1.5, "0"].some(i => { try { pp.inclusionProof(set, i); return true; } catch (_) { return false; } });
});

/* ---- the repository itself ---- */
await attack("repo", "A seed, a private key or a filled-in .env is committed", async () => {
  const seed = /\bs[1-9A-HJ-NP-Za-km-z]{28,33}\b/, priv = /PRIVATE KEY|"privateKey"\s*:\s*"[0-9A-F]{64}/i;
  const env = text(join(ROOT, ".env.example")).split("\n").filter(l => /=/.test(l) && !l.startsWith("#")).some(l => l.split("=")[1].trim() !== "");
  return env || files().filter(f => !f.endsWith("package-lock.json") && !f.endsWith("attacks5.test.js")).some(f => { const t = text(f); return seed.test(t.replace(/sEd[A-Za-z]*\.\.\./g, "")) || priv.test(t); })
    || !/^\.env$/m.test(text(join(ROOT, ".gitignore")));
});
await attack("repo", "A mainnet endpoint appears anywhere in the code", async () =>
  files().filter(f => /\.(js|json|yml|md)$/.test(f) && !f.endsWith("package-lock.json")).some(f => /s[12]\.ripple\.com|xrplcluster\.com|xrpl\.ws\b|mainnet\.xrpl/i.test(text(f))));
await attack("repo", "A CI workflow can write to the repo, keeps git credentials, runs install scripts or uses third-party actions", async () => {
  const wf = readdirSync(join(ROOT, ".github/workflows")).map(f => text(join(ROOT, ".github/workflows", f)));
  return wf.some(w => !/permissions:\s*\n\s*contents: read/.test(w) || /write/.test(w.replace(/#.*$/gm, "")) || !/persist-credentials: false/.test(w)
    || /npm (install|ci)(?! --ignore-scripts)/.test(w) || /uses: (?!actions\/)/.test(w) || /secrets\./.test(w));
});
await attack("repo", "Dependencies with version ranges (a new release could slip in unreviewed code)", async () => {
  const pk = JSON.parse(text(join(ROOT, "package.json")));
  return Object.values({ ...pk.dependencies, ...pk.devDependencies }).some(v => !/^\d+\.\d+\.\d+$/.test(v));
});

/* ---- honest use ---- */
await control("After a refused-before-sending finish, the same settlement goes through on retry", async () => {
  const c = await lease(); toSettleWindow(c); const { p, sigs } = await go(c); const processed = new ProcessedIds();
  c.L.feeOverride = 999999n; await de.settle(c.L, c.tenant, settleArgs(c, p, sigs), { processed }).catch(() => {}); c.L.feeOverride = null;
  return (await de.settle(c.L, c.tenant, settleArgs(c, p, sigs), { processed })).payouts.length === 2;
});

finish("round 5");
