// SPDX-License-Identifier: Apache-2.0
/* Round 3: keys and signers changing under a settlement, races on the newer paths, flooding account histories so
   records can't be found, proposals moved between leases, and secrets reaching logs. "BLOCKED" is good. */
import * as xrpl from "xrpl";
import { attack, control, finish, refusedWith } from "./harness.js";
import { lease, toSettleWindow } from "./setup-helpers.js";
import { wallet } from "./fake-ledger.js";
import * as de from "../blocks/deposit-escrow.js";
import * as pp from "../blocks/photo-proof.js";
import { ProcessedIds, submit, createLogger } from "../blocks/xrpl-safe.js";

const go = async (c, split = ["1500000000", "500000000"], signers = ["tenant", "landlord"], extra = {}, signOpts = {}) => {
  const p = await de.proposeSettlement(c.L, { ref: c.ref, terms: c.terms, toTenantDrops: split[0], toLandlordDrops: split[1], ...extra });
  const sigs = []; for (const s of signers) sigs.push(await de.signSettlement(c.L, p, s === "arbiter" ? c.arb : c[s], c.terms, signOpts));
  return { p, sigs };
};
const settleArgs = (c, p, sigs, extra = {}) => ({ proposal: p, signatures: sigs, releaseSecret: c.lz.releaseSecret, terms: c.terms, ...extra });
const heldLease = async () => {
  const c = await lease(); toSettleWindow(c);
  const { p, sigs } = await go(c, ["1200000000", "800000000"], ["arbiter", "landlord"]);
  c.L.accounts.get(c.tenant.address).Flags |= de.LSF_DEPOSIT_AUTH;
  const r = await de.settle(c.L, c.arb, settleArgs(c, p, sigs));
  c.L.accounts.get(c.tenant.address).Flags &= ~de.LSF_DEPOSIT_AUTH;
  c.finishHash = r.finishHash;
  return c;
};

/* ---- keys changing under a settlement ---- */
await attack("keys", "The landlord signs with a regular key, then removes it before the settlement is submitted", async () => {
  const c = await lease(); const rk = xrpl.Wallet.generate("ed25519");
  await submit(c.L, c.landlord, { TransactionType: "SetRegularKey", Account: c.landlord.address, RegularKey: rk.classicAddress });
  toSettleWindow(c);
  const p = await de.proposeSettlement(c.L, { ref: c.ref, terms: c.terms, toTenantDrops: "1500000000", toLandlordDrops: "500000000" });
  const asLandlord = { address: c.landlord.address, sign: (tx, multi) => rk.sign(tx, multi ? c.landlord.address : false) };
  const sigs = [await de.signSettlement(c.L, p, c.tenant, c.terms), await de.signSettlement(c.L, p, asLandlord, c.terms)];
  await submit(c.L, c.landlord, { TransactionType: "SetRegularKey", Account: c.landlord.address });
  return !(await refusedWith("BAD_SIGNATURES", () => de.settle(c.L, c.tenant, settleArgs(c, p, sigs))));
});
await attack("keys", "A signer signs with a master key they had already disabled", async () => {
  const c = await lease(); const rk = xrpl.Wallet.generate("ed25519");
  await submit(c.L, c.landlord, { TransactionType: "SetRegularKey", Account: c.landlord.address, RegularKey: rk.classicAddress });
  await submit(c.L, c.landlord, { TransactionType: "AccountSet", Account: c.landlord.address, SetFlag: 4 });
  toSettleWindow(c); const { p, sigs } = await go(c);
  return !(await refusedWith("BAD_SIGNATURES", () => de.settle(c.L, c.tenant, settleArgs(c, p, sigs))));
});
await attack("keys", "Someone signs with a key derived for another account and claims to be the landlord", async () => {
  const c = await lease(); toSettleWindow(c);
  const p = await de.proposeSettlement(c.L, { ref: c.ref, terms: c.terms, toTenantDrops: "0", toLandlordDrops: "2000000000" });
  const x = xrpl.Wallet.generate("ed25519");
  const fake = { proposalId: p.proposalId, signer: c.landlord.address, blobs: p.txs.map(tx => x.sign(tx, c.landlord.address).tx_blob) };
  const t = await de.signSettlement(c.L, p, c.tenant, c.terms);
  return !(await refusedWith("BAD_SIGNATURES", () => de.settle(c.L, c.landlord, settleArgs(c, p, [t, fake]))));
});

/* ---- races on the newer paths ---- */
await attack("race", "Two held-money releases paid at the same moment", async () => {
  const c = await heldLease(); const processed = new ProcessedIds();
  const { p, sigs } = await go(c, ["1200000000", "0"], ["tenant", "landlord"], { kind: "held", finishHash: c.finishHash }, { finishHash: c.finishHash });
  const r = await Promise.allSettled([1, 2].map(() => de.payHeld(c.L, c.tenant, { proposal: p, signatures: sigs, terms: c.terms, finishHash: c.finishHash }, { processed })));
  return r.filter(x => x.status === "fulfilled").length !== 1;
});
await attack("race", "Two different held-money releases for the same money, signed by different pairs", async () => {
  const c = await heldLease();
  const a = await go(c, ["1200000000", "0"], ["tenant", "landlord"], { kind: "held" });
  const b = await go(c, ["0", "1200000000"], ["arbiter", "landlord"], { kind: "held" });
  const r = await Promise.allSettled([de.payHeld(c.L, c.tenant, { proposal: a.p, signatures: a.sigs, terms: c.terms }), de.payHeld(c.L, c.landlord, { proposal: b.p, signatures: b.sigs, terms: c.terms })]);
  return r.filter(x => x.status === "fulfilled").length !== 1;
});
await attack("race", "Settling with one proposal while a second, different one is also fully signed", async () => {
  const c = await lease(); toSettleWindow(c);
  const a = await go(c), b = await go(c, ["0", "2000000000"], ["arbiter", "landlord"]);
  await de.settle(c.L, c.tenant, settleArgs(c, a.p, a.sigs));
  try { await de.settle(c.L, c.arb, settleArgs(c, b.p, b.sigs)); return true; } catch (_) {}
  try { await de.submitPayouts(c.L, { proposal: b.p, combined: de.combineSignatures(b.p, b.sigs, c.terms), terms: c.terms }); return true; } catch (_) { return false; }
});

/* ---- flooding account histories ---- */
await attack("flood", "Flooding the arbiter's history after the deposit so the arbiter's confirmation can't be found (blocking every settlement)", async () => {
  const c = await lease(); c.L.flood(c.arb.address, 12000); toSettleWindow(c);
  try { const { p, sigs } = await go(c); await de.settle(c.L, c.tenant, settleArgs(c, p, sigs)); return false; } catch (_) { return true; }
});
await attack("flood", "Flooding the tenant's history so the finish of the deposit can't be found (stranding a held share)", async () => {
  const c = await heldLease(); c.L.flood(c.tenant.address, 12000);
  try {
    const { p, sigs } = await go(c, ["1200000000", "0"], ["tenant", "landlord"], { kind: "held", finishHash: c.finishHash }, { finishHash: c.finishHash });
    await de.payHeld(c.L, c.landlord, { proposal: p, signatures: sigs, terms: c.terms, finishHash: c.finishHash });
    return false;
  } catch (_) { return true; }
});
await attack("flood", "Flooding a party's history so a photo anchor can't be shown", async () => {
  const c = await lease(); const cm = pp.commitPhotoSet([pp.hashPhoto(new Uint8Array([1, 2, 3]))]);
  const a = await pp.anchorPhotoSet(c.L, c.tenant, { leaseId: c.terms.leaseId, stage: "move-out", commitment: cm.commitment });
  c.L.flood(c.tenant.address, 12000);
  const v = await pp.verifyAnchor(c.L, a.hash, { leaseId: c.terms.leaseId, parties: { tenant: c.tenant.address, landlord: c.landlord.address } });
  return !(v && v.commitment === cm.commitment && v.role === "tenant" && v.closeTime === a.closeTime);
});
await attack("flood", "A fake hash passed as 'the finish of the deposit' (another lease's finish, or a refund)", async () => {
  const c = await heldLease(), d = await heldLease();
  return !(await refusedWith("NOT_FINISHED", () => go(c, ["1200000000", "0"], ["tenant", "landlord"], { kind: "held", finishHash: d.finishHash })));
});
await attack("flood", "A photo anchor checked by hash that belongs to a stranger or another lease", async () => {
  const c = await lease(); const x = wallet(c.L), cm = pp.commitPhotoSet([pp.hashPhoto(new Uint8Array([9]))]);
  const a = await pp.anchorPhotoSet(c.L, x, { leaseId: c.terms.leaseId, stage: "move-in", commitment: cm.commitment });
  const b = await pp.anchorPhotoSet(c.L, c.tenant, { leaseId: de.newLease().leaseId, stage: "move-in", commitment: cm.commitment });
  const P = { leaseId: c.terms.leaseId, parties: { tenant: c.tenant.address, landlord: c.landlord.address } };
  return !!(await pp.verifyAnchor(c.L, a.hash, P)) || !!(await pp.verifyAnchor(c.L, b.hash, P));
});

/* ---- proposals moved between leases ---- */
await attack("cross-lease", "A fully signed proposal from one lease used on another lease between the same people", async () => {
  const c = await lease(); toSettleWindow(c); const { p, sigs } = await go(c, ["0", "2000000000"]);
  const d = await lease(); toSettleWindow(d);
  return !(await refusedWith("BAD_PROPOSAL", () => de.settle(d.L, d.tenant, settleArgs(d, p, sigs))));
});
await attack("cross-lease", "Re-using one release secret (condition) for a second lease, so revealing one unlocks both", async () => {
  const c = await lease(); const t2 = de.makeTerms({ ...c.terms, leaseId: de.newLease().leaseId, leaseEnd: c.terms.finishAfter + 946684800 + 100 });
  try { await de.createDeposit(c.L, c.tenant, t2); return true; } catch (_) { return false; }
});

/* ---- secrets reaching logs ---- */
await attack("logs", "An error carrying the release secret or a seed is logged as-is", async () => {
  const lines = [], log = createLogger(l => lines.push(l)), c = await lease();
  log("settle.failed", { error: { message: "boom", releaseSecret: c.lz.releaseSecret, nested: [{ s: c.tenant.seed }] }, note: `secret ${c.lz.releaseSecret}` });
  const out = lines.join("\n");
  return out.includes(c.lz.releaseSecret) || out.includes(c.tenant.seed) || out.includes(c.lz.releaseSecret.slice(8, 72));
});

/* ---- honest use ---- */
await control("A settlement interrupted after the finish is completed with the finish hash, even with a flooded history", async () => {
  const c = await lease(); toSettleWindow(c); const { p, sigs } = await go(c);
  const orig = c.L.submitAndWait.bind(c.L); let n = 0;
  c.L.submitAndWait = async blob => { if (++n === 2) c.L.dropNextResponse = "offline"; return orig(blob); };
  let err; try { await de.settle(c.L, c.tenant, settleArgs(c, p, sigs)); } catch (e) { err = e; }
  c.L.submitAndWait = orig; c.L.flood(c.tenant.address, 12000);
  if (err?.code !== "UNKNOWN_OUTCOME" || !err.finishHash) return false;
  const r = await de.submitPayouts(c.L, { proposal: p, combined: de.combineSignatures(p, sigs, c.terms), terms: c.terms, finishHash: err.finishHash });
  return r.length === 1;
});
await control("A signer who rotated to a regular key before signing can still sign", async () => {
  const c = await lease(); const rk = xrpl.Wallet.generate("ed25519");
  await submit(c.L, c.landlord, { TransactionType: "SetRegularKey", Account: c.landlord.address, RegularKey: rk.classicAddress });
  toSettleWindow(c);
  const p = await de.proposeSettlement(c.L, { ref: c.ref, terms: c.terms, toTenantDrops: "1500000000", toLandlordDrops: "500000000" });
  const asLandlord = { address: c.landlord.address, sign: (tx, multi) => rk.sign(tx, multi ? c.landlord.address : false) };
  const sigs = [await de.signSettlement(c.L, p, c.tenant, c.terms), await de.signSettlement(c.L, p, asLandlord, c.terms)];
  return (await de.settle(c.L, c.tenant, settleArgs(c, p, sigs))).payouts.length === 2;
});

finish("round 3");
