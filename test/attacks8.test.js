// SPDX-License-Identifier: Apache-2.0
/* Round 8 (Dec 25, 2026): a fresh round aimed at the code the outside review's fixes added (the count of what is left
   of a lease for "held" releases). Each attack tries to make that count come out too high: by pointing it at the
   wrong starting point, by moving the held money out another way first, or by feeding it bad limits.
   A crash is NOT counted as a block: each refusal must carry the right code. */
import * as xrpl from "xrpl";
import { lease, toSettleWindow } from "./setup-helpers.js";
import { wallet } from "./fake-ledger.js";
import * as de from "../blocks/deposit-escrow.js";
import { submit, submitBlob } from "../blocks/xrpl-safe.js";
const results = [], controls = [];
async function attack(a, n, fn) { let v; try { v = (await fn()) ? "GOT THROUGH" : "BLOCKED"; } catch (e) { v = "GOT THROUGH"; console.log("   crashed: " + (e.code || "") + " " + e.message); } results.push(v); console.log(`${v === "BLOCKED" ? "✓ BLOCKED    " : "✗ GOT THROUGH"}  [${a}] ${n}`); }
async function control(n, fn) { let ok = false; try { ok = !!(await fn()); } catch (e) { console.log("   why: " + (e.code || "") + " " + e.message); } controls.push(ok); console.log(`${ok ? "✓ WORKS      " : "✗ BROKEN     "}  [honest] ${n}`); }
const refusedWith = async (code, fn) => { try { await fn(); return false; } catch (e) { if (e.code !== code) console.log(`   (refused with ${e.code}: ${e.message})`); return e.code === code; } };
const bal = (L, w) => L.accounts.get(w.address ?? w).Balance;
const refuse = (c, w, on = true) => { const a = c.L.accounts.get(w.address); a.Flags = on ? a.Flags | de.LSF_DEPOSIT_AUTH : a.Flags & ~de.LSF_DEPOSIT_AUTH; };
async function settleSplit(c, lz, terms, ref, toTenant, toLandlord, blocked = []) {
  const p = await de.proposeSettlement(c.L, { ref, terms, toTenantDrops: toTenant, toLandlordDrops: toLandlord });
  const sigs = [await de.signSettlement(c.L, p, c.arb, terms), await de.signSettlement(c.L, p, c.landlord, terms)];
  for (const w of blocked) refuse(c, w);
  const r = await de.settle(c.L, c.arb, { proposal: p, signatures: sigs, releaseSecret: lz.releaseSecret, terms });
  for (const w of blocked) refuse(c, w, false);
  return r;
}
async function heldToLandlord(c, terms, ref, drops, o = {}) {
  const l0 = bal(c.L, c.landlord);
  const h = await de.proposeSettlement(c.L, { ref, terms, toTenantDrops: "0", toLandlordDrops: drops, kind: "held", ...o });
  const hs = [await de.signSettlement(c.L, h, c.landlord, terms, o), await de.signSettlement(c.L, h, c.arb, terms, o)];
  await de.payHeld(c.L, wallet(c.L), { proposal: h, signatures: hs, terms, ...o });
  return bal(c.L, c.landlord) - l0;
}
async function secondLease(c) {
  const lz = de.newLease();
  const terms = de.makeTerms({ leaseId: lz.leaseId, tenant: c.tenant.address, landlord: c.landlord.address, arbiter: c.arb.address, settlementAccount: c.s.address,
    amountDrops: "2000000000", condition: lz.condition, leaseEnd: c.terms.finishAfter + 946684800, graceDays: 30 });
  await de.confirmReleaseSecret(c.L, c.arb, { terms, releaseSecret: lz.releaseSecret });
  return { lz, terms, ref: await de.createDeposit(c.L, c.tenant, terms) };
}
const hashOfLast = (L, type, by) => { const all = [...L.txs.values?.() ?? L.txs]; const e = all.filter(x => (x.tx_json || x.tx || x).TransactionType === type && (!by || (x.tx_json || x.tx || x).Account === by)).at(-1); return e && (e.hash || (e.tx_json || e.tx || e).hash); };
/** The settlement account (2 of 3 signers) sends an ordinary payment that is no settlement at all. */
async function plainPaymentOut(c, to, drops) {
  const tx = await c.L.autofill({ TransactionType: "Payment", Account: c.s.address, Destination: to, Amount: drops, SigningPubKey: "" });
  tx.Fee = "60"; tx.SigningPubKey = "";
  return submitBlob(c.L, xrpl.multisign([c.landlord.sign(tx, true).tx_blob, c.arb.sign(tx, true).tx_blob]));
}

/* ---------- pointing the count at the wrong starting point ---------- */
await attack("start", "Lease A is paid in full. A held proposal names, as A's release, a later failed attempt to release A again (so A's payouts fall before the count starts)", async () => {
  const c = await lease(); toSettleWindow(c);
  await settleSplit(c, c.lz, c.terms, c.ref, "1500000000", "500000000");
  const again = { TransactionType: "EscrowFinish", Account: c.tenant.address, Owner: c.ref.owner, OfferSequence: c.ref.sequence, Condition: c.lz.condition, Fulfillment: c.lz.releaseSecret };
  let h; try { h = (await submit(c.L, c.tenant, again)).hash; } catch (e) { h = e.hash ?? e.extra?.hash ?? hashOfLast(c.L, "EscrowFinish", c.tenant.address); }
  if (!h) throw new Error("setup: the failed finish left no hash");
  return !(await refusedWith("NOT_FINISHED", () => heldToLandlord(c, c.terms, c.ref, "400000", { finishHash: h })));
});
await attack("start", "Two leases on one account; A is paid in full. A held proposal against A names lease B's later release as A's", async () => {
  const c = await lease(), b = await secondLease(c); toSettleWindow(c);
  await settleSplit(c, c.lz, c.terms, c.ref, "1500000000", "500000000");
  const aFinish = hashOfLast(c.L, "EscrowFinish");
  await settleSplit(c, b.lz, b.terms, b.ref, "100000", "1999900000", [c.tenant]);             // B: the tenant's share stays held
  const bFinish = hashOfLast(c.L, "EscrowFinish");
  if (!bFinish || bFinish === aFinish) throw new Error("setup: no release found for B");
  return !(await refusedWith("NOT_FINISHED", () => heldToLandlord(c, c.terms, c.ref, "400000", { finishHash: bFinish })));
});
await attack("start", "The release is named by the hash of some other transaction altogether (a payout)", async () => {
  const c = await lease(); toSettleWindow(c);
  await settleSplit(c, c.lz, c.terms, c.ref, "100000", "1999900000", [c.tenant]);
  const pay = hashOfLast(c.L, "Payment", c.s.address);
  if (!pay) throw new Error("setup: no payout found");
  return !(await refusedWith("NOT_FINISHED", () => heldToLandlord(c, c.terms, c.ref, "100000", { finishHash: pay })));
});
for (const bad of ["", "zz", "AB".repeat(31), 12, {}]) await attack("start", `The release hash is ${JSON.stringify(bad)}`, async () => {
  const c = await lease(); toSettleWindow(c);
  await settleSplit(c, c.lz, c.terms, c.ref, "100000", "1999900000", [c.tenant]);
  return !(await refusedWith("BAD_INPUT", () => heldToLandlord(c, c.terms, c.ref, "100000", { finishHash: bad })));
});

/* ---------- the held money leaves another way first ---------- */
await attack("moved", "The tenant's held share is sent out by two signers as an ordinary payment (no settlement), and a held proposal then releases the same share again from the fee float", async () => {
  const c = await lease(); toSettleWindow(c);
  await settleSplit(c, c.lz, c.terms, c.ref, "100000", "1999900000", [c.tenant]);
  const friend = wallet(c.L); await plainPaymentOut(c, friend.address, "100000");
  return !(await refusedWith("NOT_FUNDED", () => heldToLandlord(c, c.terms, c.ref, "100000")));
});
await attack("moved", "Half the held share leaves as an ordinary payment; a held proposal then releases the whole share", async () => {
  const c = await lease(); toSettleWindow(c);
  await settleSplit(c, c.lz, c.terms, c.ref, "100000", "1999900000", [c.tenant]);
  const friend = wallet(c.L); await plainPaymentOut(c, friend.address, "50000");
  return !(await refusedWith("NOT_FUNDED", () => heldToLandlord(c, c.terms, c.ref, "100000")));
});
await control("After half left that way, the other half can still be released, and no more", async () => {
  const c = await lease(); toSettleWindow(c);
  await settleSplit(c, c.lz, c.terms, c.ref, "100000", "1999900000", [c.tenant]);
  const friend = wallet(c.L); await plainPaymentOut(c, friend.address, "50000");
  return (await heldToLandlord(c, c.terms, c.ref, "50000")) === 50000n && await refusedWith("NOT_FUNDED", () => heldToLandlord(c, c.terms, c.ref, "1"));
});
await attack("moved", "Money sent INTO the settlement account after the payout is counted as more of the lease to release", async () => {
  const c = await lease(); toSettleWindow(c);
  await settleSplit(c, c.lz, c.terms, c.ref, "1500000000", "500000000");
  await submit(c.L, c.tenant, { TransactionType: "Payment", Account: c.tenant.address, Destination: c.s.address, Amount: "900000" });
  return !(await refusedWith("NOT_FUNDED", () => heldToLandlord(c, c.terms, c.ref, "400000")));
});

/* ---------- bad limits ---------- */
for (const bad of [0, -1, 1.5, "3", 5001, NaN, Infinity]) await attack("limits", `historyPages: ${typeof bad === "string" ? JSON.stringify(bad) : String(bad)}`, async () => {
  const c = await lease(); toSettleWindow(c);
  await settleSplit(c, c.lz, c.terms, c.ref, "100000", "1999900000", [c.tenant]);
  return !(await refusedWith("BAD_INPUT", () => heldToLandlord(c, c.terms, c.ref, "100000", { historyPages: bad })));
});
await control("A held share is released with the real release named by its hash", async () => {
  const c = await lease(); toSettleWindow(c);
  await settleSplit(c, c.lz, c.terms, c.ref, "100000", "1999900000", [c.tenant]);
  return (await heldToLandlord(c, c.terms, c.ref, "100000", { finishHash: hashOfLast(c.L, "EscrowFinish") })) === 100000n;
});
const t = results.filter(v => v !== "BLOCKED").length, b = controls.filter(x => !x).length;
console.log(`\n${results.length} attacks: ${results.length - t} blocked, ${t} got through · ${controls.length} honest checks: ${controls.length - b} work`);
process.exit(t || b ? 1 : 0);
