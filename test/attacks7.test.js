// SPDX-License-Identifier: Apache-2.0
/* Round 7 (outside review by a second AI, Dec 24-25, 2026). It was given this repo cold and asked to break it.
   What got through:
   - A "held" release (for a share that stayed in the settlement account) was capped only at the lease's original
     deposit and at the account's whole balance. After a lease was paid in full, a held proposal against it paid again:
     out of the fee float, or, where two leases shared one settlement account, out of the other lease's deposit.
   - One account named as both tenant and landlord produced a two-party photo "agreement".
   - The bare 32 bytes inside a release secret, quoted in a log sentence, weren't redacted.
   And four checks no test would miss if deleted: the deposit's condition in the landlord's check, that the arbiter's
   confirmation is validated, the balance check before payouts, and that the release delivered the exact deposit.
   Here a crash is NOT counted as a block, and a refusal counts only with the right error code. */
import { lease, toSettleWindow } from "./setup-helpers.js";
import { wallet } from "./fake-ledger.js";
import * as de from "../blocks/deposit-escrow.js";
import * as pp from "../blocks/photo-proof.js";
import { createLogger } from "../blocks/xrpl-safe.js";
const results = [], controls = [];
async function attack(a, n, fn) { let v; try { v = (await fn()) ? "GOT THROUGH" : "BLOCKED"; } catch (e) { v = "GOT THROUGH"; console.log("   crashed: " + (e.code || "") + " " + e.message); } results.push(v); console.log(`${v === "BLOCKED" ? "✓ BLOCKED    " : "✗ GOT THROUGH"}  [${a}] ${n}`); }
async function control(n, fn) { let ok = false; try { ok = !!(await fn()); } catch (e) { console.log("   why: " + (e.code || "") + " " + e.message); } controls.push(ok); console.log(`${ok ? "✓ WORKS      " : "✗ BROKEN     "}  [honest] ${n}`); }
const refusedWith = async (code, fn) => { try { await fn(); return false; } catch (e) { if (e.code !== code) console.log(`   (refused with ${e.code}: ${e.message})`); return e.code === code; } };
const bal = (L, w) => L.accounts.get(w.address ?? w).Balance;
const lying = (L, lie) => { const t = Object.create(L); t.request = async q => { const r = structuredClone(await L.request(q)); return lie(q, r) ?? r; }; return t; };
const refuse = (c, w, on = true) => { const a = c.L.accounts.get(w.address); a.Flags = on ? a.Flags | de.LSF_DEPOSIT_AUTH : a.Flags & ~de.LSF_DEPOSIT_AUTH; };
/** Settle a lease's deposit with the given split, signed by arbiter + landlord. `blocked` payees refuse incoming money (their share stays held). */
async function settleSplit(c, lz, terms, ref, toTenant, toLandlord, blocked = []) {
  const p = await de.proposeSettlement(c.L, { ref, terms, toTenantDrops: toTenant, toLandlordDrops: toLandlord });
  const sigs = [await de.signSettlement(c.L, p, c.arb, terms), await de.signSettlement(c.L, p, c.landlord, terms)];
  for (const w of blocked) refuse(c, w);
  const r = await de.settle(c.L, c.arb, { proposal: p, signatures: sigs, releaseSecret: lz.releaseSecret, terms });
  for (const w of blocked) refuse(c, w, false);
  return r;
}
/** A held proposal signed by landlord + arbiter and paid. Returns what the landlord gained. */
async function heldToLandlord(c, terms, ref, drops, client = c.L) {
  const l0 = bal(c.L, c.landlord);
  const h = await de.proposeSettlement(client, { ref, terms, toTenantDrops: "0", toLandlordDrops: drops, kind: "held" });
  const hs = [await de.signSettlement(client, h, c.landlord, terms), await de.signSettlement(client, h, c.arb, terms)];
  await de.payHeld(c.L, wallet(c.L), { proposal: h, signatures: hs, terms });
  return bal(c.L, c.landlord) - l0;
}
/** A second lease (B) of the same three parties on the SAME settlement account as lease A. */
async function secondLease(c) {
  const lz = de.newLease();
  const terms = de.makeTerms({ leaseId: lz.leaseId, tenant: c.tenant.address, landlord: c.landlord.address, arbiter: c.arb.address, settlementAccount: c.s.address,
    amountDrops: "2000000000", condition: lz.condition, leaseEnd: c.terms.finishAfter + 946684800, graceDays: 30 });
  await de.confirmReleaseSecret(c.L, c.arb, { terms, releaseSecret: lz.releaseSecret });
  return { lz, terms, ref: await de.createDeposit(c.L, c.tenant, terms) };
}

/* ---------- held releases are paid only out of what is left of the lease ---------- */
await attack("held", "Two leases share a settlement account. B's whole deposit sits held there; A was paid out in full. A held proposal against A pays the landlord B's deposit", async () => {
  const c = await lease(), B = await secondLease(c); toSettleWindow(c);
  await settleSplit(c, B.lz, B.terms, B.ref, "1000000000", "1000000000", [c.tenant, c.landlord]);   // B: all held
  await settleSplit(c, c.lz, c.terms, c.ref, "1000000000", "1000000000");                             // A: paid in full
  const before = bal(c.L, c.landlord);
  if (!(await refusedWith("NOT_FUNDED", () => heldToLandlord(c, c.terms, c.ref, "2000000000")))) return true;
  return bal(c.L, c.landlord) !== before;
});
await attack("held", "The same two leases: a held proposal against A for a single drop", async () => {
  const c = await lease(), B = await secondLease(c); toSettleWindow(c);
  await settleSplit(c, B.lz, B.terms, B.ref, "1000000000", "1000000000", [c.tenant, c.landlord]);
  await settleSplit(c, c.lz, c.terms, c.ref, "1000000000", "1000000000");
  return !(await refusedWith("NOT_FUNDED", () => heldToLandlord(c, c.terms, c.ref, "1")));
});
await attack("held", "One lease, 100,000 drops held. A held proposal pays 500,000: the other 400,000 is the account's fee float", async () => {
  const c = await lease(); toSettleWindow(c);
  await settleSplit(c, c.lz, c.terms, c.ref, "100000", "1999900000", [c.tenant]);
  return !(await refusedWith("NOT_FUNDED", () => heldToLandlord(c, c.terms, c.ref, "400000")));
});
await attack("held", "One lease, settled in full, nothing held. A held proposal still pays 400,000 out of the fee float", async () => {
  const c = await lease(); toSettleWindow(c);
  await settleSplit(c, c.lz, c.terms, c.ref, "1500000000", "500000000");
  return !(await refusedWith("NOT_FUNDED", () => heldToLandlord(c, c.terms, c.ref, "400000")));
});
await attack("held", "The held share is released once, then a second held proposal releases it again", async () => {
  const c = await lease(); toSettleWindow(c);
  await settleSplit(c, c.lz, c.terms, c.ref, "100000", "1999900000", [c.tenant]);
  if ((await heldToLandlord(c, c.terms, c.ref, "100000")) !== 100000n) return true;
  return !(await refusedWith("NOT_FUNDED", () => heldToLandlord(c, c.terms, c.ref, "100000")));
});
await attack("held", "The signers' server hides the payouts already made, so they sign a second release; the submitter's honest server pays it", async () => {
  const c = await lease(); toSettleWindow(c);
  await settleSplit(c, c.lz, c.terms, c.ref, "1500000000", "500000000");
  const liar = lying(c.L, (q, r) => { if (q.command === "account_tx" && q.account === c.s.address) { r.result.transactions = []; delete r.result.marker; } });
  const h = await de.proposeSettlement(liar, { ref: c.ref, terms: c.terms, toTenantDrops: "0", toLandlordDrops: "300000", kind: "held" });
  const hs = [await de.signSettlement(liar, h, c.landlord, c.terms), await de.signSettlement(liar, h, c.arb, c.terms)];
  return !(await refusedWith("NOT_FUNDED", () => de.submitPayouts(c.L, { proposal: h, combined: de.combineSignatures(h, hs, c.terms), terms: c.terms })));
});
await attack("held", "A server that leaves the settlement account's history out altogether is taken to mean 'nothing was paid yet'", async () => {
  const c = await lease(); toSettleWindow(c);
  await settleSplit(c, c.lz, c.terms, c.ref, "1500000000", "500000000");
  const liar = lying(c.L, (q, r) => { if (q.command === "account_tx" && q.account === c.s.address) delete r.result.transactions; });
  return !(await refusedWith("BAD_SERVER", () => de.proposeSettlement(liar, { ref: c.ref, terms: c.terms, toTenantDrops: "0", toLandlordDrops: "300000", kind: "held" })));
});
await attack("held", "A release for more than is left of the lease can be proposed and put in front of the signers (it is only stopped at payout)", async () => {
  const c = await lease(); toSettleWindow(c);
  await settleSplit(c, c.lz, c.terms, c.ref, "100000", "1999900000", [c.tenant]);
  return !(await refusedWith("NOT_FUNDED", () => de.proposeSettlement(c.L, { ref: c.ref, terms: c.terms, toTenantDrops: "0", toLandlordDrops: "100001", kind: "held" })));
});
await control("A held release to both sides, cut short after the first payment, is finished later without paying anyone twice", async () => {
  const c = await lease(); toSettleWindow(c);
  await settleSplit(c, c.lz, c.terms, c.ref, "1200000000", "800000000", [c.tenant, c.landlord]);
  const t0 = bal(c.L, c.tenant), l0 = bal(c.L, c.landlord);
  const h = await de.proposeSettlement(c.L, { ref: c.ref, terms: c.terms, toTenantDrops: "1200000000", toLandlordDrops: "800000000", kind: "held" });
  const hs = [await de.signSettlement(c.L, h, c.landlord, c.terms), await de.signSettlement(c.L, h, c.arb, c.terms)];
  const orig = c.L.submitAndWait.bind(c.L); let n = 0;
  c.L.submitAndWait = async blob => { if (++n === 2) throw new Error("Transaction failed, telINSUF_FEE_P"); return orig(blob); };
  try { await de.payHeld(c.L, wallet(c.L), { proposal: h, signatures: hs, terms: c.terms }); return false; } catch (_) { /* cut short */ }
  c.L.submitAndWait = orig;
  const r = await de.submitPayouts(c.L, { proposal: h, combined: de.combineSignatures(h, hs, c.terms), terms: c.terms });
  return r.length === 1 && bal(c.L, c.tenant) - t0 === 1200000000n && bal(c.L, c.landlord) - l0 === 800000000n;
});
await attack("held", "A stranger floods the settlement account with dust payments until its history can't be read, and the check gives up and allows the release", async () => {
  const c = await lease(); toSettleWindow(c);
  await settleSplit(c, c.lz, c.terms, c.ref, "1500000000", "500000000");
  const real = c.L.request.bind(c.L), dust = { tx_json: { TransactionType: "Payment", Account: wallet(c.L).address, Destination: c.s.address, Amount: "1", Fee: "10", Sequence: 5 }, meta: { TransactionResult: "tesSUCCESS", AffectedNodes: [] }, validated: true, ledger_index: c.L.index };
  let pages = 0; c.L.request = async q => { if (q.command === "account_tx" && q.account === c.s.address && pages++ < 60) return { result: { transactions: Array(200).fill(dust), marker: { i: 0 } } }; return real(q); };
  return !(await refusedWith("TOO_MUCH_HISTORY", () => de.proposeSettlement(c.L, { ref: c.ref, terms: c.terms, toTenantDrops: "0", toLandlordDrops: "300000", kind: "held" })));
});
await control("The same flood, with an honest held share: reading further (historyPages) gets past the dust and the share is paid", async () => {
  const c = await lease(); toSettleWindow(c);
  await settleSplit(c, c.lz, c.terms, c.ref, "1200000000", "800000000", [c.landlord]);
  const real = c.L.request.bind(c.L), dust = { tx_json: { TransactionType: "Payment", Account: wallet(c.L).address, Destination: c.s.address, Amount: "1", Fee: "10", Sequence: 5 }, meta: { TransactionResult: "tesSUCCESS", AffectedNodes: [] }, validated: true, ledger_index: c.L.index };
  c.L.request = async q => {
    if (q.command === "account_tx" && q.account === c.s.address && q.marker && q.marker.dust !== undefined && q.marker.dust < 60) return { result: { transactions: Array(200).fill(dust), marker: { dust: q.marker.dust + 1 } } };
    if (q.command === "account_tx" && q.account === c.s.address && !q.marker) return { result: { transactions: Array(200).fill(dust), marker: { dust: 1 } } };
    if (q.command === "account_tx" && q.account === c.s.address) return real({ ...q, marker: undefined });
    return real(q); };
  const l0 = bal(c.L, c.landlord), o = { historyPages: 100 };
  const h = await de.proposeSettlement(c.L, { ref: c.ref, terms: c.terms, toTenantDrops: "0", toLandlordDrops: "800000000", kind: "held", ...o });
  const hs = [await de.signSettlement(c.L, h, c.landlord, c.terms, o), await de.signSettlement(c.L, h, c.arb, c.terms, o)];
  await de.payHeld(c.L, wallet(c.L), { proposal: h, signatures: hs, terms: c.terms, ...o });
  return bal(c.L, c.landlord) - l0 === 800000000n;
});
await control("A share that was held is released in full later, in two parts, and nothing more", async () => {
  const c = await lease(); toSettleWindow(c);
  await settleSplit(c, c.lz, c.terms, c.ref, "1200000000", "800000000", [c.landlord]);
  return (await heldToLandlord(c, c.terms, c.ref, "300000000")) === 300000000n && (await heldToLandlord(c, c.terms, c.ref, "500000000")) === 500000000n;
});
await control("Both shares held, then released to both sides in one held proposal", async () => {
  const c = await lease(); toSettleWindow(c);
  await settleSplit(c, c.lz, c.terms, c.ref, "1200000000", "800000000", [c.tenant, c.landlord]);
  const t0 = bal(c.L, c.tenant), l0 = bal(c.L, c.landlord);
  const h = await de.proposeSettlement(c.L, { ref: c.ref, terms: c.terms, toTenantDrops: "1200000000", toLandlordDrops: "800000000", kind: "held" });
  const hs = [await de.signSettlement(c.L, h, c.landlord, c.terms), await de.signSettlement(c.L, h, c.arb, c.terms)];
  await de.payHeld(c.L, wallet(c.L), { proposal: h, signatures: hs, terms: c.terms });
  return bal(c.L, c.tenant) - t0 === 1200000000n && bal(c.L, c.landlord) - l0 === 800000000n;
});

/* ---------- photos, logs ---------- */
await attack("photos", "One account is named as both tenant and landlord, anchors once, and gets a two-party agreement", async () => {
  const c = await lease(), set = pp.commitPhotoSet([pp.hashPhoto(new Uint8Array([1, 2, 3]))]);
  await pp.anchorPhotoSet(c.L, c.tenant, { leaseId: c.terms.leaseId, stage: "move-in", commitment: set.commitment });
  return !(await refusedWith("BAD_INPUT", () => pp.readAnchors(c.L, { leaseId: c.terms.leaseId, parties: { tenant: c.tenant.address, landlord: c.tenant.address } })));
});
await attack("photos", "Anchor records from one account, relabelled by hand as the two roles, count as an agreement", async () => {
  const c = await lease(), set = pp.commitPhotoSet([pp.hashPhoto(new Uint8Array([1, 2, 3]))]);
  await pp.anchorPhotoSet(c.L, c.tenant, { leaseId: c.terms.leaseId, stage: "move-in", commitment: set.commitment });
  const a = await pp.readAnchors(c.L, { leaseId: c.terms.leaseId, parties: { tenant: c.tenant.address } });
  return pp.photoAgreement([...a, ...a.map(x => ({ ...x, role: "landlord" }))], "move-in").agreed === true;
});
await attack("photos", "An 'agreement' between a role and itself", async () => {
  const c = await lease(), set = pp.commitPhotoSet([pp.hashPhoto(new Uint8Array([1, 2, 3]))]);
  await pp.anchorPhotoSet(c.L, c.tenant, { leaseId: c.terms.leaseId, stage: "move-in", commitment: set.commitment });
  const a = await pp.readAnchors(c.L, { leaseId: c.terms.leaseId, parties: { tenant: c.tenant.address } });
  return !(await refusedWith("BAD_INPUT", async () => pp.photoAgreement(a, "move-in", ["tenant", "tenant"])));
});
await control("Tenant and landlord each anchor the same photo set from their own accounts: agreed", async () => {
  const c = await lease(), set = pp.commitPhotoSet([pp.hashPhoto(new Uint8Array([1, 2, 3]))]);
  for (const w of [c.tenant, c.landlord]) await pp.anchorPhotoSet(c.L, w, { leaseId: c.terms.leaseId, stage: "move-in", commitment: set.commitment });
  const a = await pp.readAnchors(c.L, { leaseId: c.terms.leaseId, parties: { tenant: c.tenant.address, landlord: c.landlord.address } });
  return pp.photoAgreement(a, "move-in").agreed === true;
});
await attack("logs", "The bare 32 bytes inside the release secret, quoted in a log sentence (upper or lower case), reach the log", async () => {
  const c = await lease(), inner = c.lz.releaseSecret.slice(8), lines = [];
  const log = createLogger(l => lines.push(l), { secrets: [c.lz.releaseSecret] });
  log("debug", { note: `tried ${inner} and then ${inner.toLowerCase()} again`, also: `full: ${c.lz.releaseSecret.toLowerCase()}` });
  return lines.join("").toUpperCase().includes(inner.toUpperCase());
});
await control("A logger told about a secret still logs ordinary fields and hashes untouched", async () => {
  const c = await lease(), lines = []; createLogger(l => lines.push(l), { secrets: [c.lz.releaseSecret] })("deposit.created", { lease: c.terms.leaseId, hash: c.ref.hash });
  return lines[0].includes(c.terms.leaseId) && lines[0].includes(c.ref.hash);
});

/* ---------- four checks no test was watching ---------- */
const escrowOf = c => c.L.escrows.get(`${c.ref.owner}:${c.ref.sequence}`);
await attack("deposit", "The deposit is locked under a different condition than the agreed one, and passes the landlord's check", async () => {
  const c = await lease(); escrowOf(c).Condition = de.newLease().condition;
  return !(await de.depositProblems(c.L, c.ref, c.terms)).some(p => /isn't locked with the agreed condition/.test(p));
});
await attack("arbiter", "The arbiter's confirmation is shown by the server as not validated, and still counts (looked up by hash)", async () => {
  const c = await lease({ confirmArbiter: false }), r = await de.confirmReleaseSecret(c.L, c.arb, { terms: c.terms, releaseSecret: c.lz.releaseSecret });
  const liar = lying(c.L, (q, x) => { if (q.command === "tx") x.result.validated = false; });
  return (await de.arbiterConfirmed(liar, c.terms, { hash: r.hash })) !== false;
});
await attack("arbiter", "The same, found by searching the arbiter's history", async () => {
  const c = await lease({ confirmArbiter: false }); await de.confirmReleaseSecret(c.L, c.arb, { terms: c.terms, releaseSecret: c.lz.releaseSecret });
  const liar = lying(c.L, (q, x) => { if (q.command === "account_tx") for (const e of x.result.transactions) e.validated = false; });
  return (await de.arbiterConfirmed(liar, c.terms)) !== false;
});
await control("An honest confirmation counts, by hash and by search", async () => {
  const c = await lease({ confirmArbiter: false }), r = await de.confirmReleaseSecret(c.L, c.arb, { terms: c.terms, releaseSecret: c.lz.releaseSecret });
  return (await de.arbiterConfirmed(c.L, c.terms, { hash: r.hash })) === true && (await de.arbiterConfirmed(c.L, c.terms)) === true;
});
/** Settle, but lose the connection right after the release, so no payout was sent. */
async function cutAfterFinish(c) {
  const p = await de.proposeSettlement(c.L, { ref: c.ref, terms: c.terms, toTenantDrops: "1500000000", toLandlordDrops: "500000000" });
  const sigs = [await de.signSettlement(c.L, p, c.tenant, c.terms), await de.signSettlement(c.L, p, c.landlord, c.terms)];
  const orig = c.L.submitAndWait.bind(c.L); let n = 0;
  c.L.submitAndWait = async blob => { if (++n === 2) throw new Error("Transaction failed, telINSUF_FEE_P"); return orig(blob); };
  try { await de.settle(c.L, c.tenant, { proposal: p, signatures: sigs, releaseSecret: c.lz.releaseSecret, terms: c.terms }); } catch (_) { /* expected */ }
  c.L.submitAndWait = orig;
  return { p, sigs };
}
await attack("payouts", "The settlement account no longer holds the money (the server shows a drained balance) and the payouts are sent anyway", async () => {
  const c = await lease(); toSettleWindow(c); const { p, sigs } = await cutAfterFinish(c);
  const liar = lying(c.L, (q, r) => { if (q.command === "account_info" && q.account === c.s.address) r.result.account_data.Balance = "1500000"; });
  liar.submitAndWait = b => c.L.submitAndWait(b);
  return !(await refusedWith("NOT_FUNDED", () => de.submitPayouts(liar, { proposal: p, combined: de.combineSignatures(p, sigs, c.terms), terms: c.terms })));
});
await attack("payouts", "The release delivered less than the deposit into the settlement account, and its payouts are still accepted", async () => {
  const c = await lease(); toSettleWindow(c); const { p, sigs } = await cutAfterFinish(c);
  const shrink = m => { for (const n of m.AffectedNodes) { const x = n.ModifiedNode; if (x && x.FinalFields.Account === c.s.address) x.FinalFields.Balance = String(BigInt(x.FinalFields.Balance) - 1n); } };
  const liar = lying(c.L, (q, r) => { if (q.command === "account_tx") for (const e of r.result.transactions) if ((e.tx_json || e.tx).TransactionType === "EscrowFinish") shrink(e.meta);
    if (q.command === "tx" && (r.result.tx_json || r.result).TransactionType === "EscrowFinish") shrink(r.result.meta); });
  liar.submitAndWait = b => c.L.submitAndWait(b);
  return !(await refusedWith("NOT_FINISHED", () => de.submitPayouts(liar, { proposal: p, combined: de.combineSignatures(p, sigs, c.terms), terms: c.terms })));
});
await control("Payouts left unsent after the release are sent later, in full", async () => {
  const c = await lease(); toSettleWindow(c); const l0 = bal(c.L, c.landlord); const { p, sigs } = await cutAfterFinish(c);
  const r = await de.submitPayouts(c.L, { proposal: p, combined: de.combineSignatures(p, sigs, c.terms), terms: c.terms });
  return r.length === 2 && bal(c.L, c.landlord) - l0 === 500000000n;
});

/* ---------- dates ---------- */
{ const c = await lease(), mk = leaseEnd => de.makeTerms({ leaseId: c.terms.leaseId, tenant: c.tenant.address, landlord: c.landlord.address, arbiter: c.arb.address, settlementAccount: c.s.address, amountDrops: "1000000", condition: c.terms.condition, leaseEnd });
  for (const bad of ["2031-02-31T00:00:00Z", "2031-04-31T12:00:00Z", "2031-06-10T24:30:00Z"])
    await attack("dates", `A lease end written as ${bad} is accepted (and moved to another day)`, async () => !(await refusedWith("BAD_INPUT", async () => mk(bad))));
  await control("A real lease end is read to the second", async () => mk("2031-03-03T00:00:00Z").finishAfter === Date.UTC(2031, 2, 3) / 1000 - 946684800); }

const t = results.filter(v => v !== "BLOCKED").length, b = controls.filter(x => !x).length;
console.log(`\nRound 7: ${results.length} attacks: ${results.length - t} blocked, ${t} got through · ${controls.length} honest checks: ${controls.length - b} work`);
process.exit(t || b ? 1 : 0);
