// SPDX-License-Identifier: Apache-2.0
/* Honest use, offline: every normal path works end to end on the fake ledger, and the building pieces give the
   right answers (crypto-condition encoding against the spec's test vector, photo commitments, Merkle proofs). */
import * as xrpl from "xrpl";
import { control, finish } from "./harness.js";
import { lease, toSettleWindow, toRefundable } from "./setup-helpers.js";
import { FakeLedger, wallet } from "./fake-ledger.js";
import * as de from "../blocks/deposit-escrow.js";
import * as pp from "../blocks/photo-proof.js";
import { redact, createLogger, checkDrops, ProcessedIds } from "../blocks/xrpl-safe.js";

const bal = (L, w) => L.accounts.get(w.address ?? w).Balance;

await control("Condition encoding matches the crypto-conditions spec's empty-preimage test vector", () =>
  de.encodeCondition("") === "A0258020E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855810100" && de.encodeFulfillment("") === "A0028000");
await control("A new lease's release secret opens its own condition and no other", () => {
  const a = de.newLease(), b = de.newLease();
  return de.releaseSecretMatches(a.releaseSecret, a.condition) && !de.releaseSecretMatches(a.releaseSecret, b.condition) && a.leaseId !== b.leaseId;
});

await control("Default path: nobody settles, and after the grace period anyone refunds the full deposit to the tenant", async () => {
  const c = await lease(); const before = bal(c.L, c.tenant);
  if ((await de.depositStatus(c.L, c.ref)).state !== "held") return false;
  toRefundable(c);
  if ((await de.depositStatus(c.L, c.ref)).state !== "refundable") return false;
  const stranger = wallet(c.L);
  const r = await de.refund(c.L, stranger, c.ref);
  return r.refundedDrops === "2000000000" && bal(c.L, c.tenant) - before === 2000000000n && (await de.refund(c.L, stranger, c.ref)).alreadyClosed;
});

await control("Agreed split: tenant and landlord both sign, the tenant settles, both get their share", async () => {
  const c = await lease(); toSettleWindow(c);
  const t0 = bal(c.L, c.tenant), l0 = bal(c.L, c.landlord);
  const p = await de.proposeSettlement(c.L, { ref: c.ref, terms: c.terms, toTenantDrops: "1500000000", toLandlordDrops: "500000000" });
  const s1 = await de.signSettlement(c.L, p, c.tenant, c.terms), s2 = await de.signSettlement(c.L, p, c.landlord, c.terms);
  const r = await de.settle(c.L, c.tenant, { proposal: p, signatures: [s1, s2], releaseSecret: c.lz.releaseSecret, terms: c.terms }, { processed: new ProcessedIds() });
  const tGain = bal(c.L, c.tenant) - t0, lGain = bal(c.L, c.landlord) - l0;
  return r.payouts.length === 2 && lGain === 500000000n && tGain > 1499990000n && tGain < 1500000000n && !(await de.readDeposit(c.L, c.ref));
});

await control("Dispute: the arbiter and the landlord sign, the arbiter settles with its copy of the release secret", async () => {
  const c = await lease(); toSettleWindow(c);
  const l0 = bal(c.L, c.landlord);
  const p = await de.proposeSettlement(c.L, { ref: c.ref, terms: c.terms, toTenantDrops: "1200000000", toLandlordDrops: "800000000", reasonHash: "AB".repeat(32) });
  const s1 = await de.signSettlement(c.L, p, c.arb, c.terms), s2 = await de.signSettlement(c.L, p, c.landlord, c.terms);
  await de.settle(c.L, c.arb, { proposal: p, signatures: [s1, s2], releaseSecret: c.lz.releaseSecret, terms: c.terms });
  return bal(c.L, c.landlord) - l0 === 800000000n;
});

await control("Full refund agreed early in the settle window (one payout, all to the tenant)", async () => {
  const c = await lease(); toSettleWindow(c);
  const p = await de.proposeSettlement(c.L, { ref: c.ref, terms: c.terms, toTenantDrops: "2000000000", toLandlordDrops: "0" });
  const sigs = [await de.signSettlement(c.L, p, c.tenant, c.terms), await de.signSettlement(c.L, p, c.landlord, c.terms)];
  const r = await de.settle(c.L, c.tenant, { proposal: p, signatures: sigs, releaseSecret: c.lz.releaseSecret, terms: c.terms });
  return r.payouts.length === 1 && r.payouts[0].to === c.tenant.address;
});

await control("No arbiter: a 2-of-2 settlement account works too", async () => {
  const c = await lease({ arbiter: false }); toSettleWindow(c);
  const p = await de.proposeSettlement(c.L, { ref: c.ref, terms: c.terms, toTenantDrops: "1000000000", toLandlordDrops: "1000000000" });
  const sigs = [await de.signSettlement(c.L, p, c.tenant, c.terms), await de.signSettlement(c.L, p, c.landlord, c.terms)];
  await de.settle(c.L, c.tenant, { proposal: p, signatures: sigs, releaseSecret: c.lz.releaseSecret, terms: c.terms });
  return !(await de.readDeposit(c.L, c.ref));
});

await control("The landlord's check of a correct deposit finds no problems", async () => {
  const c = await lease(); return (await de.depositProblems(c.L, c.ref, c.terms)).length === 0;
});
await control("A signer who uses a regular key (master key disabled) can still sign", async () => {
  const c = await lease(); toSettleWindow(c);
  const rk = xrpl.Wallet.generate("ed25519"), lAcct = c.L.accounts.get(c.landlord.address);
  lAcct.RegularKey = rk.address; lAcct.Flags |= de.LSF_DISABLE_MASTER;
  const landlordViaRegKey = xrpl.Wallet.fromSeed(rk.seed, { masterAddress: c.landlord.address });
  const p = await de.proposeSettlement(c.L, { ref: c.ref, terms: c.terms, toTenantDrops: "1000000000", toLandlordDrops: "1000000000" });
  const sigs = [await de.signSettlement(c.L, p, c.tenant, c.terms), await de.signSettlement(c.L, p, landlordViaRegKey, c.terms)];
  await de.settle(c.L, c.tenant, { proposal: p, signatures: sigs, releaseSecret: c.lz.releaseSecret, terms: c.terms });
  return !(await de.readDeposit(c.L, c.ref));
});

/* ---- photos ---- */
const photos = n => Array.from({ length: n }, (_, i) => pp.hashPhoto(new TextEncoder().encode("photo " + i)));
await control("Photo commitments: the same set and salt match; any other set, order or salt doesn't", () => {
  const hs = photos(7), c = pp.commitPhotoSet(hs);
  return pp.verifyPhotoSet(hs, c.salt, c.commitment) && !pp.verifyPhotoSet(hs.slice(1), c.salt, c.commitment)
    && !pp.verifyPhotoSet([...hs].reverse(), c.salt, c.commitment) && !pp.verifyPhotoSet(hs, "00".repeat(32), c.commitment)
    && pp.commitPhotoSet(hs).commitment !== c.commitment;   // a fresh salt gives an unlinkable commitment
});
await control("Single-photo proofs verify for every position, for set sizes 1 to 33", () => {
  for (let n = 1; n <= 33; n++) { const hs = photos(n), c = pp.commitPhotoSet(hs);
    for (let i = 0; i < n; i++) if (!pp.verifyInclusion(hs[i], pp.inclusionProof(hs, i), c)) return false; }
  return true;
});
await control("Both parties anchor the same move-in set; the agreement and its ledger time are found; strangers' memos are ignored", async () => {
  const c = await lease(); const set = pp.commitPhotoSet(photos(5));
  const a1 = await pp.anchorPhotoSet(c.L, c.tenant, { leaseId: c.terms.leaseId, stage: "move-in", commitment: set.commitment });
  const a2 = await pp.anchorPhotoSet(c.L, c.landlord, { leaseId: c.terms.leaseId, stage: "move-in", commitment: set.commitment });
  const anchors = await pp.readAnchors(c.L, { leaseId: c.terms.leaseId, parties: { tenant: c.tenant.address, landlord: c.landlord.address } });
  const ag = pp.photoAgreement(anchors, "move-in");
  return ag.agreed && ag.commitment === set.commitment && ag.agreedAt === Math.max(a1.closeTime, a2.closeTime) && !pp.photoAgreement(anchors, "move-out").agreed;
});
await control("A corrected photo set: the earliest set both parties anchored counts", async () => {
  const c = await lease(); const s1 = pp.commitPhotoSet(photos(3)), s2 = pp.commitPhotoSet(photos(4));
  const go = (w, s) => pp.anchorPhotoSet(c.L, w, { leaseId: c.terms.leaseId, stage: "move-out", commitment: s.commitment });
  await go(c.tenant, s1); await go(c.tenant, s2); await go(c.landlord, s2);
  const ag = pp.photoAgreement(await pp.readAnchors(c.L, { leaseId: c.terms.leaseId, parties: { tenant: c.tenant.address, landlord: c.landlord.address } }), "move-out");
  return ag.agreed && ag.commitment === s2.commitment;
});

/* ---- small helpers ---- */
await control("Amounts: whole-drop strings work; numbers, floats, signs, exponents and leading zeros are refused", () => {
  const bad = [25, 1.5, "1.5", "-1", "1e6", "01", "", " 1", NaN, Infinity, null, {}];
  return checkDrops("1000000") === "1000000" && checkDrops(25n) === "25" && bad.every(b => { try { checkDrops(b); return false; } catch (_) { return true; } });
});
await control("Logs: seeds and release secrets are redacted wherever they appear; hashes stay readable", () => {
  const lines = []; const log = createLogger(l => lines.push(l));
  const w = xrpl.Wallet.generate(), lz = de.newLease();
  log("x", { seed: w.seed, note: w.seed, nested: { anything: lz.releaseSecret }, hash: "AB".repeat(32), lease: lz.leaseId });
  const out = lines.join("");
  return !out.includes(w.seed) && !out.includes(lz.releaseSecret) && out.includes("AB".repeat(32)) && out.includes(lz.leaseId) && JSON.stringify(redact({ secret: 1 })).includes("redacted");
});
await control("Mainnet is refused: a server without a test network ID is turned away before anything is signed", async () => {
  const L = new FakeLedger({ networkId: 0 }); const t = wallet(L), l = wallet(L);
  try { await de.createSettlementAccount(L, t, { tenant: t.address, landlord: l.address }); return false; } catch (e) { return e.code === "WRONG_NETWORK" && L.txs.size === 0; }
});

await control("A payee who blocks incoming payments: the other share is paid, theirs waits, and a 2-signer release pays it later", async () => {
  const c = await lease(); toSettleWindow(c);
  const p = await de.proposeSettlement(c.L, { ref: c.ref, terms: c.terms, toTenantDrops: "1200000000", toLandlordDrops: "800000000" });
  const sigs = [await de.signSettlement(c.L, p, c.arb, c.terms), await de.signSettlement(c.L, p, c.landlord, c.terms)];
  c.L.accounts.get(c.tenant.address).Flags |= de.LSF_DEPOSIT_AUTH;          // the tenant refuses incoming payments
  const l0 = bal(c.L, c.landlord);
  const r = await de.settle(c.L, c.arb, { proposal: p, signatures: sigs, releaseSecret: c.lz.releaseSecret, terms: c.terms });
  if (!r.payouts.find(x => x.to === c.tenant.address)?.held || bal(c.L, c.landlord) - l0 !== 800000000n) return false;
  c.L.accounts.get(c.tenant.address).Flags &= ~de.LSF_DEPOSIT_AUTH;         // later they turn it off again
  const h = await de.proposeSettlement(c.L, { ref: c.ref, terms: c.terms, toTenantDrops: "1200000000", toLandlordDrops: "0", kind: "held" });
  const hs = [await de.signSettlement(c.L, h, c.tenant, c.terms), await de.signSettlement(c.L, h, c.landlord, c.terms)];
  const t0 = bal(c.L, c.tenant), x = wallet(c.L);
  await de.payHeld(c.L, x, { proposal: h, signatures: hs, terms: c.terms });
  return bal(c.L, c.tenant) - t0 === 1200000000n;
});
await control("A payout run cut short by a lost connection is finished later without paying anyone twice", async () => {
  const c = await lease(); toSettleWindow(c);
  const p = await de.proposeSettlement(c.L, { ref: c.ref, terms: c.terms, toTenantDrops: "1500000000", toLandlordDrops: "500000000" });
  const sigs = [await de.signSettlement(c.L, p, c.tenant, c.terms), await de.signSettlement(c.L, p, c.landlord, c.terms)];
  const t0 = bal(c.L, c.tenant), l0 = bal(c.L, c.landlord);
  // the finish goes through; the first payout is applied but its answer is lost
  const orig = c.L.submitAndWait.bind(c.L); let n = 0;
  c.L.submitAndWait = async blob => { if (++n === 2) c.L.dropNextResponse = "offline"; return orig(blob); };
  let err; try { await de.settle(c.L, c.tenant, { proposal: p, signatures: sigs, releaseSecret: c.lz.releaseSecret, terms: c.terms }); } catch (e) { err = e; }
  c.L.submitAndWait = orig;
  if (err?.code !== "UNKNOWN_OUTCOME") return false;
  const r = await de.submitPayouts(c.L, { proposal: p, combined: de.combineSignatures(p, sigs, c.terms), terms: c.terms });
  const tGain = bal(c.L, c.tenant) - t0;
  return r.length === 1 && bal(c.L, c.landlord) - l0 === 500000000n && tGain > 1499990000n && tGain <= 1500000000n;
});

finish("honest flows");
