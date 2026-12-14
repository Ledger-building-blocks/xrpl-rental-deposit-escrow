// SPDX-License-Identifier: Apache-2.0
/* Round 2: the paths round 1 added (held-money releases, finishing payouts, the arbiter's confirmation), photo
   proofs and their privacy, malformed and oversized input, a server that lies or loses answers, and timing at the
   edges of the lease windows. "BLOCKED" is good. */
import * as xrpl from "xrpl";
import { attack, control, finish, refusedWith } from "./harness.js";
import { lease, toSettleWindow, toRefundable } from "./setup-helpers.js";
import { FakeLedger, wallet } from "./fake-ledger.js";
import * as de from "../blocks/deposit-escrow.js";
import * as pp from "../blocks/photo-proof.js";
import { ProcessedIds, submit, memo, readMemo, checkDrops, checkAddress, toRippleTime, ledgerNow } from "../blocks/xrpl-safe.js";

const go = async (c, split = ["1500000000", "500000000"], signers = ["tenant", "landlord"], extra = {}) => {
  const p = await de.proposeSettlement(c.L, { ref: c.ref, terms: c.terms, toTenantDrops: split[0], toLandlordDrops: split[1], ...extra });
  const sigs = []; for (const s of signers) sigs.push(await de.signSettlement(c.L, p, s === "arbiter" ? c.arb : c[s], c.terms));
  return { p, sigs };
};
const settleArgs = (c, p, sigs, extra = {}) => ({ proposal: p, signatures: sigs, releaseSecret: c.lz.releaseSecret, terms: c.terms, ...extra });
/** A lease where the tenant's share of an arbiter-and-landlord settlement was held in the settlement account. */
const heldLease = async () => {
  const c = await lease(); toSettleWindow(c);
  const { p, sigs } = await go(c, ["1200000000", "800000000"], ["arbiter", "landlord"]);
  c.L.accounts.get(c.tenant.address).Flags |= de.LSF_DEPOSIT_AUTH;
  await de.settle(c.L, c.arb, settleArgs(c, p, sigs));
  c.L.accounts.get(c.tenant.address).Flags &= ~de.LSF_DEPOSIT_AUTH;
  return c;
};
const photos = n => Array.from({ length: n }, (_, i) => pp.hashPhoto(new TextEncoder().encode("photo " + i)));

/* ---- releasing held money ---- */
await attack("held", "Proposing a held-money release while the deposit is still in escrow (skipping the release secret)", async () => {
  const c = await lease(); toSettleWindow(c);
  return !(await refusedWith("NOT_FINISHED", () => go(c, ["1000000", "0"], ["tenant", "landlord"], { kind: "held" })));
});
await attack("held", "A held-money release for more than the settlement account holds", async () => {
  const c = await heldLease();
  return !(await refusedWith("NOT_FUNDED", () => go(c, ["1200000000", "100000000"], ["tenant", "landlord"], { kind: "held" })));
});
await attack("held", "A held-money release over the deposit amount", async () => {
  const c = await heldLease();
  return !(await refusedWith("BAD_PROPOSAL", () => go(c, ["2000000001", "0"], ["tenant", "landlord"], { kind: "held" })));
});
await attack("held", "Paying a held-money release with one signature", async () => {
  const c = await heldLease(); const { p, sigs } = await go(c, ["1200000000", "0"], ["tenant", "landlord"], { kind: "held" });
  return !(await refusedWith("BAD_SIGNATURES", () => de.payHeld(c.L, c.tenant, { proposal: p, signatures: [sigs[0]], terms: c.terms })));
});
await attack("held", "Using settle() with a held-money proposal, or payHeld() with a deposit proposal", async () => {
  const c = await heldLease(); const h = await go(c, ["1200000000", "0"], ["tenant", "landlord"], { kind: "held" });
  const a = await refusedWith("BAD_PROPOSAL", () => de.settle(c.L, c.tenant, settleArgs(c, h.p, h.sigs)));
  const d = await lease(); toSettleWindow(d); const n = await go(d);
  const b = await refusedWith("BAD_PROPOSAL", () => de.payHeld(d.L, d.tenant, { proposal: n.p, signatures: n.sigs, terms: d.terms }));
  return !(a && b);
});
await attack("held", "Paying the same held-money release twice", async () => {
  const c = await heldLease(); const { p, sigs } = await go(c, ["1200000000", "0"], ["tenant", "landlord"], { kind: "held" });
  const processed = new ProcessedIds();
  await de.payHeld(c.L, c.tenant, { proposal: p, signatures: sigs, terms: c.terms }, { processed });
  const once = await refusedWith("DUPLICATE", () => de.payHeld(c.L, c.tenant, { proposal: p, signatures: sigs, terms: c.terms }, { processed }))
    || await refusedWith("NOT_FUNDED", () => de.payHeld(c.L, c.tenant, { proposal: p, signatures: sigs, terms: c.terms }, { processed }));
  // without an ID store the ledger state still refuses it (the money is gone and the account's sequence has moved on)
  const noStore = await refusedWith("NOT_FUNDED", () => de.payHeld(c.L, c.tenant, { proposal: p, signatures: sigs, terms: c.terms }));
  return !(once && noStore);
});
await attack("held", "Changing a held-money release's kind after signing (to reuse its signatures elsewhere)", async () => {
  const c = await heldLease(); const { p, sigs } = await go(c, ["1200000000", "0"], ["tenant", "landlord"], { kind: "held" });
  return !(await refusedWith("BAD_PROPOSAL", () => de.payHeld(c.L, c.tenant, { proposal: { ...p, kind: "deposit" }, signatures: sigs, terms: c.terms })));
});
await attack("held", "Finishing a payout run with signatures from another proposal", async () => {
  const c = await lease(); toSettleWindow(c);
  const a = await go(c), b = await go(c, ["1000000000", "1000000000"]);
  await de.settle(c.L, c.tenant, settleArgs(c, a.p, a.sigs)).catch(() => {});
  return !(await refusedWith("BAD_SIGNATURES", () => de.submitPayouts(c.L, { proposal: a.p, combined: de.combineSignatures(b.p, b.sigs, c.terms), terms: c.terms })));
});
await attack("held", "Finishing payouts after a refund (signed payouts paid from whatever the account holds)", async () => {
  const c = await lease(); toSettleWindow(c); const { p, sigs } = await go(c); toRefundable(c);
  await de.refund(c.L, c.landlord, c.ref);
  c.L.fund(c.terms.settlementAccount, 3_000_000_000n);   // someone later sends the settlement account money
  return !(await refusedWith("NOT_FINISHED", () => de.submitPayouts(c.L, { proposal: p, combined: de.combineSignatures(p, sigs, c.terms), terms: c.terms })));
});

/* ---- the arbiter's confirmation ---- */
const confirmations = async (c, from, fields) => {
  await submit(c.L, from, { TransactionType: from.address === c.arb.address ? "AccountSet" : "Payment", Account: from.address,
    ...(from.address === c.arb.address ? {} : { Destination: c.arb.address, Amount: "1" }), Memos: memo({ t: "secret-ok", v: 1, l: c.terms.leaseId, c: c.terms.condition.slice(8, 72), ...fields }) });
};
await attack("arbiter", "The tenant sends the arbiter a payment carrying a fake 'secret confirmed' note", async () => {
  const c = await lease({ confirmArbiter: false }); await confirmations(c, c.tenant, {});
  return (await de.depositProblems(c.L, c.ref, c.terms)).length === 0;
});
await attack("arbiter", "The arbiter confirmed a different condition for this lease", async () => {
  const c = await lease({ confirmArbiter: false }); await confirmations(c, c.arb, { c: de.newLease().condition.slice(8, 72) });
  return (await de.depositProblems(c.L, c.ref, c.terms)).length === 0;
});
await attack("arbiter", "The arbiter's confirmation is for another lease", async () => {
  const c = await lease({ confirmArbiter: false }); await confirmations(c, c.arb, { l: de.newLease().leaseId });
  return (await de.depositProblems(c.L, c.ref, c.terms)).length === 0;
});
await attack("arbiter", "Confirming a release secret that doesn't open the condition", async () => {
  const c = await lease({ confirmArbiter: false });
  return !(await refusedWith("BAD_SECRET", () => de.confirmReleaseSecret(c.L, c.arb, { terms: c.terms, releaseSecret: de.newLease().releaseSecret })));
});
await attack("arbiter", "Someone other than the arbiter confirms the release secret", async () => {
  const c = await lease({ confirmArbiter: false });
  return !(await refusedWith("WRONG_SIGNER", () => de.confirmReleaseSecret(c.L, c.tenant, { terms: c.terms, releaseSecret: c.lz.releaseSecret })));
});
await attack("arbiter", "The confirmation puts the release secret itself on the ledger", async () => {
  const c = await lease();
  return [...c.L.txs.values()].some(t => JSON.stringify(t.tx).toUpperCase().includes(c.lz.releaseSecret.slice(8).toUpperCase()));
});

/* ---- photo proofs and privacy ---- */
await attack("photos", "Anchors reveal the photo hashes or the Merkle root (linking the lease to photos found elsewhere)", async () => {
  const c = await lease(); const set = photos(5), cm = pp.commitPhotoSet(set);
  await pp.anchorPhotoSet(c.L, c.tenant, { leaseId: c.terms.leaseId, stage: "move-in", commitment: cm.commitment });
  const onLedger = JSON.stringify([...c.L.txs.values()].map(t => [t.tx, readMemo(t.tx)])).toUpperCase();
  return set.some(h => onLedger.includes(h)) || onLedger.includes(cm.root) || onLedger.includes(cm.salt);
});
await attack("photos", "Two leases with the same photos get the same on-ledger commitment (linkable)", async () => {
  const set = photos(3); return pp.commitPhotoSet(set).commitment === pp.commitPhotoSet(set).commitment;
});
await attack("photos", "A stranger anchors a set for this lease and it's counted as the landlord's", async () => {
  const c = await lease(); const x = wallet(c.L), cm = pp.commitPhotoSet(photos(4));
  await pp.anchorPhotoSet(c.L, x, { leaseId: c.terms.leaseId, stage: "move-in", commitment: cm.commitment });
  const a = await pp.readAnchors(c.L, { leaseId: c.terms.leaseId, parties: { tenant: c.tenant.address, landlord: c.landlord.address } });
  return a.length > 0;
});
await attack("photos", "The landlord anchors a second move-in set later to replace the agreed one", async () => {
  const c = await lease(); const real = pp.commitPhotoSet(photos(4)), fake = pp.commitPhotoSet(photos(5));
  const P = { tenant: c.tenant.address, landlord: c.landlord.address }, L = c.terms.leaseId;
  await pp.anchorPhotoSet(c.L, c.tenant, { leaseId: L, stage: "move-in", commitment: real.commitment });
  await pp.anchorPhotoSet(c.L, c.landlord, { leaseId: L, stage: "move-in", commitment: real.commitment });
  await pp.anchorPhotoSet(c.L, c.landlord, { leaseId: L, stage: "move-in", commitment: fake.commitment });
  await pp.anchorPhotoSet(c.L, c.tenant, { leaseId: L, stage: "move-in", commitment: fake.commitment }).catch(() => {});
  const ag = pp.photoAgreement(await pp.readAnchors(c.L, { leaseId: L, parties: P }), "move-in");
  return ag.commitment !== real.commitment;
});
await attack("photos", "Proving a photo was in the set with a proof made for another position or another set", async () => {
  const a = photos(7), b = photos(6), ca = pp.commitPhotoSet(a), cb = pp.commitPhotoSet(b);
  const pr = pp.inclusionProof(a, 2);
  const tries = [pp.verifyInclusion(a[3], pr, ca), pp.verifyInclusion(a[2], pr, cb), pp.verifyInclusion(a[2], { ...pr, index: 3 }, ca),
    pp.verifyInclusion(a[2], { ...pr, count: 8 }, ca)];
  return tries.some(Boolean);
});
await attack("photos", "A photo set changed after commitment still verifies (a photo swapped, added or reordered)", async () => {
  const a = photos(6), cm = pp.commitPhotoSet(a);
  return pp.verifyPhotoSet([...a.slice(0, 5), photos(9)[8]], cm.salt, cm.commitment) || pp.verifyPhotoSet([...a, a[0]], cm.salt, cm.commitment)
    || pp.verifyPhotoSet([a[1], a[0], ...a.slice(2)], cm.salt, cm.commitment);
});
await attack("photos", "Odd-sized sets: a set and the same set with its last photo repeated share a root", async () => {
  const a = photos(5); return pp.photoRoot(a) === pp.photoRoot([...a, a[4]]);
});
await attack("photos", "Too many photos, an empty set, or a bad stage name are accepted", async () => {
  const many = Array.from({ length: pp.MAX_PHOTOS + 1 }, (_, i) => pp.hashPhoto(new Uint8Array([i & 255, i >> 8])));
  const c = await lease(); const cm = pp.commitPhotoSet(photos(2));
  const r = [await refusedWith("BAD_INPUT", () => pp.commitPhotoSet(many)), await refusedWith("BAD_INPUT", () => pp.commitPhotoSet([])),
    await refusedWith("BAD_INPUT", () => pp.anchorPhotoSet(c.L, c.tenant, { leaseId: c.terms.leaseId, stage: "checkout", commitment: cm.commitment }))];
  return r.includes(false);
});

/* ---- malformed and oversized input ---- */
await attack("input", "Amounts as floats, exponents, negatives, hex or above the cap", async () =>
  ["1.5", "1e6", "-1", "0x10", " 5", "5 ", 5, "100000000000000001", "", "00", null].some(v => { try { checkDrops(v); return true; } catch (_) { return false; } }));
await attack("input", "Addresses with a bad checksum, X-addresses, or other types", async () => {
  const good = xrpl.Wallet.generate().classicAddress, bad = good.slice(0, -1) + (good.endsWith("a") ? "b" : "a");
  const x = xrpl.classicAddressToXAddress(good, false, true);
  return [bad, x, "", null, 42, good + " "].some(v => { try { checkAddress(v); return true; } catch (_) { return false; } });
});
await attack("input", "Terms where the tenant is also the landlord or the arbiter", async () => {
  const w = xrpl.Wallet.generate().classicAddress, o = xrpl.Wallet.generate().classicAddress, lz = de.newLease();
  const base = { leaseId: lz.leaseId, settlementAccount: xrpl.Wallet.generate().classicAddress, amountDrops: "1000000", condition: lz.condition, leaseEnd: 900000000 + 946684800, graceDays: 30 };
  return [{ tenant: w, landlord: w }, { tenant: w, landlord: o, arbiter: w }, { tenant: w, landlord: o, arbiter: o }]
    .some(p => { try { de.makeTerms({ ...base, ...p }); return true; } catch (_) { return false; } });
});
await attack("input", "A grace period of a few seconds (refund race) or of decades (money parked forever)", async () => {
  const lz = de.newLease(), a = () => xrpl.Wallet.generate().classicAddress;
  const mk = graceDays => de.makeTerms({ leaseId: lz.leaseId, tenant: a(), landlord: a(), settlementAccount: a(), amountDrops: "1000000", condition: lz.condition, leaseEnd: 900000000 + 946684800, graceDays });
  return [0, 0.0001, 731, 99999, NaN, "30"].some(g => { try { mk(g); return true; } catch (_) { return false; } });
});
await attack("input", "A huge or malformed proposal (memory, parsing, fee and expiry tricks)", async () => {
  const c = await lease(); toSettleWindow(c); const { p } = await go(c);
  const bad = [{ ...p, reasonHash: "A".repeat(30000) }, { ...p, fee: "999999" }, { ...p, nonce: "00" }, { ...p, lastLedgerSequence: c.L.index + 1e9 },
    { ...p, sequence: -1 }, { ...p, v: 2 }, { ...p, startSequence: 1.5 }, { ...p, toTenantDrops: "1500000000.0" }, null, "proposal"];
  for (const b of bad) if (!(await refusedWith("BAD_PROPOSAL", () => de.signSettlement(c.L, b, c.tenant, c.terms))
    || await refusedWith("BAD_INPUT", () => de.signSettlement(c.L, b, c.tenant, c.terms)))) return true;
  return false;
});
await attack("input", "Lease times in the past, in a time zone-less form, or in milliseconds", async () =>
  ["2026-12-14T10:00:00", 1765700000000, "tomorrow", -5].some(v => { try { toRippleTime(v); return true; } catch (_) { return false; } }));
await attack("input", "An oversized or non-JSON memo is parsed as one of ours", async () => {
  const hex = s => Buffer.from(s).toString("hex").toUpperCase();
  const tx = m => ({ Memos: [{ Memo: { MemoType: hex("xrpl-rde"), MemoData: hex(m) } }] });
  return [readMemo(tx(JSON.stringify({ t: "photos", pad: "x".repeat(600) }))), readMemo(tx("not json")), readMemo(tx("[1,2]"))].some(Boolean);
});

/* ---- a server that lies or loses answers ---- */
await attack("server", "A server that says a payout delivered less than it should (partial-payment style)", async () => {
  const c = await lease(); toSettleWindow(c); const { p, sigs } = await go(c);
  const orig = c.L.submitAndWait.bind(c.L);
  c.L.submitAndWait = async blob => { const r = await orig(blob); if (xrpl.decode(blob).TransactionType === "Payment") r.result.meta.delivered_amount = "1"; return r; };
  return !(await refusedWith("SHORT_DELIVERY", () => de.settle(c.L, c.tenant, settleArgs(c, p, sigs))));
});
await attack("server", "A server that answers with an unvalidated ledger, so time checks run on a ledger that may never count", async () => {
  const c = await lease(); toSettleWindow(c);
  const orig = c.L.request.bind(c.L);
  c.L.request = async r => { const x = await orig(r); if (r.command === "ledger") x.result.validated = false; return x; };
  try { await ledgerNow(c.L); return true; } catch (_) { return false; }
});
await attack("server", "A transaction result that isn't validated yet is treated as final", async () => {
  const c = await lease(); toSettleWindow(c); const { p, sigs } = await go(c);
  const orig = c.L.submitAndWait.bind(c.L);
  c.L.submitAndWait = async blob => { const r = await orig(blob); r.result.validated = false; return r; };
  try { await de.settle(c.L, c.tenant, settleArgs(c, p, sigs)); return true; } catch (e) { return e.code !== "UNKNOWN_OUTCOME"; }
});
await attack("server", "After a lost answer on the finish, retrying settle() pays twice or reports success it can't know", async () => {
  const c = await lease(); toSettleWindow(c); const { p, sigs } = await go(c); const processed = new ProcessedIds();
  c.L.dropNextResponse = true;
  const first = await refusedWith("UNKNOWN_OUTCOME", () => de.settle(c.L, c.tenant, settleArgs(c, p, sigs), { processed }));
  const second = await refusedWith("DUPLICATE", () => de.settle(c.L, c.tenant, settleArgs(c, p, sigs), { processed }));
  return !(first && second);
});
await attack("server", "A server reporting a mainnet or unknown network ID for the signing step", async () => {
  const c = await lease(); toSettleWindow(c); const p = await de.proposeSettlement(c.L, { ref: c.ref, terms: c.terms, toTenantDrops: "1", toLandlordDrops: "1999999999" });
  c.L.networkId = 0;
  return !(await refusedWith("WRONG_NETWORK", () => de.signSettlement(c.L, p, c.tenant, c.terms)));
});

/* ---- timing at the edges ---- */
await attack("timing", "Settling in the last minute before the refund opens (racing the tenant's refund)", async () => {
  const c = await lease(); toSettleWindow(c); const { p, sigs } = await go(c);
  c.L.advance(c.terms.cancelAfter - c.L.closeTime - 30);
  return !(await refusedWith("TOO_LATE", () => de.settle(c.L, c.tenant, settleArgs(c, p, sigs))));
});
await attack("timing", "Refunding at exactly the cancel time", async () => {
  const c = await lease(); c.L.advance(c.terms.cancelAfter - c.L.closeTime);
  return !(await refusedWith("TOO_EARLY", () => de.refund(c.L, c.landlord, c.ref)));
});
await attack("timing", "Using a proposal that is about to expire (payouts would expire after the deposit left escrow)", async () => {
  const c = await lease(); toSettleWindow(c); const { p, sigs } = await go(c, undefined, undefined, { windowLedgers: 100 });
  for (let i = 0; i < 85; i++) c.L.advance(1);
  return !(await refusedWith("STALE_PROPOSAL", () => de.settle(c.L, c.tenant, settleArgs(c, p, sigs))));
});
await attack("timing", "A deposit whose lease end is already past when it's created (no settle window)", async () => {
  const L = new FakeLedger(); const t = wallet(L, 5_000_000_000n), l = wallet(L);
  const s = await de.createSettlementAccount(L, t, { tenant: t.address, landlord: l.address });
  const lz = de.newLease();
  const terms = de.makeTerms({ leaseId: lz.leaseId, tenant: t.address, landlord: l.address, settlementAccount: s.address, amountDrops: "1000000",
    condition: lz.condition, leaseEnd: L.closeTime + 946684800 - 10, graceDays: 30 });
  try { await de.createDeposit(L, t, terms); return true; } catch (_) { return false; }
});

/* ---- honest use still works ---- */
await control("A held share is released by tenant and landlord after the tenant re-opens incoming payments", async () => {
  const c = await heldLease(); const t0 = c.L.accounts.get(c.tenant.address).Balance;
  const { p, sigs } = await go(c, ["1200000000", "0"], ["tenant", "landlord"], { kind: "held" });
  await de.payHeld(c.L, wallet(c.L), { proposal: p, signatures: sigs, terms: c.terms });
  return c.L.accounts.get(c.tenant.address).Balance - t0 === 1200000000n;
});
await control("Move-in photos: both parties anchor, one disputed photo is proven against the anchored commitment", async () => {
  const c = await lease(); const set = photos(9), cm = pp.commitPhotoSet(set);
  for (const w of [c.tenant, c.landlord]) await pp.anchorPhotoSet(c.L, w, { leaseId: c.terms.leaseId, stage: "move-in", commitment: cm.commitment });
  const ag = pp.photoAgreement(await pp.readAnchors(c.L, { leaseId: c.terms.leaseId, parties: { tenant: c.tenant.address, landlord: c.landlord.address } }), "move-in");
  return ag.commitment === cm.commitment && pp.verifyInclusion(set[6], pp.inclusionProof(set, 6), cm);
});

finish("round 2");
