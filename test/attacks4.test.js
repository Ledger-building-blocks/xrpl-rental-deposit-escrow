// SPDX-License-Identifier: Apache-2.0
/* Round 4: the order things happen in before move-in, more ways a settlement account could keep a back door, terms
   that leave no time to settle, a leaked release secret, and stores and logs that misbehave. "BLOCKED" is good. */
import * as xrpl from "xrpl";
import { attack, control, finish, refusedWith } from "./harness.js";
import { lease, toSettleWindow } from "./setup-helpers.js";
import { wallet } from "./fake-ledger.js";
import * as de from "../blocks/deposit-escrow.js";
import { submit, claimOnce, createLogger } from "../blocks/xrpl-safe.js";

const go = async (c, split = ["1500000000", "500000000"], signers = ["tenant", "landlord"]) => {
  const p = await de.proposeSettlement(c.L, { ref: c.ref, terms: c.terms, toTenantDrops: split[0], toLandlordDrops: split[1] });
  const sigs = []; for (const s of signers) sigs.push(await de.signSettlement(c.L, p, s === "arbiter" ? c.arb : c[s], c.terms));
  return { p, sigs };
};
const settleArgs = (c, p, sigs, extra = {}) => ({ proposal: p, signatures: sigs, releaseSecret: c.lz.releaseSecret, terms: c.terms, ...extra });
const problemsAfter = async change => { const c = await lease(); change(c, c.L.accounts.get(c.terms.settlementAccount)); return (await de.depositProblems(c.L, c.ref, c.terms)).length; };
const base = () => { const a = () => xrpl.Wallet.generate().classicAddress, lz = de.newLease();
  return { leaseId: lz.leaseId, tenant: a(), landlord: a(), settlementAccount: a(), amountDrops: "1000000", condition: lz.condition, leaseEnd: 900000000 + 946684800 }; };

/* ---- order of events before move-in ---- */
await attack("order", "The arbiter confirms only after the deposit is locked, and settlements are blocked for the whole lease", async () => {
  const c = await lease({ confirmArbiter: false });
  await de.confirmReleaseSecret(c.L, c.arb, { terms: c.terms, releaseSecret: c.lz.releaseSecret });
  c.L.flood(c.arb.address, 12000); toSettleWindow(c);
  try { const { p, sigs } = await go(c, ["1000000000", "1000000000"], ["arbiter", "landlord"]); await de.settle(c.L, c.arb, settleArgs(c, p, sigs)); return false; } catch (_) { return true; }
});
await attack("order", "A confirmation hash that is a stranger's note, or the arbiter's note for another lease", async () => {
  const c = await lease({ confirmArbiter: false }), d = await lease();
  const x = wallet(c.L);
  const fake = await submit(c.L, x, { TransactionType: "AccountSet", Account: x.address, Memos: [{ Memo: { MemoType: Buffer.from("xrpl-rde").toString("hex").toUpperCase(),
    MemoData: Buffer.from(JSON.stringify({ t: "secret-ok", v: 1, l: c.terms.leaseId, c: c.terms.condition.slice(8, 72) })).toString("hex").toUpperCase() } }] });
  const other = (await de.confirmReleaseSecret(d.L, d.arb, { terms: d.terms, releaseSecret: d.lz.releaseSecret })).hash;
  return (await de.arbiterConfirmed(c.L, c.terms, { hash: fake.hash })) || (await de.arbiterConfirmed(c.L, c.terms, { hash: other }));
});

/* ---- more back doors in the settlement account ---- */
await attack("backdoor", "The settlement account holds tickets made before it was locked (signed transactions waiting to use them)", async () =>
  !(await problemsAfter((c, s) => { s.extraObjects = [{ LedgerEntryType: "Ticket", Account: c.terms.settlementAccount, TicketSequence: 5 }]; })));
await attack("backdoor", "The settlement account owns an NFT sell offer or an escrow out to the tenant", async () =>
  !(await problemsAfter((c, s) => { s.extraObjects = [{ LedgerEntryType: "NFTokenOffer", Owner: c.terms.settlementAccount, Amount: "1" }]; }))
  || !(await problemsAfter((c, s) => { s.extraObjects = [{ LedgerEntryType: "Escrow", Account: c.terms.settlementAccount, Destination: c.tenant.address, Amount: "1000000" }]; })));
await attack("backdoor", "The settlement account is the tenant's or the landlord's own account", async () => {
  const b = base();
  return [b.tenant, b.landlord].some(sa => { try { de.makeTerms({ ...b, settlementAccount: sa }); return true; } catch (_) { return false; } });
});
await attack("backdoor", "The signer list gives the landlord two votes (or adds a fourth member with no vote)", async () =>
  !(await problemsAfter((c, s) => { s.signerList.entries = s.signerList.entries.map(e => e.Account === c.landlord.address ? { ...e, SignerWeight: 2 } : e); }))
  || !(await problemsAfter((c, s) => { s.signerList.entries = [...s.signerList.entries, { Account: wallet(c.L).address, SignerWeight: 0 }]; })));

/* ---- terms that leave no time to settle ---- */
await attack("terms", "A grace period so short that settle() can never run (the refund is the only way out)", async () => {
  const b = base();
  try { de.makeTerms({ ...b, graceDays: 60 / 86400 }); return true; } catch (_) { return false; }
});
await attack("terms", "A short grace period passes the landlord's check with no warning", async () => {
  const b = base(); return de.termsWarnings(de.makeTerms({ ...b, graceDays: 0.5 })).length === 0;
});
await attack("terms", "A settle-from date before the lease ends is used to settle early without saying so", async () => {
  const c = await lease(); const t2 = { ...c.terms, finishAfter: c.terms.finishAfter - 3000 };
  return (await de.depositProblems(c.L, c.ref, t2)).length === 0;
});

/* ---- a leaked release secret ---- */
await attack("leak", "Someone who learned the release secret takes the deposit (finishing the escrow alone)", async () => {
  const c = await lease(); toSettleWindow(c); const x = wallet(c.L), x0 = c.L.accounts.get(x.address).Balance;
  await submit(c.L, x, { TransactionType: "EscrowFinish", Account: x.address, Owner: c.ref.owner, OfferSequence: c.ref.sequence, Condition: c.terms.condition, Fulfillment: c.lz.releaseSecret }).catch(() => {});
  return c.L.accounts.get(x.address).Balance > x0;
});
await attack("leak", "Someone who learned the release secret pays out a split nobody signed", async () => {
  const c = await lease(); toSettleWindow(c); const x = wallet(c.L);
  const p = await de.proposeSettlement(c.L, { ref: c.ref, terms: c.terms, toTenantDrops: "0", toLandlordDrops: "2000000000" });
  const t = await de.signSettlement(c.L, p, c.tenant, c.terms);
  return !(await refusedWith("BAD_SIGNATURES", () => de.settle(c.L, x, settleArgs(c, p, [t]))));
});

/* ---- stores and logs that misbehave ---- */
await attack("store", "An ID store with only has()/add() (check-then-add, racy) is accepted", async () =>
  !(await refusedWith("BAD_INPUT", () => claimOnce({ ids: new Set(), has(i) { return this.ids.has(i); }, add(i) { this.ids.add(i); } }, "x"))));
await attack("logs", "A self-referencing or very deep log object crashes the logger, or BigInt amounts are lost", async () => {
  const out = [], log = createLogger(l => out.push(l));
  let deep = {}; const top = deep; for (let i = 0; i < 100; i++) deep = deep.next = {};
  const loop = { a: 1 }; loop.self = loop;
  try { log("x", { top, loop, drops: 5n }); } catch (_) { return true; }
  return !out[0].includes('"drops":"5"');
});

/* ---- honest use ---- */
await control("The landlord's check: a late confirmation is still found by its hash, and warnings come back for review", async () => {
  const c = await lease({ confirmArbiter: false });
  const h = (await de.confirmReleaseSecret(c.L, c.arb, { terms: c.terms, releaseSecret: c.lz.releaseSecret })).hash;
  c.L.flood(c.arb.address, 12000);
  const r = await de.verifyDeposit(c.L, c.ref, c.terms, { arbiterConfirmationHash: h });
  return Array.isArray(r.warnings);
});

finish("round 4");
