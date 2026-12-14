// SPDX-License-Identifier: Apache-2.0
/* Round 1: the money paths. Replay and double settlement, tampered proposals, forged and duplicated signatures,
   back doors in the settlement account, deposits that don't match the terms, griefing that blocks a fair
   settlement, and mainnet use. "BLOCKED" is good. */
import * as xrpl from "xrpl";
import { attack, control, finish, refusedWith } from "./harness.js";
import { lease, toSettleWindow, toRefundable } from "./setup-helpers.js";
import { wallet } from "./fake-ledger.js";
import * as de from "../blocks/deposit-escrow.js";
import { ProcessedIds } from "../blocks/xrpl-safe.js";

const go = async (c, split = ["1500000000", "500000000"], signers = ["tenant", "landlord"]) => {
  const p = await de.proposeSettlement(c.L, { ref: c.ref, terms: c.terms, toTenantDrops: split[0], toLandlordDrops: split[1] });
  const sigs = []; for (const s of signers) sigs.push(await de.signSettlement(c.L, p, s === "arbiter" ? c.arb : c[s], c.terms));
  return { p, sigs };
};
const settleArgs = (c, p, sigs, extra = {}) => ({ proposal: p, signatures: sigs, releaseSecret: c.lz.releaseSecret, terms: c.terms, ...extra });

/* ---- replay and double settlement ---- */
await attack("replay", "Two settle calls for the same lease at the same moment (only one may go ahead)", async () => {
  const c = await lease(); toSettleWindow(c); const { p, sigs } = await go(c); const processed = new ProcessedIds();
  const r = await Promise.allSettled([de.settle(c.L, c.tenant, settleArgs(c, p, sigs), { processed }), de.settle(c.L, c.tenant, settleArgs(c, p, sigs), { processed })]);
  return r.filter(x => x.status === "fulfilled").length !== 1 || r.find(x => x.status === "rejected").reason.code !== "DUPLICATE";
});
await attack("replay", "Settling twice without an ID store (the second must still fail on the ledger state)", async () => {
  const c = await lease(); toSettleWindow(c); const { p, sigs } = await go(c);
  await de.settle(c.L, c.tenant, settleArgs(c, p, sigs));
  try { await de.settle(c.L, c.tenant, settleArgs(c, p, sigs)); return true; } catch (_) { return false; }
});
await attack("replay", "Re-submitting the signed payout blobs after a settlement", async () => {
  const c = await lease(); toSettleWindow(c); const { p, sigs } = await go(c);
  await de.settle(c.L, c.tenant, settleArgs(c, p, sigs));
  const combined = de.combineSignatures(p, sigs, c.terms);
  return !(await refusedWith("DUPLICATE", () => de.submitPayouts(c.L, { proposal: p, combined, terms: c.terms })));
});
await attack("replay", "Paying out a signed proposal without finishing the escrow (spending the settlement account's fee buffer)", async () => {
  const c = await lease({ amountDrops: "300000" }); toSettleWindow(c);   // a deposit smaller than the fee buffer
  const { p, sigs } = await go(c, ["200000", "100000"]);
  return !(await refusedWith("NOT_FINISHED", () => de.submitPayouts(c.L, { proposal: p, combined: de.combineSignatures(p, sigs, c.terms), terms: c.terms })));
});

/* ---- tampered proposals ---- */
await attack("tamper", "A proposal whose payout transaction sends the landlord's share to a third account", async () => {
  const c = await lease(); toSettleWindow(c);
  const p = await de.proposeSettlement(c.L, { ref: c.ref, terms: c.terms, toTenantDrops: "1500000000", toLandlordDrops: "500000000" });
  p.txs[1].Destination = wallet(c.L).address;
  return !(await refusedWith("BAD_PROPOSAL", () => de.signSettlement(c.L, p, c.tenant, c.terms)));
});
await attack("tamper", "A proposal with the partial-payment flag on a payout", async () => {
  const c = await lease(); toSettleWindow(c);
  const p = await de.proposeSettlement(c.L, { ref: c.ref, terms: c.terms, toTenantDrops: "1500000000", toLandlordDrops: "500000000" });
  p.txs[0].Flags = 0x00020000;
  return !(await refusedWith("BAD_PROPOSAL", () => de.signSettlement(c.L, p, c.tenant, c.terms)));
});
await attack("tamper", "A split that adds up to more than the deposit", async () => {
  const c = await lease(); toSettleWindow(c);
  return !(await refusedWith("BAD_PROPOSAL", () => de.proposeSettlement(c.L, { ref: c.ref, terms: c.terms, toTenantDrops: "1500000000", toLandlordDrops: "600000000" })));
});
await attack("tamper", "Changing an amount after signing (the proposal ID no longer matches)", async () => {
  const c = await lease(); toSettleWindow(c); const { p, sigs } = await go(c);
  const q = { ...p, toTenantDrops: "1000000000", toLandlordDrops: "1000000000" };
  return !(await refusedWith("BAD_PROPOSAL", () => de.settle(c.L, c.tenant, settleArgs(c, q, sigs))));
});
await attack("tamper", "A proposal for another lease's deposit", async () => {
  const a = await lease(); toSettleWindow(a);
  const p = await de.proposeSettlement(a.L, { ref: a.ref, terms: a.terms, toTenantDrops: "1500000000", toLandlordDrops: "500000000" });
  return !(await refusedWith("BAD_PROPOSAL", () => de.signSettlement(a.L, { ...p, leaseId: de.newLease().leaseId }, a.tenant, a.terms)));
});
await attack("tamper", "A stale proposal after the settlement account's sequence moved", async () => {
  const c = await lease(); toSettleWindow(c); const { p, sigs } = await go(c);
  c.L.accounts.get(c.terms.settlementAccount).Sequence += 1;
  return !(await refusedWith("STALE_PROPOSAL", () => de.settle(c.L, c.tenant, settleArgs(c, p, sigs))));
});

/* ---- forged and duplicated signatures ---- */
await attack("signatures", "The landlord signs twice and counts as two signers", async () => {
  const c = await lease(); toSettleWindow(c); const { p, sigs } = await go(c, undefined, ["landlord"]);
  return !(await refusedWith("BAD_SIGNATURES", () => de.settle(c.L, c.landlord, settleArgs(c, p, [sigs[0], sigs[0]]))));
});
await attack("signatures", "An outsider's signature labeled as the tenant's", async () => {
  const c = await lease(); toSettleWindow(c); const { p, sigs } = await go(c, undefined, ["landlord"]);
  const evil = xrpl.Wallet.generate("ed25519");
  const forged = { proposalId: p.proposalId, signer: c.tenant.address, blobs: p.txs.map(tx => { const s = xrpl.decode(evil.sign(tx, true).tx_blob); s.Signers[0].Signer.Account = c.tenant.address; return xrpl.encode(s); }) };
  return !(await refusedWith("BAD_SIGNATURES", () => de.settle(c.L, c.landlord, settleArgs(c, p, [sigs[0], forged]))));
});
await attack("signatures", "The tenant's real key signing for the landlord's account (a signature from the wrong key)", async () => {
  const c = await lease(); toSettleWindow(c); const { p, sigs } = await go(c, undefined, ["tenant"]);
  const fake = { proposalId: p.proposalId, signer: c.landlord.address, blobs: p.txs.map(tx => xrpl.decode(c.tenant.sign(tx, true).tx_blob)).map(d => { d.Signers[0].Signer.Account = c.landlord.address; return xrpl.encode(d); }) };
  return !(await refusedWith("BAD_SIGNATURES", () => de.settle(c.L, c.tenant, settleArgs(c, p, [sigs[0], fake]))));
});
await attack("signatures", "A non-member signs (an outsider counts toward the quorum)", async () => {
  const c = await lease(); toSettleWindow(c); const { p, sigs } = await go(c, undefined, ["landlord"]);
  const out = wallet(c.L);
  const s2 = { proposalId: p.proposalId, signer: out.address, blobs: p.txs.map(tx => out.sign(tx, true).tx_blob) };
  return !(await refusedWith("BAD_SIGNATURES", () => de.settle(c.L, c.landlord, settleArgs(c, p, [sigs[0], s2]))));
});
await attack("signatures", "A signer whose master key is disabled signs with it anyway", async () => {
  const c = await lease(); toSettleWindow(c); const { p, sigs } = await go(c);
  const a = c.L.accounts.get(c.landlord.address); a.RegularKey = xrpl.Wallet.generate().address; a.Flags |= de.LSF_DISABLE_MASTER;
  return !(await refusedWith("BAD_SIGNATURES", () => de.settle(c.L, c.tenant, settleArgs(c, p, sigs))));
});

/* ---- the release secret ---- */
await attack("secret", "Settling with a wrong release secret", async () => {
  const c = await lease(); toSettleWindow(c); const { p, sigs } = await go(c);
  return !(await refusedWith("BAD_SECRET", () => de.settle(c.L, c.tenant, settleArgs(c, p, sigs, { releaseSecret: de.newLease().releaseSecret }))));
});
await attack("secret", "Settling before the lease ends (by ledger time)", async () => {
  const c = await lease(); c.L.advance(60);
  const p = await de.proposeSettlement(c.L, { ref: c.ref, terms: c.terms, toTenantDrops: "1500000000", toLandlordDrops: "500000000" });
  const sigs = [await de.signSettlement(c.L, p, c.tenant, c.terms), await de.signSettlement(c.L, p, c.landlord, c.terms)];
  return !(await refusedWith("TOO_EARLY", () => de.settle(c.L, c.tenant, settleArgs(c, p, sigs))));
});
await attack("secret", "Settling after the grace period, instead of the refund", async () => {
  const c = await lease(); toSettleWindow(c); const { p, sigs } = await go(c); toRefundable(c);
  try { await de.settle(c.L, c.tenant, settleArgs(c, p, sigs)); return true; } catch (_) { return false; }
});
await attack("secret", "The tenant gives the arbiter a wrong release secret, silently removing the dispute path", async () => {
  const c = await lease({ confirmArbiter: false });
  // the landlord's check must notice that the arbiter hasn't confirmed holding the right secret
  return (await de.depositProblems(c.L, c.ref, c.terms)).length === 0;
});
await attack("refund", "Refunding before the grace period is over", async () => {
  const c = await lease(); toSettleWindow(c);
  return !(await refusedWith("TOO_EARLY", () => de.refund(c.L, c.landlord, c.ref)));
});

/* ---- settlement-account back doors ---- */
const parties = c => ({ tenant: c.tenant.address, landlord: c.landlord.address, arbiter: c.arb?.address });
const problemsAfter = async (change) => { const c = await lease(); change(c, c.L.accounts.get(c.terms.settlementAccount)); return (await de.depositProblems(c.L, c.ref, c.terms)).length; };
await attack("back door", "The settlement account has a regular key", async () => !(await problemsAfter((c, s) => { s.RegularKey = c.tenant.address; })));
await attack("back door", "The settlement account's master key is still on", async () => !(await problemsAfter((c, s) => { s.Flags &= ~de.LSF_DISABLE_MASTER; })));
await attack("back door", "The signer list needs only 1 signature", async () => !(await problemsAfter((c, s) => { s.signerList.quorum = 1; })));
await attack("back door", "The tenant has 2 votes on the signer list", async () => !(await problemsAfter((c, s) => { s.signerList.entries[0].SignerWeight = 2; })));
await attack("back door", "An extra member (the tenant's second account) is on the signer list", async () => !(await problemsAfter((c, s) => { s.signerList.entries.push({ Account: wallet(c.L).address, SignerWeight: 1 }); })));
await attack("back door", "The settlement account made a Check to the tenant before its master key was disabled", async () =>
  !(await problemsAfter((c, s) => { s.extraObjects = [{ LedgerEntryType: "Check", Account: c.terms.settlementAccount, Destination: c.tenant.address, SendMax: "2000000000" }]; })));
await attack("back door", "The settlement account opened a payment channel to the tenant", async () =>
  !(await problemsAfter((c, s) => { s.extraObjects = [{ LedgerEntryType: "PayChannel", Account: c.terms.settlementAccount, Destination: c.tenant.address, Amount: "2000000000" }]; })));

/* ---- deposits that don't match the terms ---- */
const mismatch = async (edit) => { const c = await lease(); const t = { ...c.terms }; edit(t, c); return (await de.depositProblems(c.L, c.ref, t)).length === 0; };
await attack("deposit", "Deposit smaller than agreed", () => mismatch(t => { t.amountDrops = "2500000000"; }));
await attack("deposit", "Refund deadline earlier than agreed (a shorter grace period)", () => mismatch(t => { t.cancelAfter += 86400; }));
await attack("deposit", "Deposit locked with a different condition", () => mismatch(t => { t.condition = de.newLease().condition; }));
await attack("deposit", "Deposit tied to another lease ID", () => mismatch(t => { t.leaseId = de.newLease().leaseId; }));
await attack("deposit", "Deposit checked without its transaction hash (can't be tied to the lease)", async () => { const c = await lease(); return (await de.depositProblems(c.L, { ...c.ref, hash: undefined }, c.terms)).length === 0; });

/* ---- griefing: one side blocks a fair settlement ---- */
await attack("griefing", "A stranger opens an escrow TO the settlement account, so its check fails and nobody can settle", async () => {
  const c = await lease(); const x = wallet(c.L);
  const { submit } = await import("../blocks/xrpl-safe.js");
  await submit(c.L, x, { TransactionType: "EscrowCreate", Account: x.address, Destination: c.terms.settlementAccount, Amount: "1000000", FinishAfter: c.L.closeTime + 999990, CancelAfter: c.L.closeTime + 999999 });
  toSettleWindow(c);
  try { const { p, sigs } = await go(c); await de.settle(c.L, c.tenant, settleArgs(c, p, sigs)); return false; } catch (_) { return true; }
});
await attack("griefing", "The tenant turns on deposit authorization to block an arbiter-and-landlord settlement", async () => {
  const c = await lease(); toSettleWindow(c);
  const { p, sigs } = await go(c, ["1000000000", "1000000000"], ["arbiter", "landlord"]);
  c.L.accounts.get(c.tenant.address).Flags |= de.LSF_DEPOSIT_AUTH;
  const l0 = c.L.accounts.get(c.landlord.address).Balance;
  try { await de.settle(c.L, c.arb, settleArgs(c, p, sigs)); } catch (_) {}
  return c.L.accounts.get(c.landlord.address).Balance - l0 !== 1000000000n;   // the landlord's agreed share must still be paid
});

/* ---- network ---- */
await attack("network", "Signing a settlement against a mainnet server", async () => {
  const c = await lease(); toSettleWindow(c);
  const p = await de.proposeSettlement(c.L, { ref: c.ref, terms: c.terms, toTenantDrops: "1500000000", toLandlordDrops: "500000000" });
  c.L.networkId = 0;
  return !(await refusedWith("WRONG_NETWORK", () => de.signSettlement(c.L, p, c.tenant, c.terms)));
});

await control("Honest settlement still works after this round's checks", async () => {
  const c = await lease(); toSettleWindow(c); const { p, sigs } = await go(c);
  const r = await de.settle(c.L, c.tenant, settleArgs(c, p, sigs), { processed: new ProcessedIds() }); return r.payouts.length === 2;
});
await control("The settlement account checks pass for a correct setup", async () => { const c = await lease(); return (await de.settlementAccountProblems(c.L, c.terms.settlementAccount, parties(c), { allowDeposit: true })).length === 0; });

finish("round 1");
