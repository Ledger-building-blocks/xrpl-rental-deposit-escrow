// SPDX-License-Identifier: Apache-2.0
/* Round 6 (go-public sweep, Dec 23): the checks no test was watching. Every fail-closed check in blocks/ was switched
   off, one at a time, and the whole suite run. A check that could be switched off without a test failing got an attack
   of its own here; each was run with its check off (it got through) and on (blocked). "BLOCKED" is good. */
import { attack, control, finish, refusedWith } from "./harness.js";
import { lease, toSettleWindow } from "./setup-helpers.js";
import { wallet } from "./fake-ledger.js";
import * as de from "../blocks/deposit-escrow.js";
import * as pp from "../blocks/photo-proof.js";

const escrowOf = c => c.L.escrows.get(`${c.ref.owner}:${c.ref.sequence}`);
const lying = (L, lie) => { const t = Object.create(L); t.request = async q => { const r = structuredClone(await L.request(q)); return lie(q, r) ?? r; }; return t; };

await attack("deposit", "The deposit escrow pays out to some other account than the agreed settlement account, and passes the landlord's check", async () => {
  const c = await lease(); escrowOf(c).Destination = wallet(c.L).address;
  return !(await de.depositProblems(c.L, c.ref, c.terms)).some(p => /doesn't go to the settlement account/.test(p));
});
await attack("deposit", "The deposit escrow is from somebody other than the tenant, and passes the landlord's check", async () => {
  const c = await lease(); escrowOf(c).Account = wallet(c.L).address;
  return !(await de.depositProblems(c.L, c.ref, c.terms)).some(p => /isn't from the tenant's account/.test(p));
});
await attack("terms", "A lease with no arbiter gets no warning about what happens when the two sides disagree", async () => {
  const c = await lease({ arbiter: false }); return !de.termsWarnings(c.terms).some(w => /there is no arbiter/.test(w));
});
await attack("secret", "Text that isn't a condition at all is accepted as matching a release secret", async () => {
  const c = await lease(); return de.releaseSecretMatches(c.lz.releaseSecret, "A0258020") === true || de.releaseSecretMatches(c.lz.releaseSecret, 5) === true || de.releaseSecretMatches(c.lz.releaseSecret, c.terms.condition.slice(0, -2)) === true;
});
await attack("proposal", "A settlement is proposed with a fee too low for two signatures (it would be signed by both sides and then never go through)", async () => {
  const c = await lease(); toSettleWindow(c);
  const p = await de.proposeSettlement(c.L, { ref: c.ref, terms: c.terms, toTenantDrops: "1500000000", toLandlordDrops: "500000000" });
  return !(await refusedWith("BAD_PROPOSAL", () => de.checkProposal(c.L, { ...p, fee: "12", proposalId: undefined, txs: undefined }, c.terms)));
});
await attack("photos", "A server reports the photo anchor's ledger as not validated, and the anchor is handed back as done", async () => {
  const c = await lease(); const set = pp.commitPhotoSet([pp.hashPhoto(new Uint8Array([1, 2, 3]))]);
  const liar = lying(c.L, (q, r) => { if (q.command === "ledger" && typeof q.ledger_index === "number") r.result.validated = false; });
  liar.autofill = t => c.L.autofill(t); liar.submitAndWait = b => c.L.submitAndWait(b);
  return !(await refusedWith("NOT_VALIDATED", () => pp.anchorPhotoSet(liar, c.tenant, { leaseId: c.terms.leaseId, stage: "move-in", commitment: set.commitment })));
});
await control("The honest deposit passes the landlord's check and an honest photo anchor is recorded", async () => {
  const c = await lease(); const set = pp.commitPhotoSet([pp.hashPhoto(new Uint8Array([1, 2, 3]))]);
  const a = await pp.anchorPhotoSet(c.L, c.tenant, { leaseId: c.terms.leaseId, stage: "move-in", commitment: set.commitment });
  return (await de.depositProblems(c.L, c.ref, c.terms)).length === 0 && typeof a.hash === "string";
});
finish("Round 6");
