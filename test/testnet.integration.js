// SPDX-License-Identifier: Apache-2.0
/* Testnet integration: the real ledger, faucet wallets, no secrets. Runs in GitHub Actions (job "testnet").
     node test/testnet.integration.js
   1. Shows what the network reports for the amendments relied on, then proves by behaviour that each is enforced
      (the server's list doesn't flag these old amendments as enabled on testnet today).
   2. Happy paths: agreed split, arbiter dispute, default refund.
   3. Failure paths, each sent straight to the ledger (bypassing the library's own checks) to prove the LEDGER refuses it:
      the landlord paying out alone, one signature where two are needed, a wrong release secret, settling before the
      lease ends, refunding before the grace period is over. */
import * as xrpl from "xrpl";
import { attack, control, finish } from "./harness.js";
import { checkAmendments, NEEDED } from "../scripts/check-amendments.js";
import { ENDPOINT, wallets, setupLease, runSplit, runDispute, runRefund, waitForLedgerTime } from "../demo/testnet-demo.js";
import * as de from "../blocks/deposit-escrow.js";
import { submit, submitBlob, requireTestNetwork, createLogger } from "../blocks/xrpl-safe.js";

const client = new xrpl.Client(ENDPOINT, { timeout: 60000 });
await client.connect();
await requireTestNetwork(client);
const log = process.env.VERBOSE ? createLogger() : () => {};
const balance = async a => BigInt((await client.request({ command: "account_info", account: a, ledger_index: "validated" })).result.account_data.Balance);
/* What became of a transaction: applied, refused in one of the expected ways, or something else (printed, so a failed
   run says what the ledger answered). The library reports a transaction that expired without ever being applied as
   REJECTED when the server can vouch for every ledger it could have been in, and as UNKNOWN_OUTCOME when it can't
   (a public server without full history says "not found" without saying it looked everywhere). */
const outcome = (codes, fn) => fn().then(r => ({ applied: true, hash: r && r.hash }),
  e => { const said = [e.code, e.result, e.cause, e.message].filter(x => typeof x === "string").join(" | "); return { said, expected: codes.some(c => said.includes(c)), unknown: e.code === "UNKNOWN_OUTCOME" }; });
/** True when the ledger refused the transaction in one of the expected ways. An unknown outcome is not a refusal. */
const refusedByLedger = async (codes, fn) => { const o = await outcome(codes, fn);
  if (o.applied) console.log("   NOT refused: the ledger applied it" + (o.hash ? " (" + o.hash + ")" : "")); else if (!o.expected) console.log("   refused, but not as expected: " + o.said);
  return !!o.expected; };
const validatedIndex = async () => Number((await client.request({ command: "ledger", ledger_index: "validated" })).result.ledger_index);
/** The shared account's balance and sequence number on the validated ledger. */
const snap = async account => { const d = (await client.request({ command: "account_info", account, ledger_index: "validated" })).result.account_data; return `balance ${d.Balance}, sequence ${d.Sequence}`; };
/** For a payout nobody may make alone. The proof is on the ledger itself: once the transaction can no longer be applied
 *  (its 20-ledger expiry has passed), the shared account must be exactly as it was. What the library said about the
 *  refusal is checked too, and an unknown outcome is accepted only with that proof. */
const refusedAndUntouched = async (account, codes, fn) => {
  const before = await snap(account), o = await outcome(codes, fn);
  for (const from = await validatedIndex(); (await validatedIndex()) < from + 22;) await new Promise(r => setTimeout(r, 4000));
  const after = await snap(account);
  if (after !== before) { console.log(`   the shared account changed: ${before} -> ${after}`); return false; }
  if (o.applied) { console.log("   NOT refused: the ledger applied it" + (o.hash ? " (" + o.hash + ")" : "")); return false; }
  if (o.expected) return true;
  if (o.unknown) { console.log(`   the library reported an unknown outcome; on the ledger the shared account is untouched after the expiry (${after})`); return true; }
  console.log("   refused, but not as expected: " + o.said); return false; };

const am = await checkAmendments(client);
console.log("amendments:", JSON.stringify(am));
await control(`The server supports every amendment relied on (${NEEDED.join(", ")})`, () => !Object.values(am).includes("not supported"));

const w = await wallets(client);
const w2 = await wallets(client);   // a second set, so flows don't share sequence numbers

/* ---- failure paths, straight to the ledger ---- */
const F = await setupLease(client, w, { leaseSeconds: 120, graceSeconds: 400 }, log);
const S = F.terms.settlementAccount;
// time-sensitive probes first (they must run before the lease ends)
await attack("ledger", "Settling with the right release secret before the lease ends", () =>
  refusedByLedger(["tecNO_PERMISSION"], () => submit(client, w.landlord, { TransactionType: "EscrowFinish", Account: w.landlord.address, Owner: F.ref.owner, OfferSequence: F.ref.sequence, Condition: F.terms.condition, Fulfillment: F.lz.releaseSecret })).then(r => !r));
await attack("ledger", "Refunding before the grace period is over", () =>
  refusedByLedger(["tecNO_PERMISSION"], () => submit(client, w.landlord, { TransactionType: "EscrowCancel", Account: w.landlord.address, Owner: F.ref.owner, OfferSequence: F.ref.sequence })).then(r => !r));
// a ledger rejection (tef) is only final once the transaction's expiry ledger passes, so these take a minute each
await attack("ledger", "The landlord sends a payment out of the settlement account with only their own key", () =>
  refusedAndUntouched(S, ["tefBAD_AUTH", "tefMASTER_DISABLED", "REJECTED"], () => submit(client, w.landlord, { TransactionType: "Payment", Account: S, Destination: w.landlord.address, Amount: "1000000" })).then(r => !r));
await attack("ledger", "The landlord multi-signs a payout alone (1 of the 2 signatures needed)", async () => {
  const tx = await client.autofill({ TransactionType: "Payment", Account: S, Destination: w.landlord.address, Amount: "1000000" }, 1);
  return !(await refusedAndUntouched(S, ["tefBAD_QUORUM", "REJECTED"], () => submitBlob(client, xrpl.multisign([w.landlord.sign(tx, true).tx_blob]))));
});
await waitForLedgerTime(client, F.terms.finishAfter);
await attack("ledger", "The landlord finishes the escrow with a made-up release secret after the lease ends", () =>
  refusedByLedger(["tecCRYPTOCONDITION_ERROR"], () => submit(client, w.landlord, { TransactionType: "EscrowFinish", Account: w.landlord.address, Owner: F.ref.owner, OfferSequence: F.ref.sequence, Condition: F.terms.condition, Fulfillment: de.newLease().releaseSecret })).then(r => !r));
await attack("library", "A settlement signed by the landlord twice (no second party)", async () => {
  const p = await de.proposeSettlement(client, { ref: F.ref, terms: F.terms, toTenantDrops: "0", toLandlordDrops: F.terms.amountDrops });
  const s = await de.signSettlement(client, p, w.landlord, F.terms);
  try { await de.settle(client, w.landlord, { proposal: p, signatures: [s, s], releaseSecret: F.lz.releaseSecret, terms: F.terms }); return true; } catch (e) { return e.code !== "BAD_SIGNATURES"; }
});
await control("After all that, the deposit is still locked and intact", async () => {
  const e = await de.readDeposit(client, F.ref); return e && e.Amount === F.terms.amountDrops;
});

/* ---- happy paths ---- */
let t0 = await balance(w2.tenant.address), l0 = await balance(w2.landlord.address);
await control("Agreed split on testnet: 14 XRP back to the tenant, 6 XRP to the landlord, photos anchored and agreed", async () => {
  const r = await runSplit(client, w2, log);
  const lGain = (await balance(w2.landlord.address)) - l0;
  return r.result.payouts.length === 2 && r.result.payouts.find(p => p.to === w2.landlord.address).amountDrops === "6000000" && lGain > 5900000n && !(await de.readDeposit(client, r.ref));
});
await control("Dispute on testnet: the arbiter and landlord sign, the arbiter settles 10/10", async () => {
  const r = await runDispute(client, w2, log); return r.result.payouts.length === 2 && !(await de.readDeposit(client, r.ref));
});
await control("Default refund on testnet: after the grace period the landlord refunds the tenant in full", async () => {
  t0 = await balance(w2.tenant.address);
  const r = await runRefund(client, w2, log);
  const gain = (await balance(w2.tenant.address)) - t0;   // the tenant also paid setup fees and reserves in this run
  return r.result.refundedDrops === "20000000" && !(await de.readDeposit(client, r.ref)) && gain > -5000000n;
});
/* the failure-path deposit: now refund it too, so nothing is left locked */
await waitForLedgerTime(client, F.terms.cancelAfter);
await control("The failure-path deposit is refunded in full after its grace period", async () => (await de.refund(client, w.arbiter, F.ref)).refundedDrops === F.terms.amountDrops);

await client.disconnect();
finish("testnet integration");
