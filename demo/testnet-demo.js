// SPDX-License-Identifier: Apache-2.0
/* Testnet demo: the whole flow with faucet wallets and short, demo-sized times (a lease that "ends" in about a minute).
     node demo/testnet-demo.js split      # tenant and landlord agree on a deduction
     node demo/testnet-demo.js dispute    # the arbiter decides with the landlord
     node demo/testnet-demo.js refund     # nobody settles: the full deposit goes back after the grace period
   Optional: TENANT_SEED, LANDLORD_SEED, ARBITER_SEED (testnet only) and XRPL_ENDPOINT, e.g. from a .env file:
     node --env-file=.env demo/testnet-demo.js split
   Without seeds, fresh faucet wallets are used. Seeds are never printed. */
import * as xrpl from "xrpl";
import * as de from "../blocks/deposit-escrow.js";
import * as pp from "../blocks/photo-proof.js";
import { createLogger, ledgerNow, requireTestNetwork, ProcessedIds, RIPPLE_EPOCH, fail } from "../blocks/xrpl-safe.js";

export const ENDPOINT = process.env.XRPL_ENDPOINT || "wss://s.altnet.rippletest.net:51233";
const sleep = ms => new Promise(r => setTimeout(r, ms));

/** Tenant, landlord and arbiter wallets: from env seeds if given, otherwise new faucet wallets. Testnet/Devnet only. */
export async function wallets(client) {
  await requireTestNetwork(client);
  const out = {};
  for (const role of ["tenant", "landlord", "arbiter"]) {
    const seed = process.env[`${role.toUpperCase()}_SEED`];
    out[role] = seed ? xrpl.Wallet.fromSeed(seed) : (await client.fundWallet()).wallet;
  }
  return out;
}
/** Wait until the latest validated ledger closed after the given ripple time (ledger time, not this computer's clock). */
export async function waitForLedgerTime(client, rippleTime, maxSeconds = 600) {
  for (let i = 0; i < maxSeconds / 3; i++) { if ((await ledgerNow(client)).closeTime > rippleTime) return; await sleep(3000); }
  fail("TIMEOUT", "the ledger didn't reach the expected time");
}
const fakePhotos = (label, n) => Array.from({ length: n }, (_, i) => pp.hashPhoto(new TextEncoder().encode(`${label} demo photo ${i}`)));

/** Set up a lease: settlement account, terms, deposit, and the landlord's check of the deposit. */
export async function setupLease(client, w, { leaseSeconds = 120, graceSeconds = 180, amountDrops = "20000000", arbiter = true } = {}, log = () => {}) {
  const s = await de.createSettlementAccount(client, w.tenant, { tenant: w.tenant.address, landlord: w.landlord.address, arbiter: arbiter ? w.arbiter.address : null }, { log });
  const lz = de.newLease();                       // the release secret goes to the tenant and the arbiter only
  const now = await ledgerNow(client);
  const terms = de.makeTerms({ leaseId: lz.leaseId, tenant: w.tenant.address, landlord: w.landlord.address, arbiter: arbiter ? w.arbiter.address : null,
    settlementAccount: s.address, amountDrops, condition: lz.condition, leaseEnd: now.closeTime + RIPPLE_EPOCH + leaseSeconds, graceDays: graceSeconds / 86400 });
  let confirmation = null;
  if (arbiter) {                                  // the arbiter checks their copy of the secret before accepting the role
    confirmation = (await de.confirmReleaseSecret(client, w.arbiter, { terms, releaseSecret: lz.releaseSecret })).hash;
    log("arbiter.confirmed_secret", { lease: terms.leaseId, hash: confirmation });
  }
  const ref = await de.createDeposit(client, w.tenant, terms, { processed: new ProcessedIds(), log });
  const { warnings } = await de.verifyDeposit(client, ref, terms, { arbiterConfirmationHash: confirmation });   // the landlord's check before handing over the keys
  log("deposit.verified_by_landlord", { lease: terms.leaseId, warnings });
  return { s, lz, terms, ref };
}
async function anchorBoth(client, w, terms, stage, log) {
  const set = pp.commitPhotoSet(fakePhotos(stage, 6));          // keep set.salt with the photos, off-ledger
  for (const role of ["tenant", "landlord"]) {
    const a = await pp.anchorPhotoSet(client, w[role], { leaseId: terms.leaseId, stage, commitment: set.commitment });
    log("photos.anchored", { role, stage, hash: a.hash, closeTime: a.closeTime });
  }
  const ag = pp.photoAgreement(await pp.readAnchors(client, { leaseId: terms.leaseId, parties: { tenant: w.tenant.address, landlord: w.landlord.address } }), stage);
  if (!ag.agreed) fail("PHOTO_MISMATCH", ag.reason);
  log("photos.agreed", { stage, commitment: ag.commitment, agreedAt: ag.agreedAt });
  return set;
}

/** Agreed deduction: 30% to the landlord, signed by tenant and landlord, settled by the tenant. */
export async function runSplit(client, w, log) {
  const L = await setupLease(client, w, {}, log);
  await anchorBoth(client, w, L.terms, "move-in", log);
  await waitForLedgerTime(client, L.terms.finishAfter);
  await anchorBoth(client, w, L.terms, "move-out", log);
  const p = await de.proposeSettlement(client, { ref: L.ref, terms: L.terms, toTenantDrops: "14000000", toLandlordDrops: "6000000" });
  const sigs = [await de.signSettlement(client, p, w.tenant, L.terms), await de.signSettlement(client, p, w.landlord, L.terms)];
  const r = await de.settle(client, w.tenant, { proposal: p, signatures: sigs, releaseSecret: L.lz.releaseSecret, terms: L.terms }, { processed: new ProcessedIds(), log });
  return { ...L, result: r };
}
/** Dispute: the arbiter sides with the landlord on half, signs with the landlord, and settles. */
export async function runDispute(client, w, log) {
  const L = await setupLease(client, w, {}, log);
  await waitForLedgerTime(client, L.terms.finishAfter);
  const p = await de.proposeSettlement(client, { ref: L.ref, terms: L.terms, toTenantDrops: "10000000", toLandlordDrops: "10000000" });
  const sigs = [await de.signSettlement(client, p, w.arbiter, L.terms), await de.signSettlement(client, p, w.landlord, L.terms)];
  const r = await de.settle(client, w.arbiter, { proposal: p, signatures: sigs, releaseSecret: L.lz.releaseSecret, terms: L.terms }, { log });
  return { ...L, result: r };
}
/** Default: nobody settles; once the grace period is over, the landlord (anyone) refunds the tenant in full. */
export async function runRefund(client, w, log) {
  const L = await setupLease(client, w, { leaseSeconds: 100, graceSeconds: 150 }, log);
  await waitForLedgerTime(client, L.terms.cancelAfter);
  const r = await de.refund(client, w.landlord, L.ref, { log });
  return { ...L, result: r };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const mode = process.argv[2] || "split", run = { split: runSplit, dispute: runDispute, refund: runRefund }[mode];
  if (!run) { console.log("usage: node demo/testnet-demo.js split|dispute|refund"); process.exit(2); }
  const log = createLogger(), client = new xrpl.Client(ENDPOINT);
  await client.connect();
  try { const w = await wallets(client); log("demo.start", { mode, tenant: w.tenant.address, landlord: w.landlord.address, arbiter: w.arbiter.address });
    const r = await run(client, w, log); log("demo.done", { mode, lease: r.terms.leaseId, result: r.result }); }
  catch (e) { log("demo.failed", { code: e.code, message: e.message }); process.exitCode = 1; }
  finally { await client.disconnect(); }
}
