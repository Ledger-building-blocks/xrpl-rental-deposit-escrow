// SPDX-License-Identifier: Apache-2.0
// XRPL Rental Deposit Escrow: a security deposit the landlord can't take alone and that can't be stuck forever.
// Needs: npm install xrpl@5.4.0 @noble/hashes@2.5.0. Node 22+. Testnet/Devnet only for now.
/* How it works (core XRPL features only: Escrow, crypto-conditions, multi-signing, memos)

   1. SETTLEMENT ACCOUNT. A fresh account is made for the lease. Its signer list is tenant + landlord (+ arbiter),
      any 2 must sign, and its master key is disabled, so nobody can move money out of it alone. Both sides check
      this on the ledger before going on (verifySettlementAccount).
   2. DEPOSIT. The tenant locks the deposit in an Escrow from the tenant's own account to the settlement account:
        - Condition: a crypto-condition whose release secret only the tenant and the arbiter hold;
        - FinishAfter: the lease end (nobody can settle early);
        - CancelAfter: lease end + grace period. After that, ANYONE can cancel and the full deposit goes back to the
          tenant. That's the default, and why the money can never be stuck forever.
      The landlord checks the escrow on the ledger against the agreed terms (verifyDeposit).
   3. PHOTOS. Move-in and move-out photo sets are hashed and anchored on-ledger by each party (photo-proof.js).
   4. SETTLEMENT (optional, only to deduct something). Someone proposes a split; the payouts from the settlement
      account are built so that every party can rebuild and check them, and 2 signer-list members sign them
      (tenant + landlord agreeing, or the arbiter + one side in a dispute). Only once the payouts are fully signed
      does the secret holder reveal the release secret: the escrow is finished into the settlement account and the
      signed payouts go out straight away. Nobody can stop half-way to their own advantage.
   5. NO SETTLEMENT: do nothing. After the grace period, refund() returns the full deposit to the tenant.

   Trust stated plainly: any 2 of tenant / landlord / arbiter can settle any split, so the arbiter is a tie-breaker the
   two sides choose together. Without an arbiter, only the tenant holds the release secret, so a disagreement ends in
   the default full refund (the landlord's recourse is then off-ledger). */
import * as xrpl from "xrpl";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes, randomBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import {
  checkAddress, checkDrops, checkHex, toRippleTime, sameSecret, fail, RdeError, requireTestNetwork, ledgerNow, reserves,
  submit, submitBlob, xrpChange, memo, readMemo, claimOnce, MAX_LEDGER_WINDOW, MAX_PAGES, MAX_DEPOSIT_DROPS,
} from "./xrpl-safe.js";

export const LSF_DISABLE_MASTER = 0x00100000, LSF_REQUIRE_DEST_TAG = 0x00020000, LSF_DEPOSIT_AUTH = 0x01000000;
const ASF_DISABLE_MASTER = 4;
/** Extra XRP (drops) put in the settlement account on top of its reserves, to pay the settlement's own fees. */
export const SETTLEMENT_FEE_BUFFER = 500000n;
export const DAY = 86400;
// settle() stops 60 s before the refund opens, so the shortest grace still leaves a minute to settle (for testnet demos;
// real leases should use days: see termsWarnings)
const MAX_GRACE = 730 * DAY, MIN_GRACE = 120, SETTLE_MARGIN = 60, MAX_PROPOSAL_BYTES = 20000;

/* ---------- release secret (PREIMAGE-SHA-256 crypto-condition) ----------
   The DER layout is fixed by the crypto-conditions spec for this type; SHA-256 comes from @noble/hashes. */
const derLen = n => { if (n > 127) fail("BAD_INPUT", "preimage too long"); return n.toString(16).padStart(2, "0").toUpperCase(); };
/** The condition for a preimage of any length up to 127 bytes (hex in, hex out). */
export function encodeCondition(preimageHex) {
  const p = hexToBytes(preimageHex), fp = bytesToHex(sha256(p)).toUpperCase();
  return "A0258020" + fp + "8101" + derLen(p.length);
}
export function encodeFulfillment(preimageHex) {
  const n = hexToBytes(preimageHex).length;
  return "A0" + derLen(n + 2) + "80" + derLen(n) + preimageHex.toUpperCase();
}
/** Does this release secret (fulfillment) open this escrow condition? Only 32-byte secrets are accepted. */
export function releaseSecretMatches(fulfillment, condition) {
  if (typeof fulfillment !== "string" || !/^A0228020[0-9A-Fa-f]{64}$/.test(fulfillment)) return false;
  if (typeof condition !== "string" || !/^A0258020[0-9A-Fa-f]{64}810120$/.test(condition)) return false;
  return sameSecret(encodeCondition(fulfillment.slice(8)), condition);
}
/** A new lease: a random lease ID (the only lease reference that goes on-ledger) and a new release secret.
    Give `releaseSecret` only to the tenant and the arbiter, over a private channel. Never log or commit it. */
export function newLease() {
  const preimage = bytesToHex(randomBytes(32)).toUpperCase();
  return { leaseId: bytesToHex(randomBytes(32)).toUpperCase(), condition: encodeCondition(preimage), releaseSecret: encodeFulfillment(preimage) };
}

/* ---------- the agreed terms ---------- */
/** Build the terms both sides agree on off-ledger. leaseEnd / settleFrom: ISO date with zone, or unix seconds. */
export function makeTerms({ leaseId, tenant, landlord, arbiter = null, settlementAccount, amountDrops, condition, leaseEnd, graceDays = 30, settleFrom }) {
  if (typeof graceDays !== "number" || !Number.isFinite(graceDays) || graceDays <= 0) fail("BAD_INPUT", "graceDays must be a positive number");
  const end = toRippleTime(leaseEnd, "lease end");
  const finishAfter = settleFrom === undefined ? end : toRippleTime(settleFrom, "settle-from date");
  if (finishAfter > end) fail("BAD_INPUT", "settling can't start after the lease ends");
  return checkTerms({ leaseId, tenant, landlord, arbiter, settlementAccount, amountDrops, condition, finishAfter, cancelAfter: end + Math.round(graceDays * DAY) });
}
/** Check and normalize terms. Throws on anything malformed. */
export function checkTerms(t) {
  if (!t || typeof t !== "object") fail("BAD_INPUT", "terms are missing");
  const out = {
    leaseId: checkHex(t.leaseId, 32, "lease ID"),
    tenant: checkAddress(t.tenant, "tenant"), landlord: checkAddress(t.landlord, "landlord"),
    arbiter: t.arbiter == null ? null : checkAddress(t.arbiter, "arbiter"),
    settlementAccount: checkAddress(t.settlementAccount, "settlement account"),
    amountDrops: checkDrops(t.amountDrops, "deposit", { min: 1n, max: MAX_DEPOSIT_DROPS }),
    condition: typeof t.condition === "string" && /^A0258020[0-9A-Fa-f]{64}810120$/.test(t.condition) ? t.condition.toUpperCase() : fail("BAD_INPUT", "condition must be a 32-byte PREIMAGE-SHA-256 condition"),
    finishAfter: t.finishAfter, cancelAfter: t.cancelAfter,
  };
  for (const k of ["finishAfter", "cancelAfter"]) if (!Number.isSafeInteger(out[k]) || out[k] <= 0 || out[k] > 0xFFFFFFFF) fail("BAD_INPUT", `${k} must be a ripple time`);
  const grace = out.cancelAfter - out.finishAfter;
  if (grace < MIN_GRACE || grace > MAX_GRACE) fail("BAD_INPUT", `the grace period must be ${MIN_GRACE} seconds to ${MAX_GRACE / DAY} days`);
  const ids = [out.tenant, out.landlord, out.settlementAccount, ...(out.arbiter ? [out.arbiter] : [])];
  if (new Set(ids).size !== ids.length) fail("BAD_INPUT", "tenant, landlord, arbiter and settlement account must all be different accounts");
  return out;
}
const signersOf = t => [t.tenant, t.landlord, ...(t.arbiter ? [t.arbiter] : [])];

/* ---------- settlement account ---------- */
async function accountInfo(client, account) {
  try { return await client.request({ command: "account_info", account, ledger_index: "validated", signer_lists: true }); }
  catch (e) { if (e?.data?.error === "actNotFound" || /actNotFound|Account not found/.test(String(e.message))) return null; throw e; }
}
async function allObjects(client, account) {
  const out = []; let marker;
  for (let i = 0; i < MAX_PAGES; i++) {
    const r = await client.request({ command: "account_objects", account, ledger_index: "validated", limit: 400, marker });
    out.push(...(r.result.account_objects || [])); marker = r.result.marker; if (!marker) return out;
  }
  fail("TOO_MANY_OBJECTS", `${account} owns too many ledger objects to check`);
}
/** Every reason this account is NOT a safe settlement account for these terms (empty list = safe). */
export async function settlementAccountProblems(client, address, { tenant, landlord, arbiter = null }) {
  checkAddress(address, "settlement account");
  const members = [tenant, landlord, ...(arbiter ? [arbiter] : [])].map((a, i) => checkAddress(a, ["tenant", "landlord", "arbiter"][i]));
  const p = [], info = await accountInfo(client, address);
  if (!info) return ["the settlement account doesn't exist"];
  const d = info.result.account_data, lists = info.result.signer_lists ?? d.signer_lists ?? [];
  if (!(d.Flags & LSF_DISABLE_MASTER)) p.push("its master key is not disabled");
  if (d.RegularKey) p.push("it has a regular key, which could move money alone");
  if (d.Flags & LSF_DEPOSIT_AUTH) p.push("it has deposit authorization on, which would block the deposit");
  if (d.Flags & LSF_REQUIRE_DEST_TAG) p.push("it requires destination tags");
  if (lists.length !== 1) p.push("it doesn't have exactly one signer list");
  else {
    const l = lists[0], es = (l.SignerEntries || []).map(x => x.SignerEntry);
    if (l.SignerQuorum !== 2) p.push(`its signer list needs ${l.SignerQuorum} signatures instead of 2`);
    if (es.length !== members.length || !members.every(m => es.some(e => e.Account === m)) || es.some(e => e.SignerWeight !== 1))
      p.push("its signer list isn't exactly the agreed parties with one vote each");
  }
  // Only objects the settlement account itself created could move its money (a Check, a payment channel, an escrow,
  // an offer, a ticket...). Things others point AT it (an incoming escrow or check, a trust line) can't, and must not
  // let a stranger block a settlement by sending one.
  for (const o of await allObjects(client, address)) {
    if (o.LedgerEntryType === "SignerList" || o.LedgerEntryType === "RippleState") continue;
    if (o.Account === address || o.Owner === address) p.push(`it owns a ${o.LedgerEntryType}, which could move money without the signer list (it must own nothing but its signer list)`);
  }
  return p;
}
async function requireSettlementAccount(client, address, parties, opts) {
  const p = await settlementAccountProblems(client, address, parties, opts);
  if (p.length) fail("UNSAFE_SETTLEMENT_ACCOUNT", "the settlement account is not safe: " + p.join("; "), { problems: p });
}
/** Problems that would make a payout to this account fail (it must exist and accept plain XRP payments). */
async function payeeProblems(client, account, role) {
  const info = await accountInfo(client, account);
  if (!info) return [`the ${role}'s account doesn't exist on this network`];
  const f = info.result.account_data.Flags, p = [];
  if (f & LSF_REQUIRE_DEST_TAG) p.push(`the ${role}'s account requires a destination tag (use a personal wallet, not an exchange account)`);
  if (f & LSF_DEPOSIT_AUTH) p.push(`the ${role}'s account only accepts pre-authorized payments`);
  return p;
}

/** Make and lock down the settlement account. funderWallet pays its reserves (usually the tenant).
    The new account's key exists only in memory here and is useless once the master key is disabled. */
export async function createSettlementAccount(client, funderWallet, { tenant, landlord, arbiter = null, fundDrops } = {}, { log } = {}) {
  await requireTestNetwork(client);
  const parties = { tenant: checkAddress(tenant, "tenant"), landlord: checkAddress(landlord, "landlord"), arbiter: arbiter == null ? null : checkAddress(arbiter, "arbiter") };
  const members = signersOf(parties);
  if (new Set(members).size !== members.length) fail("BAD_INPUT", "tenant, landlord and arbiter must be different accounts");
  const { base, inc } = await reserves(client), min = base + inc + SETTLEMENT_FEE_BUFFER;
  const fund = fundDrops === undefined ? min.toString() : checkDrops(fundDrops, "fundDrops");
  if (BigInt(fund) < min) fail("BAD_INPUT", `the settlement account needs at least ${min} drops (reserves plus fees)`);
  const s = xrpl.Wallet.generate("ed25519");
  const pay = await submit(client, funderWallet, { TransactionType: "Payment", Account: funderWallet.address, Destination: s.address, Amount: fund });
  if (String(pay.meta.delivered_amount) !== fund) fail("SHORT_DELIVERY", "the settlement account didn't receive the full amount");
  log?.("settlement.funded", { account: s.address, drops: fund });
  try {
    await submit(client, s, { TransactionType: "SignerListSet", Account: s.address, SignerQuorum: 2,
      SignerEntries: members.map(a => ({ SignerEntry: { Account: a, SignerWeight: 1 } })) });
    await submit(client, s, { TransactionType: "AccountSet", Account: s.address, SetFlag: ASF_DISABLE_MASTER });
  } catch (e) {
    // fail closed: if locking down failed, hand back what we can while the key still works, and never use this account
    try { const i = await accountInfo(client, s.address); const spare = BigInt(i.result.account_data.Balance) - base - inc - 100000n;
      if (spare > 0n && !(i.result.account_data.Flags & LSF_DISABLE_MASTER)) await submit(client, s, { TransactionType: "Payment", Account: s.address, Destination: funderWallet.address, Amount: spare.toString() }); } catch (_) {}
    throw new RdeError("SETUP_FAILED", `the settlement account ${s.address} could not be locked down; don't use it`, { account: s.address, cause: e.message });
  }
  await requireSettlementAccount(client, s.address, parties);
  log?.("settlement.locked", { account: s.address, signers: members.length, quorum: 2 });
  return { address: s.address };
}

/* ---------- the arbiter's copy of the release secret ---------- */
const fingerprintOf = condition => condition.slice(8, 72);
/** The arbiter checks the release secret the tenant gave them and records on-ledger (from the arbiter's own account)
    that it opens this lease's condition. Without this, a tenant could hand over a wrong secret and quietly keep a veto.
    Only the lease ID and the condition's fingerprint (already public in the escrow) go on-ledger. */
export async function confirmReleaseSecret(client, arbiterWallet, { terms, releaseSecret }) {
  await requireTestNetwork(client);
  const t = checkTerms(terms);
  if (!t.arbiter || arbiterWallet.address !== t.arbiter) fail("WRONG_SIGNER", "only the agreed arbiter confirms the release secret");
  if (!releaseSecretMatches(releaseSecret, t.condition)) fail("BAD_SECRET", "this release secret does NOT open the agreed condition: don't accept the role until the tenant gives the right one");
  const r = await submit(client, arbiterWallet, { TransactionType: "AccountSet", Account: arbiterWallet.address, Memos: memo({ t: "secret-ok", v: 1, l: t.leaseId, c: fingerprintOf(t.condition) }) });
  return { hash: r.hash };
}
/** Has the arbiter confirmed, from their own account in a validated transaction, holding the right release secret?
    With hash, checks that one transaction (a long or flooded history can't hide it); without, searches the history. */
export async function arbiterConfirmed(client, terms, { maxPages = MAX_PAGES, hash = null } = {}) {
  const t = checkTerms(terms);
  if (!t.arbiter) return true;
  const ok = (tx, meta, validated) => { const m = tx && readMemo(tx);
    return validated === true && tx.Account === t.arbiter && tx.TransactionType === "AccountSet" && meta?.TransactionResult === "tesSUCCESS"
      && m && m.t === "secret-ok" && m.v === 1 && m.l === t.leaseId && m.c === fingerprintOf(t.condition); };
  if (hash != null) {
    checkHex(hash, 32, "confirmation hash");
    let r; try { r = await client.request({ command: "tx", transaction: hash }); } catch (_) { return false; }
    return ok(r.result.tx_json || r.result, r.result.meta, r.result.validated);
  }
  let marker;
  for (let page = 0; page < Math.min(maxPages, MAX_PAGES); page++) {
    const r = await client.request({ command: "account_tx", account: t.arbiter, ledger_index_min: -1, ledger_index_max: -1, limit: 200, marker });
    for (const e of r.result.transactions || []) if (ok(e.tx_json || e.tx, e.meta, e.validated)) return true;
    marker = r.result.marker; if (!marker) break;
  }
  return false;
}

/* ---------- the deposit ---------- */
/** Lock the deposit (tenant signs). Checks the settlement account and both payees first. */
export async function createDeposit(client, tenantWallet, terms, { processed, log } = {}) {
  await requireTestNetwork(client);
  const t = checkTerms(terms);
  if (tenantWallet.address !== t.tenant) fail("WRONG_SIGNER", "only the tenant's own account can lock the deposit");
  const now = await ledgerNow(client);
  if (t.finishAfter <= now.closeTime + 60) fail("BAD_INPUT", "the lease end must be in the future (by ledger time)");
  if (t.cancelAfter - now.closeTime > 10 * 365 * DAY) fail("BAD_INPUT", "the refund deadline is more than 10 years away");
  await requireSettlementAccount(client, t.settlementAccount, t);
  const pp = [...await payeeProblems(client, t.tenant, "tenant"), ...await payeeProblems(client, t.landlord, "landlord")];
  if (pp.length) fail("BAD_PAYEE", pp.join("; "));
  // one release secret per escrow: a reused condition would let one secret open two deposits
  for (const o of await allObjects(client, t.tenant)) if (o.LedgerEntryType === "Escrow" && String(o.Condition).toUpperCase() === t.condition)
    fail("CONDITION_REUSED", "this release secret already guards another escrow: make a new lease with newLease()");
  const id = "create:" + t.leaseId;
  await claimOnce(processed, id);
  let r;
  try {
    r = await submit(client, tenantWallet, {
      TransactionType: "EscrowCreate", Account: t.tenant, Destination: t.settlementAccount, Amount: t.amountDrops,
      Condition: t.condition, FinishAfter: t.finishAfter, CancelAfter: t.cancelAfter, Memos: memo({ t: "deposit", v: 1, l: t.leaseId }) });
  } catch (err) { if (err.code === "TX_FAILED" || err.code === "REJECTED") await processed?.delete?.(id); throw err; }
  log?.("deposit.locked", { lease: t.leaseId, hash: r.hash, drops: t.amountDrops, finishAfter: t.finishAfter, cancelAfter: t.cancelAfter });
  return { owner: t.tenant, sequence: r.sequence, hash: r.hash };
}

/** The deposit escrow as it stands on the latest validated ledger, or null if it's gone (settled or refunded). */
export async function readDeposit(client, { owner, sequence }) {
  checkAddress(owner, "deposit owner"); if (!Number.isSafeInteger(sequence) || sequence < 1) fail("BAD_INPUT", "deposit sequence must be a positive whole number");
  try { const r = await client.request({ command: "ledger_entry", escrow: { owner, seq: sequence }, ledger_index: "validated" }); return r.result.node; }
  catch (e) { if (e?.data?.error === "entryNotFound" || /entryNotFound/.test(String(e.message))) return null; throw e; }
}

/** Everything wrong with a deposit compared with the agreed terms (empty list = it matches). The landlord runs this before handing over keys. */
export async function depositProblems(client, ref, terms, { arbiterConfirmationHash = null, checkArbiter = true } = {}) {
  const t = checkTerms(terms), p = [];
  const e = await readDeposit(client, ref);
  if (!e) return ["no open deposit escrow at that reference"];
  if (e.Account !== t.tenant || ref.owner !== t.tenant) p.push("the deposit isn't from the tenant's account");
  if (e.Destination !== t.settlementAccount) p.push("the deposit doesn't go to the settlement account");
  if (typeof e.Amount !== "string") p.push("the deposit isn't plain XRP");
  else if (e.Amount !== t.amountDrops) p.push(`the deposit is ${e.Amount} drops, not the agreed ${t.amountDrops}`);
  if (String(e.Condition || "").toUpperCase() !== t.condition) p.push("the deposit isn't locked with the agreed condition");
  if (e.FinishAfter !== t.finishAfter) p.push("the settle-from time isn't the agreed one");
  if (e.CancelAfter !== t.cancelAfter) p.push("the refund deadline isn't the agreed one");
  if (typeof ref.hash !== "string" || !/^[0-9A-Fa-f]{64}$/.test(ref.hash)) p.push("give the deposit's transaction hash so it can be tied to this lease");
  else {
    let tx;
    try { tx = await client.request({ command: "tx", transaction: ref.hash }); } catch (_) {}
    const j = tx?.result?.tx_json || tx?.result, m = j && readMemo(j);
    if (!j || tx.result.validated !== true || j.TransactionType !== "EscrowCreate" || j.Account !== ref.owner || (j.Sequence || j.TicketSequence) !== ref.sequence)
      p.push("the transaction hash isn't this deposit's validated EscrowCreate");
    else if (!m || m.t !== "deposit" || m.l !== t.leaseId) p.push("the deposit isn't marked with this lease ID");
  }
  p.push(...await settlementAccountProblems(client, t.settlementAccount, t));
  if (checkArbiter && t.arbiter && !(await arbiterConfirmed(client, t, { hash: arbiterConfirmationHash }))) p.push("the arbiter hasn't confirmed on-ledger that they hold the right release secret (confirmReleaseSecret)");
  return p;
}
/** The landlord's check before handing over the keys: the deposit matches the terms, the settlement account is
    safe, and (with an arbiter) the arbiter confirmed holding the right release secret. Returns { warnings }: terms that
    are allowed but worth a second look. Pass arbiterConfirmationHash (the arbiter shares it) to check that by hash. */
export async function verifyDeposit(client, ref, terms, { arbiterConfirmationHash = null } = {}) {
  const p = await depositProblems(client, ref, terms, { arbiterConfirmationHash });
  if (p.length) fail("DEPOSIT_MISMATCH", "the deposit doesn't match the terms: " + p.join("; "), { problems: p });
  return { warnings: termsWarnings(terms) };
}
/** What a settlement relies on: the deposit on the ledger matches the terms and the settlement account is safe. The
    arbiter's confirmation is a check before move-in, not a condition of settling: at settle time the release secret
    itself is checked. So a late or hidden confirmation can never block a settlement. */
async function depositOnLedgerOrFail(client, ref, t) {
  const p = await depositProblems(client, ref, t, { checkArbiter: false });
  if (p.length) fail("DEPOSIT_MISMATCH", "the deposit doesn't match the terms: " + p.join("; "), { problems: p });
}
/** Allowed, but worth a second look before agreeing. */
export function termsWarnings(terms) {
  const t = checkTerms(terms), w = [];
  if (t.cancelAfter - t.finishAfter < DAY) w.push("there is less than a day between the lease end and the automatic refund: little time to agree a settlement");
  if (!t.arbiter) w.push("there is no arbiter: if tenant and landlord don't agree, the deposit goes back to the tenant after the grace period");
  return w;
}

/** Where the deposit stands, by ledger time. */
export async function depositStatus(client, ref) {
  const [e, now] = [await readDeposit(client, ref), await ledgerNow(client)];
  if (!e) return { state: "closed", now: now.closeTime };
  const state = now.closeTime <= e.FinishAfter ? "held" : now.closeTime <= e.CancelAfter ? "settle-window" : "refundable";
  return { state, now: now.closeTime, finishAfter: e.FinishAfter, cancelAfter: e.CancelAfter, amountDrops: e.Amount };
}

/* ---------- settlement: propose, check, sign, combine, settle ---------- */
const KINDS = ["deposit", "held"];
const MAX_HISTORY_PAGES = 5000;
/** Was this deposit finished (not cancelled) into the settlement account, by a validated, successful EscrowFinish?
    Looks in the deposit owner's history, where every finish or cancel of their escrow appears. */
async function depositFinishedInto(client, ref, t, finishHash = null) {
  const isFinish = (tx, meta, validated) => validated === true && tx?.TransactionType === "EscrowFinish" && tx.Owner === ref.owner && tx.OfferSequence === ref.sequence
    && meta?.TransactionResult === "tesSUCCESS" && xrpChange(meta, t.settlementAccount) === BigInt(t.amountDrops);
  if (finishHash != null) {
    // checked by its hash: a long (or flooded) account history can't hide it
    checkHex(finishHash, 32, "finish transaction hash");
    let r; try { r = await client.request({ command: "tx", transaction: finishHash }); } catch (_) { return false; }
    return isFinish(r.result.tx_json || r.result, r.result.meta, r.result.validated) && ledgerOf(r.result);
  }
  let marker;
  for (let page = 0; page < MAX_PAGES; page++) {
    const r = await client.request({ command: "account_tx", account: ref.owner, ledger_index_min: -1, ledger_index_max: -1, limit: 200, marker });
    for (const e of r.result.transactions || []) {
      if (isFinish(e.tx_json || e.tx, e.meta, e.validated)) return ledgerOf(e);
    }
    marker = r.result.marker; if (!marker) break;
  }
  return false;
}
/** The validated ledger a transaction record is in (fails closed if the server doesn't say). */
function ledgerOf(rec) {
  const i = rec.ledger_index ?? rec.tx_json?.ledger_index ?? rec.tx?.ledger_index;
  if (!Number.isSafeInteger(i) || i < 1) fail("BAD_SERVER", "the server didn't say which ledger the deposit's release is in");
  return { ledger: i };
}
/** How much of THIS lease's deposit is still in the settlement account.
    Outside review (Dec 24-25): a "held" release was only capped at the lease's original amount and at the account's
    whole balance. So after a lease was paid out in full, a held proposal written against it could pay again: out of
    the fee float, or, where two leases shared one settlement account, out of the OTHER lease's deposit.
    Now every drop the settlement account has sent since this lease's deposit arrived is counted against the lease
    (fees aside), and a release can't exceed what is left. Payouts of the proposal being checked (sequence
    `ownFrom` and up) aren't counted against itself, so a payout run that was cut short can still be finished.
    One settlement account shared by several leases is NOT supported: each lease's count then includes the others'
    payouts, which can only refuse an honest release, never overpay one. */
async function leaseRemaining(client, t, finish, ownFrom, historyPages = MAX_PAGES) {
  if (!Number.isSafeInteger(historyPages) || historyPages < 1 || historyPages > MAX_HISTORY_PAGES) fail("BAD_INPUT", `historyPages must be 1 to ${MAX_HISTORY_PAGES}`);
  let spent = 0n, marker;
  for (let page = 0; ; page++) {
    // Anyone can lengthen this history by sending the account dust. That can't hide a payout (the read fails closed),
    // and the reader can always read further than a flooder cares to pay for: pass a bigger historyPages.
    if (page >= historyPages) fail("TOO_MUCH_HISTORY", `the settlement account's history since the deposit arrived is longer than ${historyPages} pages (it may have been flooded): pass a bigger historyPages`);
    const r = await client.request({ command: "account_tx", account: t.settlementAccount, ledger_index_min: finish.ledger, ledger_index_max: -1, forward: true, limit: 200, marker });
    if (!Array.isArray(r.result.transactions)) fail("BAD_SERVER", "the settlement account's history is missing or malformed");
    for (const e of r.result.transactions) {
      const tx = e.tx_json || e.tx;
      if (!tx || e.validated !== true) fail("BAD_SERVER", "the settlement account's history holds an unvalidated or malformed entry");
      if (tx.Account !== t.settlementAccount) continue;                       // money coming in doesn't count
      if (Number.isSafeInteger(ownFrom) && Number.isSafeInteger(tx.Sequence) && tx.Sequence >= ownFrom) continue;
      const out = -xrpChange(e.meta, t.settlementAccount) - BigInt(tx.Fee ?? 0);
      if (out > 0n) spent += out;
    }
    marker = r.result.marker; if (!marker) break;
  }
  const left = BigInt(t.amountDrops) - spent;
  return left > 0n ? left : 0n;
}
/** A "held" release only makes sense once the deposit has left escrow, and only for money really in the settlement account. */
async function heldProblemsOrFail(client, ref, t, needDrops, finishHash = null, { payDrops = needDrops, ownFrom = null, historyPages } = {}) {
  await requireSettlementAccount(client, t.settlementAccount, t);
  if (await readDeposit(client, ref)) fail("NOT_FINISHED", "the deposit is still in escrow: propose a normal settlement");
  const finish = await depositFinishedInto(client, ref, t, finishHash);
  if (!finish) fail("NOT_FINISHED", "the deposit was never released into the settlement account (it was refunded, or not found: pass the finish transaction's hash)");
  const { base, inc } = await reserves(client), s = await accountInfo(client, t.settlementAccount);
  if (BigInt(s.result.account_data.Balance) < base + inc + needDrops) fail("NOT_FUNDED", "the settlement account doesn't hold that much");
  const left = await leaseRemaining(client, t, finish, ownFrom, historyPages);
  if (payDrops > left) fail("NOT_FUNDED", `only ${left} drops of this lease's deposit are still in the settlement account: a release can't pay more than that`);
}

const coreKeys = ["v", "kind", "leaseId", "owner", "sequence", "depositHash", "amountDrops", "settlementAccount", "toTenantDrops", "toLandlordDrops", "reasonHash", "startSequence", "lastLedgerSequence", "fee", "nonce"];
function proposalIdOf(core) { return bytesToHex(sha256(utf8ToBytes(JSON.stringify(coreKeys.map(k => core[k]))))).toUpperCase(); }
/** Rebuild the payout transactions from the proposal's core fields alone. Every signer does this, so nobody signs a transaction they didn't check. */
function buildPayouts(core, t) {
  const pays = [[t.tenant, core.toTenantDrops], [t.landlord, core.toLandlordDrops]].filter(([, a]) => a !== "0");
  return pays.map(([Destination, Amount], i) => ({
    TransactionType: "Payment", Account: core.settlementAccount, Destination, Amount, Flags: 0,
    Fee: core.fee, Sequence: core.startSequence + i, LastLedgerSequence: core.lastLedgerSequence, SigningPubKey: "",
    Memos: memo({ t: "settle", v: 1, l: core.leaseId, p: core.proposalId }),
  }));
}
function normalizeCore(p, t) {
  if (!p || typeof p !== "object") fail("BAD_PROPOSAL", "proposal is missing");
  if (JSON.stringify(p).length > MAX_PROPOSAL_BYTES) fail("BAD_PROPOSAL", "proposal is too large");
  const c = {
    v: p.v === 1 ? 1 : fail("BAD_PROPOSAL", "unknown proposal version"),
    kind: KINDS.includes(p.kind) ? p.kind : fail("BAD_PROPOSAL", `kind must be one of ${KINDS.join(", ")}`),
    leaseId: checkHex(p.leaseId, 32, "lease ID"), owner: checkAddress(p.owner, "deposit owner"),
    sequence: Number.isSafeInteger(p.sequence) && p.sequence > 0 ? p.sequence : fail("BAD_PROPOSAL", "bad deposit sequence"),
    depositHash: checkHex(p.depositHash, 32, "deposit hash"),
    amountDrops: checkDrops(p.amountDrops, "deposit"), settlementAccount: checkAddress(p.settlementAccount, "settlement account"),
    toTenantDrops: checkDrops(p.toTenantDrops, "amount to tenant", { min: 0n }), toLandlordDrops: checkDrops(p.toLandlordDrops, "amount to landlord", { min: 0n }),
    reasonHash: p.reasonHash == null ? null : checkHex(p.reasonHash, 32, "reason hash"),
    startSequence: Number.isSafeInteger(p.startSequence) && p.startSequence > 0 ? p.startSequence : fail("BAD_PROPOSAL", "bad start sequence"),
    lastLedgerSequence: Number.isSafeInteger(p.lastLedgerSequence) && p.lastLedgerSequence > 0 ? p.lastLedgerSequence : fail("BAD_PROPOSAL", "bad expiry ledger"),
    fee: checkDrops(p.fee, "fee", { min: 1n, max: 10000n }),
    nonce: checkHex(p.nonce, 16, "nonce"),
  };
  if (c.leaseId !== t.leaseId) fail("BAD_PROPOSAL", "the proposal is for another lease");
  if (c.owner !== t.tenant) fail("BAD_PROPOSAL", "the proposal names another deposit owner");
  if (c.settlementAccount !== t.settlementAccount) fail("BAD_PROPOSAL", "the proposal pays from another account");
  if (c.amountDrops !== t.amountDrops) fail("BAD_PROPOSAL", "the proposal's deposit amount isn't the agreed one");
  const total = BigInt(c.toTenantDrops) + BigInt(c.toLandlordDrops);
  if (c.kind === "deposit" && total !== BigInt(c.amountDrops)) fail("BAD_PROPOSAL", "the split doesn't add up to exactly the deposit");
  if (c.kind === "held" && (total < 1n || total > BigInt(c.amountDrops))) fail("BAD_PROPOSAL", "a release of held money must be more than 0 and at most the deposit");
  c.proposalId = proposalIdOf(c);
  if (p.proposalId !== undefined && p.proposalId !== c.proposalId) fail("BAD_PROPOSAL", "the proposal ID doesn't match its contents");
  const txs = buildPayouts(c, t);
  if (p.txs !== undefined && (!Array.isArray(p.txs) || p.txs.length !== txs.length || p.txs.some((x, i) => { try { return xrpl.encode(x) !== xrpl.encode(txs[i]); } catch (_) { return true; } })))
    fail("BAD_PROPOSAL", "the proposal's transactions aren't the ones its terms produce");
  return { ...c, txs };
}

/** Two kinds of proposal:
    - "deposit" (the normal one): split the escrowed deposit; amounts add up to exactly the deposit. Paid with settle().
    - "held": the deposit already left escrow into the settlement account but wasn't fully paid out (a payee refused
      incoming payments, or the payouts expired after the finish). Pays what is still there; paid with payHeld().
    Amounts are whole drops. windowLedgers: how long signers have (default ~2 hours). */
export async function proposeSettlement(client, { ref, terms, toTenantDrops, toLandlordDrops, reasonHash = null, windowLedgers = 1800, kind = "deposit", finishHash = null, historyPages }) {
  const t = checkTerms(terms);
  if (!Number.isSafeInteger(windowLedgers) || windowLedgers < 100 || windowLedgers > MAX_LEDGER_WINDOW) fail("BAD_INPUT", `windowLedgers must be 100 to ${MAX_LEDGER_WINDOW}`);
  if (!KINDS.includes(kind)) fail("BAD_INPUT", `kind must be one of ${KINDS.join(", ")}`);
  checkAddress(ref?.owner, "deposit owner"); checkHex(ref?.hash, 32, "deposit hash");
  if (kind === "deposit") await depositOnLedgerOrFail(client, ref, t);
  else {
    const pay = BigInt(checkDrops(toTenantDrops, "amount to tenant", { min: 0n })) + BigInt(checkDrops(toLandlordDrops, "amount to landlord", { min: 0n }));
    if (pay < 1n || pay > BigInt(t.amountDrops)) fail("BAD_PROPOSAL", "a release of held money must be more than 0 and at most the deposit");
    await heldProblemsOrFail(client, { owner: ref.owner, sequence: ref.sequence }, t, 0n, finishHash, { payDrops: pay, historyPages });
  }
  const [info, now, { baseFee }] = [await accountInfo(client, t.settlementAccount), await ledgerNow(client), await reserves(client)];
  const core = { v: 1, kind, leaseId: t.leaseId, owner: ref.owner, sequence: ref.sequence, depositHash: ref.hash.toUpperCase(), amountDrops: t.amountDrops,
    settlementAccount: t.settlementAccount, toTenantDrops: checkDrops(toTenantDrops, "amount to tenant", { min: 0n }),
    toLandlordDrops: checkDrops(toLandlordDrops, "amount to landlord", { min: 0n }), reasonHash,
    startSequence: info.result.account_data.Sequence, lastLedgerSequence: now.index + windowLedgers,
    fee: (baseFee * 4n).toString(),   // multi-signed: base fee x (1 + signers); room for all 3 to sign
    nonce: bytesToHex(randomBytes(16)).toUpperCase() };
  const c = normalizeCore(core, t);
  const { txs, ...rest } = c;
  return { ...rest, txs };
}

/** Everything a signer (or the submitter) checks before signing: the proposal rebuilds exactly, matches the terms and
    the ledger, and can still be applied. Returns the normalized proposal. */
export async function checkProposal(client, proposal, terms, { finishHash = null, historyPages } = {}) {
  const t = checkTerms(terms), c = normalizeCore(proposal, t);
  const ref = { owner: c.owner, sequence: c.sequence, hash: c.depositHash };
  if (c.kind === "deposit") await depositOnLedgerOrFail(client, ref, t);
  else await heldProblemsOrFail(client, ref, t, BigInt(c.toTenantDrops) + BigInt(c.toLandlordDrops) + BigInt(c.fee) * BigInt(c.txs.length), finishHash,
    { payDrops: BigInt(c.toTenantDrops) + BigInt(c.toLandlordDrops), ownFrom: c.startSequence, historyPages });
  const [info, now, { baseFee }] = [await accountInfo(client, t.settlementAccount), await ledgerNow(client), await reserves(client)];
  if (info.result.account_data.Sequence !== c.startSequence) fail("STALE_PROPOSAL", "the settlement account has moved on since this proposal was made: make a new one");
  if (c.lastLedgerSequence < now.index + 20) fail("STALE_PROPOSAL", "this proposal is about to expire: make a new one");
  if (c.lastLedgerSequence > now.index + MAX_LEDGER_WINDOW) fail("BAD_PROPOSAL", "this proposal's expiry is too far ahead");
  if (BigInt(c.fee) < baseFee * 3n) fail("BAD_PROPOSAL", "the fee is too low for a 2-signature transaction");
  return c;
}

/** Sign a proposal (any signer-list member). Re-checks everything on the ledger first. */
export async function signSettlement(client, proposal, wallet, terms, { finishHash = null, historyPages } = {}) {
  await requireTestNetwork(client);
  const t = checkTerms(terms), c = await checkProposal(client, proposal, t, { finishHash, historyPages });
  if (!signersOf(t).includes(wallet.address)) fail("WRONG_SIGNER", "this account isn't on the settlement account's signer list");
  return { proposalId: c.proposalId, signer: wallet.address, blobs: c.txs.map(tx => wallet.sign(tx, true).tx_blob) };
}

/** Put signatures together (offline). Each blob must be exactly the proposal's transaction, signed by a different
    signer-list member with a valid signature; at least 2 distinct members. */
export function combineSignatures(checkedProposal, signatureSets, terms) {
  const t = checkTerms(terms), c = normalizeCore(checkedProposal, t), members = signersOf(t);
  if (!Array.isArray(signatureSets) || signatureSets.length < 2 || signatureSets.length > 3) fail("BAD_SIGNATURES", "need signatures from 2 (or 3) signers");
  const seen = new Set();
  for (const s of signatureSets) {
    if (!s || s.proposalId !== c.proposalId) fail("BAD_SIGNATURES", "a signature is for a different proposal");
    checkAddress(s.signer, "signer");
    if (!members.includes(s.signer)) fail("BAD_SIGNATURES", "a signer isn't on the signer list");
    if (seen.has(s.signer)) fail("BAD_SIGNATURES", "the same signer is counted twice");
    seen.add(s.signer);
    if (!Array.isArray(s.blobs) || s.blobs.length !== c.txs.length) fail("BAD_SIGNATURES", "a signature set has the wrong number of transactions");
    s.blobs.forEach((b, i) => {
      if (typeof b !== "string" || b.length > 4000 || !/^[0-9A-Fa-f]+$/.test(b)) fail("BAD_SIGNATURES", "a signed transaction is malformed");
      const d = xrpl.decode(b), { Signers, ...bare } = d;
      if (!Array.isArray(Signers) || Signers.length !== 1) fail("BAD_SIGNATURES", "each signed transaction must carry exactly one signature");
      if (xrpl.encode(bare) !== xrpl.encode(c.txs[i])) fail("BAD_SIGNATURES", "a signed transaction isn't the proposed one");
      const sg = Signers[0].Signer;
      if (sg.Account !== s.signer) fail("BAD_SIGNATURES", "a signature is from a different account than claimed");
      let ok = false; try { ok = xrpl.verifyKeypairSignature(xrpl.encodeForMultiSigning(c.txs[i], sg.Account), sg.TxnSignature, sg.SigningPubKey); } catch (_) {}
      if (!ok) fail("BAD_SIGNATURES", "a signature doesn't verify");
    });
  }
  return { proposalId: c.proposalId, signers: [...seen], keys: signatureSets.map(s => ({ account: s.signer, key: xrpl.decode(s.blobs[0]).Signers[0].Signer.SigningPubKey })),
    blobs: c.txs.map((_, i) => xrpl.multisign(signatureSets.map(s => s.blobs[i]))) };
}
/** Is this signing key really allowed to sign for this account right now (master key not disabled, or its regular key)? */
async function keyAllowed(client, account, publicKey) {
  const derived = xrpl.deriveAddress(publicKey), info = await accountInfo(client, account);
  if (!info) return derived === account;
  const d = info.result.account_data;
  return derived === account ? !(d.Flags & LSF_DISABLE_MASTER) : d.RegularKey === derived;
}

/** Settle: check everything, reveal the release secret to finish the escrow into the settlement account, then
    submit the fully signed payouts. Run by whoever holds the release secret (the tenant or the arbiter). */
export async function settle(client, submitter, { proposal, signatures, releaseSecret, terms }, { processed, log } = {}) {
  await requireTestNetwork(client);
  const t = checkTerms(terms), id = "settle:" + t.leaseId;
  // claim the lease first, so two settle calls racing each other can't both get through the checks
  await claimOnce(processed, id);
  let fin;
  try {
    const c = await checkProposal(client, proposal, t);
    if (c.kind !== "deposit") fail("BAD_PROPOSAL", "this proposal releases held money: use payHeld()");
    const combined = combineSignatures(c, signatures, t);
    for (const k of combined.keys) if (!await keyAllowed(client, k.account, k.key)) fail("BAD_SIGNATURES", `${k.account} signed with a key that can't sign for it`);
    if (!releaseSecretMatches(releaseSecret, t.condition)) fail("BAD_SECRET", "the release secret doesn't open this deposit");
    const [e, now] = [await readDeposit(client, { owner: c.owner, sequence: c.sequence }), await ledgerNow(client)];
    if (now.closeTime <= e.FinishAfter) fail("TOO_EARLY", "the lease hasn't ended yet (by ledger time)");
    if (now.closeTime >= e.CancelAfter - SETTLE_MARGIN) fail("TOO_LATE", "the grace period is over: the deposit can only be refunded to the tenant now");
    const { base, inc } = await reserves(client), s = await accountInfo(client, t.settlementAccount);
    if (BigInt(s.result.account_data.Balance) < base + inc + BigInt(c.fee) * BigInt(c.txs.length)) fail("LOW_BALANCE", "the settlement account can't cover its own fees");
    // A payee who blocks incoming payments (deposit authorization, destination tags) doesn't stop the settlement:
    // the other share is still paid, and the blocked share waits in the settlement account for 2 signers.
    const warnings = [...await payeeProblems(client, t.tenant, "tenant"), ...await payeeProblems(client, t.landlord, "landlord")];
    fin = await submit(client, submitter, { TransactionType: "EscrowFinish", Account: submitter.address, Owner: c.owner, OfferSequence: c.sequence, Condition: t.condition, Fulfillment: releaseSecret.toUpperCase() });
    if (xrpChange(fin.meta, t.settlementAccount) !== BigInt(c.amountDrops)) fail("SHORT_DELIVERY", "the settlement account didn't receive the full deposit");
    log?.("deposit.finished", { lease: c.leaseId, hash: fin.hash });
    const payouts = await submitPayouts(client, { proposal: c, combined, terms: t, finishHash: fin.hash }, { log });
    return { finishHash: fin.hash, payouts, warnings };
  } catch (err) {
    // nothing reached the ledger (or it was definitely refused): free the claim so a corrected attempt can run
    // the finish definitely didn't happen (refused before sending, or by the ledger): free the claim for a retry.
    // Only an unknown outcome keeps it, because the finish may have gone through.
    if (!fin && err?.code !== "UNKNOWN_OUTCOME") await processed?.delete?.(id);
    if (fin && err && typeof err === "object") err.finishHash = fin.hash;   // keep it to finish the payouts later
    throw err;
  }
}

/** Payee refusals that leave a share waiting in the settlement account instead of failing the whole settlement. */
const PAYEE_REFUSED = ["tecDST_TAG_NEEDED", "tecNO_PERMISSION", "tecNO_DST", "tecNO_DST_INSUF_XRP"];
/** Submit the fully signed payouts. Also usable on its own to finish a settlement whose EscrowFinish went through
    but whose payouts didn't (for example after a dropped connection). Refuses unless the deposit is already in the
    settlement account, so signed payouts can never be paid out of anything else. */
export async function submitPayouts(client, { proposal, combined, terms, finishHash = null, historyPages }, { log } = {}) {
  const t = checkTerms(terms), c = normalizeCore(proposal, t);
  if (await readDeposit(client, { owner: c.owner, sequence: c.sequence })) fail("NOT_FINISHED", "the deposit is still in escrow: use settle()");
  const finish = await depositFinishedInto(client, { owner: c.owner, sequence: c.sequence }, t, finishHash);
  if (!finish) fail("NOT_FINISHED", "the deposit was never released into the settlement account (it was refunded): these payouts can't be used");
  if (!combined || combined.proposalId !== c.proposalId || !Array.isArray(combined.blobs) || combined.blobs.length !== c.txs.length) fail("BAD_SIGNATURES", "these signatures are for a different proposal");
  // Payouts already applied (their sequence is used up) are skipped, so a payout run cut short can be finished safely.
  const { base, inc } = await reserves(client), s = await accountInfo(client, t.settlementAccount);
  const seq = s.result.account_data.Sequence, todo = c.txs.map((tx, i) => [tx, combined.blobs[i]]).filter(([tx]) => tx.Sequence >= seq);
  if (!todo.length) fail("DUPLICATE", "these payouts were already submitted");
  if (todo[0][0].Sequence !== seq) fail("STALE_PROPOSAL", "the settlement account has moved on since this proposal was made");
  const need = base + inc + todo.reduce((n, [tx]) => n + BigInt(tx.Amount) + BigInt(tx.Fee), 0n);
  if (BigInt(s.result.account_data.Balance) < need) fail("NOT_FUNDED", "the settlement account doesn't hold the money to pay these out (it was refunded, or already paid out)");
  // ...and they are paid only out of what is left of THIS lease's deposit (see leaseRemaining): never the fee float,
  // never another lease's money.
  const left = await leaseRemaining(client, t, finish, c.startSequence, historyPages), total = c.txs.reduce((n, tx) => n + BigInt(tx.Amount), 0n);
  if (total > left) fail("NOT_FUNDED", `only ${left} drops of this lease's deposit are still in the settlement account: these payouts would pay out more`);
  const out = [];
  for (const [tx, blob] of todo) {
    const d = xrpl.decode(blob), { Signers, ...bare } = d;
    if (xrpl.encode(bare) !== xrpl.encode(tx)) fail("BAD_SIGNATURES", "a payout isn't part of the proposal");
    let r;
    try { r = await submitBlob(client, blob); }
    catch (e) {
      if (e.code === "TX_FAILED" && PAYEE_REFUSED.includes(e.result)) {
        log?.("payout.held", { to: d.Destination, drops: d.Amount, result: e.result });
        out.push({ to: d.Destination, amountDrops: d.Amount, held: true, result: e.result, hash: e.hash }); continue;
      }
      throw e;
    }
    if (String(r.meta.delivered_amount) !== d.Amount) fail("SHORT_DELIVERY", `payout ${r.hash} delivered ${r.meta.delivered_amount} instead of ${d.Amount}`);
    log?.("payout.sent", { to: d.Destination, drops: d.Amount, hash: r.hash });
    out.push({ to: d.Destination, amountDrops: d.Amount, hash: r.hash });
  }
  return out;
}

/** Pay out a "held" proposal (money already in the settlement account), signed by 2 signers. Anyone can submit it. */
export async function payHeld(client, submitter, { proposal, signatures, terms, finishHash = null, historyPages }, { processed, log } = {}) {
  await requireTestNetwork(client);
  const t = checkTerms(terms), c = await checkProposal(client, proposal, t, { finishHash, historyPages });
  if (c.kind !== "held") fail("BAD_PROPOSAL", "this proposal splits the escrowed deposit: use settle()");
  const combined = combineSignatures(c, signatures, t);
  for (const k of combined.keys) if (!await keyAllowed(client, k.account, k.key)) fail("BAD_SIGNATURES", `${k.account} signed with a key that can't sign for it`);
  const id = "held:" + c.proposalId;
  await claimOnce(processed, id);
  try { return { payouts: await submitPayouts(client, { proposal: c, combined, terms: t, finishHash, historyPages }, { log }) }; }
  catch (err) { if (err.code !== "UNKNOWN_OUTCOME") await processed?.delete?.(id); throw err; }
}

/** The default: after the grace period, anyone can return the full deposit to the tenant. Safe to call twice. */
export async function refund(client, anyWallet, ref, { log } = {}) {
  await requireTestNetwork(client);
  const e = await readDeposit(client, ref);
  // gone already: it was either settled or refunded. Don't claim which: callers look at its history.
  if (!e) return { alreadyClosed: true, refundedDrops: null };
  const now = await ledgerNow(client);
  if (now.closeTime <= e.CancelAfter) fail("TOO_EARLY", "the grace period isn't over yet (by ledger time)", { cancelAfter: e.CancelAfter, now: now.closeTime });
  const r = await submit(client, anyWallet, { TransactionType: "EscrowCancel", Account: anyWallet.address, Owner: ref.owner, OfferSequence: ref.sequence });
  const expected = BigInt(e.Amount) - (anyWallet.address === ref.owner ? BigInt(r.tx_json?.Fee ?? 0) : 0n);
  if (xrpChange(r.meta, ref.owner) !== expected) fail("SHORT_DELIVERY", "the tenant didn't get the full deposit back");
  log?.("deposit.refunded", { owner: ref.owner, hash: r.hash, drops: e.Amount });
  return { hash: r.hash, refundedDrops: e.Amount };
}
