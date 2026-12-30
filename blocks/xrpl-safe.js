// SPDX-License-Identifier: Apache-2.0
// XRPL Rental Deposit Escrow: shared safety helpers (input checks, validated-only submits, ledger time, redacted logs).
// Needs: npm install xrpl@5.4.0 @noble/hashes@2.5.0. Node 22+.
/* Everything that talks to the ledger goes through here, so the same rules hold everywhere:
   - inputs are checked before anything is signed (addresses with checksums, amounts as integer drops, hex lengths);
   - every transaction carries LastLedgerSequence and a fee cap, and counts only once it's in a VALIDATED ledger;
   - "now" is the close time of the latest validated ledger, never the computer's clock;
   - anything that could be a secret is kept out of logs. */
import * as xrpl from "xrpl";
import { timingSafeEqual } from "node:crypto";

export const RIPPLE_EPOCH = 946684800;
/** Most a single transaction may pay in fees (0.2 XRP). Normal fees are around 0.00001 XRP. */
export const MAX_FEE_DROPS = 200000n;
/** Largest deposit accepted, in drops (100 million XRP). Anything bigger is almost certainly a typo. */
export const MAX_DEPOSIT_DROPS = 100_000_000_000_000n;
/** How far ahead LastLedgerSequence may be set (about 1 day of ledgers). */
export const MAX_LEDGER_WINDOW = 25000;
/** Most pages read from any paged ledger request, so a huge history can't stall the caller. */
export const MAX_PAGES = 50;

export class RdeError extends Error {
  constructor(code, message, extra = {}) { super(message); this.code = code; Object.assign(this, extra); }
}
export const fail = (code, message, extra) => { throw new RdeError(code, message, extra); };

/* ---------- input checks ---------- */
/** A classic r-address with a valid checksum. X-addresses are refused (they hide a destination tag). */
export function checkAddress(a, what = "address") {
  if (typeof a !== "string" || a.length < 25 || a.length > 35 || !xrpl.isValidClassicAddress(a)) fail("BAD_INPUT", `${what} is not a valid XRPL classic address`);
  return a;
}
/** Whole drops as a decimal string (or a BigInt). JS numbers, floats, signs, exponents and leading zeros are refused:
    a number can silently lose precision, so amounts never travel as numbers. */
export function checkDrops(v, what = "amount", { min = 1n, max = MAX_DEPOSIT_DROPS } = {}) {
  let s;
  if (typeof v === "string") s = v;
  else if (typeof v === "bigint") s = v.toString();
  else fail("BAD_INPUT", `${what} must be whole drops as a string`);
  if (!/^(0|[1-9][0-9]{0,17})$/.test(s)) fail("BAD_INPUT", `${what} must be whole drops (digits only, no decimals)`);
  const n = BigInt(s);
  if (n < min || n > max) fail("BAD_INPUT", `${what} must be between ${min} and ${max} drops`);
  return s;
}
export function checkHex(h, bytes, what = "value") {
  if (typeof h !== "string" || h.length !== bytes * 2 || !/^[0-9A-Fa-f]+$/.test(h)) fail("BAD_INPUT", `${what} must be ${bytes} bytes of hex`);
  return h.toUpperCase();
}
export function checkInt(v, what, min, max) {
  if (!Number.isSafeInteger(v) || v < min || v > max) fail("BAD_INPUT", `${what} must be a whole number from ${min} to ${max}`);
  return v;
}
/** Seconds since 1970 or an ISO date, turned into ripple time (seconds since 2000). */
export function toRippleTime(t, what = "time") {
  let unix;
  if (typeof t === "number" && Number.isSafeInteger(t)) unix = t;
  else if (typeof t === "string" && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d{1,3})?)?(Z|[+-]\d{2}:\d{2})$/.test(t)) {
    // outside review (Dec 24-25): Date.parse quietly moves a day that doesn't exist (Feb 31 becomes Mar 3), so a date
    // could land three days later than written with no error. The date must be a real one.
    const [y, m, d] = t.slice(0, 10).split("-").map(Number), real = new Date(Date.UTC(y, m - 1, d));
    if (real.getUTCFullYear() !== y || real.getUTCMonth() !== m - 1 || real.getUTCDate() !== d || Number(t.slice(11, 13)) > 23 || Number(t.slice(14, 16)) > 59) fail("BAD_INPUT", `${what} isn't a real date and time`);
    unix = Math.floor(Date.parse(t) / 1000);
  }
  else fail("BAD_INPUT", `${what} must be unix seconds or an ISO date with a time zone`);
  if (!Number.isSafeInteger(unix) || unix <= RIPPLE_EPOCH || unix > RIPPLE_EPOCH + 4_000_000_000) fail("BAD_INPUT", `${what} is out of range`);
  return unix - RIPPLE_EPOCH;
}
/** Equal-length byte or hex comparison that takes the same time wherever the first difference is. */
export function sameSecret(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || !a.length) return false;   // nothing is never "the same secret"
  const A = Buffer.from(a.toUpperCase()), B = Buffer.from(b.toUpperCase());
  return A.length === B.length && timingSafeEqual(A, B);
}

/* ---------- network and time ---------- */
/** Testnet (network id 1) and Devnet (2) only. Mainnet is refused on purpose until this has had an outside audit. */
export async function requireTestNetwork(client) {
  const r = await client.request({ command: "server_info" });
  const id = r.result.info.network_id;
  if (id !== 1 && id !== 2) fail("WRONG_NETWORK", "this add-on only runs on XRPL Testnet or Devnet for now");
  return id;
}
/** The latest validated ledger: its index and close time (ripple seconds). This is the only clock used. */
export async function ledgerNow(client) {
  const r = await client.request({ command: "ledger", ledger_index: "validated" });
  const l = r.result.ledger;
  if (r.result.validated !== true || !l) fail("NOT_VALIDATED", "server did not return a validated ledger");
  const closeTime = Number(l.close_time), index = Number(l.ledger_index ?? r.result.ledger_index);
  if (!Number.isSafeInteger(closeTime) || !Number.isSafeInteger(index)) fail("BAD_SERVER", "server returned a malformed ledger");
  return { closeTime, index };
}
export async function reserves(client) {
  const r = await client.request({ command: "server_info" });
  const v = r.result.info.validated_ledger;
  if (!v) fail("BAD_SERVER", "server has no validated ledger yet");
  return { base: BigInt(xrpl.xrpToDrops(String(v.reserve_base_xrp))), inc: BigInt(xrpl.xrpToDrops(String(v.reserve_inc_xrp))), baseFee: BigInt(xrpl.xrpToDrops(String(v.base_fee_xrp))) };
}

/* ---------- submitting ---------- */
// A transport error is not a final ledger result. Never submit again here.
async function afterError(client, hash, lastLedger, error) {
  async function lookup() {
    try {
      const { result } = await client.request({ command: "tx", transaction: hash });
      const returned = result?.hash ?? result?.tx_json?.hash;
      if (typeof returned !== "string" || returned.toUpperCase() !== hash.toUpperCase()) return null;
      if (result.validated === true && typeof result.meta?.TransactionResult === "string")
        return { result: { ...result, hash } };
    } catch (err) {
      if (err?.data?.error === "txnNotFound" && err.data.searched_all !== false) return "missing";
    }
    return null;
  }
  const first = await lookup();
  if (first?.result) return first;
  const code = error?.data?.engine_result ?? error?.result?.engine_result ??
    error?.message;
  const cause = typeof code === "string" && /^(?:tem|tef|tel)[A-Z_]{3,64}$/.test(code) ? code : undefined;
  // "malformed" (tem) is one server's word, and it could have passed the transaction on before saying it. So the answer
  // is waited for: once the last ledger it was allowed in has gone by, the ledger itself says (December 30)
  const refused = cause?.startsWith("tem") === true;
  const wait = () => typeof client.pause === "function" ? client.pause(3000) : new Promise(done => setTimeout(done, 3000));
  let expired = false;
  for (let turn = 0; ; turn++) {
    try {
      const { result } = await client.request({ command: "ledger", ledger_index: "validated" });
      const index = Number(result.ledger_index ?? result.ledger?.ledger_index);
      expired = result.validated === true && Number.isSafeInteger(index) &&
        Number.isSafeInteger(lastLedger) && lastLedger > 0 && index > lastLedger;
    } catch { /* Keep the outcome unknown. */ }
    if (expired || !refused || turn >= 60) break;
    await wait();
  }
  if (expired) {
    const late = await lookup();
    if (late?.result) return late;
    if (late === "missing") fail("REJECTED", "transaction expired without application", { hash, notApplied: true, ...(cause ? { cause } : {}) });
  }
  fail("UNKNOWN_OUTCOME", "look up the transaction before retrying", { hash, unknownOutcome: true, cause });
}

async function waitFor(client, blob, hash, lastLedger) {
  let res;
  try { res = await client.submitAndWait(blob); }
  catch (error) { res = await afterError(client, hash, lastLedger, error); }
  const meta = res?.result?.meta;
  if (res?.result?.validated !== true || typeof meta?.TransactionResult !== "string" ||
      (res.result.hash != null && res.result.hash !== hash))
    fail("UNKNOWN_OUTCOME", "no validated result for this transaction", { hash, unknownOutcome: true });
  if (meta.TransactionResult !== "tesSUCCESS")
    fail("TX_FAILED", "validated transaction failed", { hash, result: meta.TransactionResult });
  return res.result;
}
/** Fill in, check, sign and submit; resolves only with a validated tesSUCCESS. */
export async function submit(client, wallet, tx) {
  const prepared = await client.autofill(tx);
  if (!Number.isSafeInteger(prepared.LastLedgerSequence)) fail("NO_EXPIRY", "transaction has no LastLedgerSequence");
  if (!(BigInt(prepared.Fee) <= MAX_FEE_DROPS)) fail("FEE_TOO_HIGH", `fee ${prepared.Fee} drops is above the ${MAX_FEE_DROPS}-drop limit: the network is congested or the server is misbehaving`);
  const signed = wallet.sign(prepared);
  const result = await waitFor(client, signed.tx_blob, signed.hash, prepared.LastLedgerSequence);
  return { ...result, hash: signed.hash, sequence: prepared.Sequence };
}
/** Submit an already fully signed transaction blob; resolves only with a validated tesSUCCESS. */
export async function submitBlob(client, blob) {
  const hash = xrpl.hashes.hashSignedTx(blob);
  const result = await waitFor(client, blob, hash, xrpl.decode(blob).LastLedgerSequence);
  return { ...result, hash };
}
/** The XRP (in drops) one account gained or lost in a validated transaction's metadata. */
export function xrpChange(meta, account) {
  if (!meta || typeof meta !== "object" || !Array.isArray(meta.AffectedNodes)) fail("BAD_SERVER", "a transaction's metadata is missing or malformed");
  for (const c of xrpl.getBalanceChanges(meta)) if (c.account === account)
    for (const b of c.balances) if (b.currency === "XRP" && !b.issuer) return BigInt(xrpl.xrpToDrops(b.value.replace(/^-/, ""))) * (b.value.startsWith("-") ? -1n : 1n);
  return 0n;
}

/* ---------- memos ---------- */
export const MEMO_TYPE = "xrpl-rde";
export function memo(obj) {
  const data = JSON.stringify(obj);
  if (data.length > 512) fail("BAD_INPUT", "memo too large");
  return [{ Memo: { MemoType: xrpl.convertStringToHex(MEMO_TYPE), MemoData: xrpl.convertStringToHex(data) } }];
}
/** Read our memo from a transaction. Anything malformed, oversized or of another type reads as null. Memos are evidence, never authorization. */
export function readMemo(tx) {
  try {
    const m = tx.Memos?.[0]?.Memo;
    if (!m || typeof m.MemoData !== "string" || m.MemoData.length > 1024) return null;
    if (xrpl.convertHexToString(m.MemoType || "") !== MEMO_TYPE) return null;
    const o = JSON.parse(xrpl.convertHexToString(m.MemoData));
    return o && typeof o === "object" && !Array.isArray(o) ? o : null;
  } catch (_) { return null; }
}

/* ---------- idempotency ---------- */
/** Remembers which action IDs were already processed. Pass your own store with the same has/add shape to persist it. */
/** In-memory action-ID store. A real deployment passes its own store with the same methods, backed by a database
    whose claim() is a single atomic "insert if absent" (a unique key), so two processes can't both claim one ID. */
export class ProcessedIds {
  constructor() { this.ids = new Set(); }
  has(id) { return this.ids.has(id); }
  claim(id) { if (this.ids.has(id)) return false; this.ids.add(id); return true; }
  delete(id) { this.ids.delete(id); }
}
/** Claim an action ID exactly once; a second claim is refused. The claim is one atomic step, never check-then-add. */
export async function claimOnce(store, id) {
  if (!store) return;
  if (typeof store.claim !== "function") fail("BAD_INPUT", "the ID store must have an atomic claim(id) method");
  if (!(await store.claim(id))) fail("DUPLICATE", `action ${id.slice(0, 40)} was already processed`);
}

/* ---------- logs ---------- */
const SECRET_KEY = /seed|secret|fulfil|private|preimage|mnemonic|password|token|salt/i;
const SECRET_VALUE = [/^s[1-9A-HJ-NP-Za-km-z]{24,34}$/, /^A022[0-9A-F]{4}/i, /^(ED|00)?[0-9A-F]{64}$/i];
// inside free text too: seeds (s + 28..33 base58 chars) and PREIMAGE-SHA-256 fulfillments (A022 8020 + 32 bytes)
const SECRET_IN_TEXT = [/\bs[1-9A-HJ-NP-Za-km-z]{28,33}\b/g, /A0228020[0-9A-F]{64}/gi, /\b8020[0-9A-F]{64}\b/gi];
/** Replace anything that looks like a secret with "[redacted]" (by key name, by shape, or inside longer text).
    Public keys and hashes are redacted too when unsure. Errors are reduced to their name, code and redacted message. */
export function redact(v, key = "", depth = 0) {
  if (depth > 20) return "[too deep]";
  if (SECRET_KEY.test(key)) return "[redacted]";
  if (v instanceof Error) return redact({ name: v.name, code: v.code, message: v.message }, key, depth + 1);
  if (typeof v === "string") {
    if (SECRET_VALUE[0].test(v) || SECRET_VALUE[1].test(v)) return "[redacted]";          // seeds and fulfillments, whatever the key
    if (SECRET_VALUE[2].test(v) && !/hash|condition|commitment|lease|id$/i.test(key)) return "[redacted]";
    return SECRET_IN_TEXT.reduce((t, re) => t.replace(re, "[redacted]"), v);
  }
  if (Array.isArray(v)) return v.map(x => redact(x, key, depth + 1));
  if (v && typeof v === "object") return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, redact(x, k, depth + 1)]));
  return v;
}
/** One JSON line per event, with secrets redacted. */
export function createLogger(sink = line => process.stdout.write(line + "\n"), { secrets = [] } = {}) {
  // Known secrets (and, for a release secret, the bare 32 bytes inside it) are struck out wherever they appear, whatever
  // the text around them looks like. Shapes alone can't catch a bare 32-byte value in a sentence without hiding hashes.
  const known = secrets.filter(x => typeof x === "string" && x.length >= 16).flatMap(x => [x, ...(/^A0228020[0-9A-F]{64}$/i.test(x) ? [x.slice(8)] : [])]);
  const strike = line => known.reduce((l, x) => l.split(x).join("[redacted]").split(x.toLowerCase()).join("[redacted]").split(x.toUpperCase()).join("[redacted]"), line);
  return (event, fields = {}) => sink(strike(JSON.stringify({ event, ...redact(fields) }, (_, x) => typeof x === "bigint" ? x.toString() : x)));
}
