// SPDX-License-Identifier: Apache-2.0
// XRPL Rental Deposit Escrow: move-in and move-out photo proofs.
/* The photos never go on the ledger. Each photo is hashed (SHA-256), the hashes are combined into one Merkle root,
   and only a SALTED commitment to that root is anchored on-ledger, in a memo on a no-op transaction from the
   tenant's or landlord's own account. The ledger's close time then proves the set existed at that moment.

   Later, either party can show the photos plus the salt to an arbiter, who recomputes the commitment, or prove
   that one single photo was in the set with a short Merkle proof, without handing over the rest.

   What this does NOT prove: that the photos show the right home, or that they weren't edited before hashing.
   It proves only "this exact set of files existed no later than this ledger, and this party anchored it". */
import * as xrpl from "xrpl";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes, utf8ToBytes, concatBytes, randomBytes } from "@noble/hashes/utils.js";
import { checkAddress, checkHex, fail, memo, readMemo, submit, sameSecret, requireTestNetwork, MAX_PAGES } from "./xrpl-safe.js";

export const MAX_PHOTOS = 500;
export const MAX_PHOTO_BYTES = 64 * 1024 * 1024;
export const STAGES = ["move-in", "move-out"];
const LEAF = Uint8Array.of(0), NODE = Uint8Array.of(1);
const TAG = utf8ToBytes("xrpl-rde/photos/v1");
const H = (...parts) => sha256(concatBytes(...parts));

/** SHA-256 of one photo file's bytes (hex). */
export function hashPhoto(bytes) {
  if (!(bytes instanceof Uint8Array)) fail("BAD_INPUT", "photo must be bytes");
  if (bytes.length === 0 || bytes.length > MAX_PHOTO_BYTES) fail("BAD_INPUT", `photo must be 1 byte to ${MAX_PHOTO_BYTES} bytes`);
  return bytesToHex(sha256(bytes)).toUpperCase();
}
function leaves(photoHashes) {
  if (!Array.isArray(photoHashes) || photoHashes.length < 1 || photoHashes.length > MAX_PHOTOS) fail("BAD_INPUT", `a photo set needs 1 to ${MAX_PHOTOS} photo hashes`);
  const hs = photoHashes.map((h, i) => checkHex(h, 32, `photo hash ${i + 1}`));
  if (new Set(hs).size !== hs.length) fail("BAD_INPUT", "the same photo is listed twice");
  // leaves and inner nodes are hashed with different prefixes, so an inner node can never pass as a photo
  return hs.map(h => H(LEAF, hexToBytes(h)));
}
function levels(ls) {
  const out = [ls];
  while (out[out.length - 1].length > 1) {
    const cur = out[out.length - 1], next = [];
    for (let i = 0; i < cur.length; i += 2) next.push(i + 1 < cur.length ? H(NODE, cur[i], cur[i + 1]) : cur[i]);   // an odd node moves up as is (never duplicated)
    out.push(next);
  }
  return out;
}
/** Merkle root of an ordered list of photo hashes (hex). */
export function photoRoot(photoHashes) { const lv = levels(leaves(photoHashes)); return bytesToHex(lv[lv.length - 1][0]).toUpperCase(); }

/** The value anchored on-ledger: SHA-256(tag | salt | count | root). Keep `salt` private with the photos. */
export function commitPhotoSet(photoHashes, salt = bytesToHex(randomBytes(32)).toUpperCase()) {
  const s = checkHex(salt, 32, "salt");
  const root = photoRoot(photoHashes), n = photoHashes.length;
  const count = Uint8Array.of(n >> 8, n & 255);
  return { commitment: bytesToHex(H(TAG, hexToBytes(s), count, hexToBytes(root))).toUpperCase(), root, salt: s, count: n };
}
/** Does this photo set plus salt match the anchored commitment? */
export function verifyPhotoSet(photoHashes, salt, commitment) {
  try { return sameSecret(commitPhotoSet(photoHashes, salt).commitment, checkHex(commitment, 32, "commitment")); } catch (_) { return false; }
}
/** Proof that photo number `index` is in the set, without revealing the other photos. */
export function inclusionProof(photoHashes, index) {
  const lv = levels(leaves(photoHashes));
  if (!Number.isSafeInteger(index) || index < 0 || index >= photoHashes.length) fail("BAD_INPUT", "no photo at that position");
  const path = []; let i = index;
  for (let d = 0; d < lv.length - 1; d++) {
    const sib = i ^ 1;
    if (sib < lv[d].length) path.push({ side: sib < i ? "L" : "R", hash: bytesToHex(lv[d][sib]).toUpperCase() });
    i >>= 1;
  }
  return { index, count: photoHashes.length, path };
}
/** Check a single-photo proof against a root, and the root against the anchored commitment with the salt. */
export function verifyInclusion(photoHash, proof, { root, salt, commitment }) {
  try {
    if (!proof || !Array.isArray(proof.path) || proof.path.length > 16) return false;
    if (!Number.isSafeInteger(proof.count) || proof.count < 1 || proof.count > MAX_PHOTOS) return false;
    if (!Number.isSafeInteger(proof.index) || proof.index < 0 || proof.index >= proof.count) return false;
    // the path's shape must be the one this index and count really produce, so a proof can't be re-pointed at another slot
    let width = proof.count, i = proof.index, k = 0, acc = H(LEAF, hexToBytes(checkHex(photoHash, 32, "photo hash")));
    while (width > 1) {
      const sib = i ^ 1;
      if (sib < width) {
        const step = proof.path[k++]; if (!step || step.side !== (sib < i ? "L" : "R")) return false;
        const s = hexToBytes(checkHex(step.hash, 32, "proof step"));
        acc = step.side === "L" ? H(NODE, s, acc) : H(NODE, acc, s);
      }
      i >>= 1; width = Math.ceil(width / 2);
    }
    if (k !== proof.path.length) return false;
    const r = checkHex(root, 32, "root");
    if (!sameSecret(bytesToHex(acc), r)) return false;
    const n = proof.count, count = Uint8Array.of(n >> 8, n & 255);
    return sameSecret(bytesToHex(H(TAG, hexToBytes(checkHex(salt, 32, "salt")), count, hexToBytes(r))), checkHex(commitment, 32, "commitment"));
  } catch (_) { return false; }
}

/* ---------- anchoring on the ledger ---------- */
/** Anchor a photo-set commitment from your own account (a no-op AccountSet with a memo). Returns the ledger close time that timestamps it. */
export async function anchorPhotoSet(client, wallet, { leaseId, stage, commitment }) {
  await requireTestNetwork(client);
  const lease = checkHex(leaseId, 32, "lease ID"), c = checkHex(commitment, 32, "commitment");
  if (!STAGES.includes(stage)) fail("BAD_INPUT", `stage must be one of ${STAGES.join(", ")}`);
  const r = await submit(client, wallet, { TransactionType: "AccountSet", Account: wallet.address, Memos: memo({ t: "photos", v: 1, l: lease, s: stage, c }) });
  const ledgerIndex = Number(r.ledger_index);
  const l = await client.request({ command: "ledger", ledger_index: ledgerIndex });
  if (l.result.validated !== true) fail("NOT_VALIDATED", "the anchor's ledger is not validated");
  return { hash: r.hash, ledgerIndex, closeTime: Number(l.result.ledger.close_time), commitment: c, stage };
}

function anchorOf(e, tx, lease, role, account) {
  const meta = e.meta;
  if (!tx || e.validated !== true || tx.Account !== account || tx.TransactionType !== "AccountSet") return null;
  if (!meta || meta.TransactionResult !== "tesSUCCESS") return null;
  const m = readMemo(tx);
  if (!m || m.t !== "photos" || m.v !== 1 || m.l !== lease || !STAGES.includes(m.s) || typeof m.c !== "string" || !/^[0-9A-F]{64}$/.test(m.c)) return null;
  const closeTime = e.close_time_iso ? xrpl.isoTimeToRippleTime(e.close_time_iso) : Number(tx.date);
  return { role, account, stage: m.s, commitment: m.c, hash: e.hash || tx.hash, ledgerIndex: Number(e.ledger_index ?? tx.ledger_index), closeTime };
}
/** Check one anchor by its transaction hash (each party keeps the hashes of their anchors with the photos). A long or
    flooded account history can't hide an anchor checked this way. Returns the anchor, or null if it isn't a valid one. */
export async function verifyAnchor(client, hash, { leaseId, parties }) {
  const lease = checkHex(leaseId, 32, "lease ID"), h = checkHex(hash, 32, "anchor hash");
  if (!parties || typeof parties !== "object") fail("BAD_INPUT", "parties must name the accounts, e.g. { tenant, landlord }");
  let r; try { r = await client.request({ command: "tx", transaction: h }); } catch (_) { return null; }
  const tx = r.result.tx_json || r.result;
  const role = Object.entries(parties).find(([, a]) => checkAddress(a, "party") === tx?.Account)?.[0];
  if (!role) return null;
  const a = anchorOf({ ...r.result, hash: h }, tx, lease, role, tx.Account);
  if (a && !Number.isSafeInteger(a.closeTime)) {
    const l = await client.request({ command: "ledger", ledger_index: a.ledgerIndex });
    if (l.result.validated !== true) return null;
    a.closeTime = Number(l.result.ledger.close_time);
  }
  return a;
}

/** Every photo anchor for one lease made by the given parties' OWN accounts, oldest first, from validated ledgers only.
    Memos sent by anyone else, or on any other transaction type, are ignored: a memo is evidence, never authorization. */
export async function readAnchors(client, { leaseId, parties, maxPages = MAX_PAGES, fromLedger = -1, toLedger = -1 }) {
  const lease = checkHex(leaseId, 32, "lease ID");
  if (!parties || typeof parties !== "object") fail("BAD_INPUT", "parties must name the accounts to read, e.g. { tenant, landlord }");
  // Outside review (Dec 24-25): one account named under two roles "agreed" with itself. Each role is its own account.
  const accounts = Object.values(parties);
  if (new Set(accounts).size !== accounts.length) fail("BAD_INPUT", "each role must be a different account: one account can't agree with itself");
  const out = [];
  for (const [role, account] of Object.entries(parties)) {
    checkAddress(account, role);
    let marker;
    for (let page = 0; page < Math.min(maxPages, MAX_PAGES); page++) {
      const r = await client.request({ command: "account_tx", account, ledger_index_min: fromLedger, ledger_index_max: toLedger, forward: true, limit: 200, marker });
      for (const e of r.result.transactions || []) {
        const a = anchorOf(e, e.tx_json || e.tx, lease, role, account);
        if (a) out.push(a);
      }
      marker = r.result.marker; if (!marker) break;
      if (page === Math.min(maxPages, MAX_PAGES) - 1) fail("TOO_MUCH_HISTORY", `${role}'s account history is longer than ${maxPages} pages: read it with a bigger limit or an indexer`);
    }
  }
  return out.sort((a, b) => a.ledgerIndex - b.ledgerIndex);
}

/** Did both parties anchor the same photo set for a stage? If they anchored several (say, a corrected set), the set
    both had anchored earliest counts; `others` lists any later sets both also anchored. */
export function photoAgreement(anchors, stage, roles = ["tenant", "landlord"]) {
  const seen = roles.map(() => new Map());                       // per role: commitment -> earliest anchor
  for (const a of anchors) { const i = roles.indexOf(a.role); if (i < 0 || a.stage !== stage) continue;
    const prev = seen[i].get(a.commitment); if (!prev || a.closeTime < prev.closeTime) seen[i].set(a.commitment, a); }
  if (!Array.isArray(roles) || roles.length !== 2 || roles[0] === roles[1]) fail("BAD_INPUT", "an agreement is between two different roles");
  const both = [...seen[0].keys()].filter(c => seen[1].has(c) && seen[0].get(c).account !== seen[1].get(c).account)
    .map(c => ({ commitment: c, agreedAt: Math.max(seen[0].get(c).closeTime, seen[1].get(c).closeTime), anchors: { [roles[0]]: seen[0].get(c), [roles[1]]: seen[1].get(c) } }))
    .sort((a, b) => a.agreedAt - b.agreedAt);
  if (!both.length) {
    const missing = roles.find((_, i) => seen[i].size === 0);
    return { agreed: false, reason: missing ? `${missing} has not anchored a ${stage} photo set` : `the ${stage} photo sets differ` };
  }
  return { agreed: true, ...both[0], others: both.slice(1).map(b => b.commitment) };
}
