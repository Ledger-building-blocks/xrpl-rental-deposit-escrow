// SPDX-License-Identifier: Apache-2.0
/* A tiny in-memory XRP Ledger for offline tests. It answers the handful of requests this add-on makes and applies the
   transactions it sends (Payment, AccountSet, SetRegularKey, SignerListSet, EscrowCreate/Finish/Cancel) with the
   ledger's own rules for signatures, multi-signing, sequences, expiry, fees, reserves and escrow times.
   It is NOT the real ledger: the testnet integration test (test/testnet.integration.js) runs the same flows for real. */
import * as xrpl from "xrpl";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";

const LSF_DISABLE_MASTER = 0x00100000, LSF_REQUIRE_DEST = 0x00020000, LSF_DEPOSIT_AUTH = 0x01000000;
const ASF = { 4: LSF_DISABLE_MASTER, 1: LSF_REQUIRE_DEST, 9: LSF_DEPOSIT_AUTH };
const BASE = 1000000n, INC = 200000n, FEE = 10n;
const rippleErr = (error) => { const e = new Error(error); e.data = { error }; return e; };

export class FakeLedger {
  constructor({ networkId = 1 } = {}) {
    this.networkId = networkId; this.index = 1000; this.closeTime = 800000000;
    this.accounts = new Map(); this.escrows = new Map(); this.txs = new Map(); this.byAccount = new Map();
    this.dropNextResponse = false; this.feeOverride = null;
  }
  /* ---- test controls ---- */
  /** Add n tiny incoming payments to an account's history (a flood), without signing each one. */
  flood(account, n) {
    this.advance(4);   // all in one ledger, as a real flood would be (a few ledgers at most)
    for (let i = 0; i < n; i++) {
      const hash = (i.toString(16).padStart(8, "0") + account).slice(0, 64).padEnd(64, "F").toUpperCase().replace(/[^0-9A-F]/g, "E");
      const tx = { TransactionType: "Payment", Account: "rrrrrrrrrrrrrrrrrrrrrhoLvTp", Destination: account, Amount: "1", hash };
      this.txs.set(hash + i, { tx, meta: { TransactionResult: "tesSUCCESS", AffectedNodes: [] }, hash: hash + i, ledger_index: this.index, close_time: this.closeTime });
      if (!this.byAccount.has(account)) this.byAccount.set(account, []); this.byAccount.get(account).push(hash + i);
    }
  }
  fund(address, drops) { const a = this.acct(address, true); a.Balance += BigInt(drops); }
  async pause() { this.advance(4); }   // waiting takes no real time here, but ledgers go by
  advance(seconds) { this.closeTime += seconds; this.index += 1; }
  acct(address, create = false) {
    if (!this.accounts.has(address) && create) this.accounts.set(address, { Account: address, Balance: 0n, Sequence: this.index, Flags: 0, RegularKey: undefined, signerList: null, owner: 0 });
    return this.accounts.get(address);
  }
  /* ---- client API ---- */
  isConnected() { return true; }
  async request(r) {
    const validated = r.ledger_index === undefined || r.ledger_index === "validated" || typeof r.ledger_index === "number";
    switch (r.command) {
      case "server_info": return { result: { info: { network_id: this.networkId === 0 ? undefined : this.networkId, validated_ledger: { reserve_base_xrp: 1, reserve_inc_xrp: 0.2, base_fee_xrp: 0.00001, seq: this.index } } } };
      case "ledger": return { result: { validated, ledger_index: this.index, ledger: { ledger_index: String(r.ledger_index === "validated" || r.ledger_index === undefined ? this.index : r.ledger_index), close_time: this.closeTimeAt(r.ledger_index) } } };
      case "account_info": {
        const a = this.accounts.get(r.account); if (!a) throw rippleErr("actNotFound");
        const account_data = { Account: a.Account, Balance: a.Balance.toString(), Sequence: a.Sequence, Flags: a.Flags, OwnerCount: a.owner, ...(a.RegularKey ? { RegularKey: a.RegularKey } : {}) };
        const signer_lists = a.signerList ? [{ LedgerEntryType: "SignerList", SignerQuorum: a.signerList.quorum, SignerEntries: a.signerList.entries.map(e => ({ SignerEntry: { ...e } })) }] : [];
        return { result: { account_data, signer_lists, validated: true } };
      }
      case "account_objects": {
        const a = this.accounts.get(r.account); if (!a) throw rippleErr("actNotFound");
        const objs = [];
        if (a.signerList) objs.push({ LedgerEntryType: "SignerList", SignerQuorum: a.signerList.quorum });
        for (const e of this.escrows.values()) if (e.Account === r.account || e.Destination === r.account) objs.push({ LedgerEntryType: "Escrow", ...e });
        for (const o of a.extraObjects || []) objs.push(o);
        return { result: { account_objects: objs } };
      }
      case "ledger_entry": {
        const e = this.escrows.get(`${r.escrow.owner}:${r.escrow.seq}`); if (!e) throw rippleErr("entryNotFound");
        return { result: { node: { LedgerEntryType: "Escrow", ...e }, validated: true } };
      }
      case "tx": {
        // A connection outage also interrupts the immediate reconciliation read.
        if (this.offlineForLookup) { this.offlineForLookup = false; throw new Error("connection unavailable"); }
        const t = this.txs.get(String(r.transaction).toUpperCase()); if (!t) throw rippleErr("txnNotFound"); return { result: { tx_json: t.tx, meta: t.meta, validated: true, hash: t.hash, ledger_index: t.ledger_index, close_time_iso: xrpl.rippleTimeToISOTime(t.close_time) } }; }
      case "account_tx": {
        // like rippled: newest first unless forward, a ledger range (-1 = no bound), pages of `limit` with a marker
        const lo = r.ledger_index_min ?? -1, hi = r.ledger_index_max ?? -1;
        let list = (this.byAccount.get(r.account) || []).map(h => this.txs.get(h))
          .filter(t => (lo === -1 || t.ledger_index >= lo) && (hi === -1 || t.ledger_index <= hi));
        if (!r.forward) list = list.reverse();
        const start = r.marker ? r.marker.i : 0, limit = Math.min(r.limit ?? 200, 400), page = list.slice(start, start + limit);
        return { result: { transactions: page.map(t => ({ tx_json: t.tx, meta: t.meta, hash: t.hash, ledger_index: t.ledger_index, validated: true, close_time_iso: xrpl.rippleTimeToISOTime(t.close_time) })),
          ...(start + limit < list.length ? { marker: { i: start + limit } } : {}) } };
      }
      default: throw rippleErr("unknownCmd");
    }
  }
  closeTimeAt(i) { if (typeof i === "number") { for (const t of this.txs.values()) if (t.ledger_index === i) return t.close_time; } return this.closeTime; }
  async autofill(tx) {
    const a = this.accounts.get(tx.Account);
    const out = { ...tx };
    if (out.Sequence === undefined) out.Sequence = a ? a.Sequence : 1;
    if (out.Fee === undefined) out.Fee = (this.feeOverride ?? (tx.TransactionType === "EscrowFinish" && tx.Fulfillment ? 330n + 10n * BigInt(Math.ceil(tx.Fulfillment.length / 2 / 16)) : FEE)).toString();
    if (out.LastLedgerSequence === undefined) out.LastLedgerSequence = this.index + 20;
    if (out.Flags === undefined) out.Flags = 0;
    return out;
  }
  async submitAndWait(blob) {
    const hash = xrpl.hashes.hashSignedTx(blob), tx = xrpl.decode(blob);
    const pre = this.preflight(tx);
    if (pre) throw new Error(`Transaction failed, ${pre}`);
    const a = this.accounts.get(tx.Account);
    a.Balance -= BigInt(tx.Fee); a.Sequence += 1;
    const before = new Map([...this.accounts].map(([k, v]) => [k, v.Balance]));
    const meta = { TransactionResult: this.apply(tx) };
    // balance changes as AffectedNodes, so xrpl.getBalanceChanges works
    meta.AffectedNodes = [...this.accounts].filter(([k, v]) => before.get(k) !== v.Balance || k === tx.Account).map(([k, v]) => ({ ModifiedNode: { LedgerEntryType: "AccountRoot",
      FinalFields: { Account: k, Balance: v.Balance.toString() }, PreviousFields: { Balance: ((before.get(k) ?? 0n) + (k === tx.Account ? BigInt(tx.Fee) : 0n)).toString() } } }));
    if (tx.TransactionType === "Payment" && meta.TransactionResult === "tesSUCCESS") meta.delivered_amount = tx.Amount;
    this.advance(4);
    const rec = { tx: { ...tx, hash }, meta, hash, ledger_index: this.index, close_time: this.closeTime };
    this.txs.set(hash, rec);
    for (const k of new Set([tx.Account, tx.Destination, tx.Owner].filter(Boolean))) { if (!this.byAccount.has(k)) this.byAccount.set(k, []); this.byAccount.get(k).push(hash); }
    if (this.dropNextResponse) { this.offlineForLookup = this.dropNextResponse === "offline"; this.dropNextResponse = false; throw new Error("websocket was closed"); }
    return { result: { validated: true, meta, hash, ledger_index: this.index, tx_json: { ...tx }, close_time_iso: xrpl.rippleTimeToISOTime(this.closeTime) } };
  }
  /** Signature, sequence, expiry and fee checks (tem/tef/tel: nothing is applied). */
  preflight(tx) {
    const a = this.accounts.get(tx.Account);
    if (!a) return "terNO_ACCOUNT";
    if (tx.Sequence !== a.Sequence) return "tefPAST_SEQ";
    if (!Number.isSafeInteger(tx.LastLedgerSequence) || tx.LastLedgerSequence <= this.index) return "tefMAX_LEDGER";
    const unsigned = { ...tx }; delete unsigned.TxnSignature; delete unsigned.Signers; delete unsigned.hash;
    if (tx.Signers) {
      if (tx.SigningPubKey !== "" || !a.signerList) return "tefNOT_MULTI_SIGNING";
      if (BigInt(tx.Fee) < FEE * BigInt(1 + tx.Signers.length)) return "telINSUF_FEE_P";
      let w = 0; const seen = new Set();
      for (const { Signer: s } of tx.Signers) {
        const e = a.signerList.entries.find(x => x.Account === s.Account); if (!e || seen.has(s.Account)) return "tefBAD_SIGNATURE"; seen.add(s.Account);
        if (!xrpl.verifyKeypairSignature(xrpl.encodeForMultiSigning(unsigned, s.Account), s.TxnSignature, s.SigningPubKey)) return "tefBAD_SIGNATURE";
        const sa = this.accounts.get(s.Account), d = xrpl.deriveAddress(s.SigningPubKey);
        if (d === s.Account ? (sa && (sa.Flags & LSF_DISABLE_MASTER)) : (!sa || sa.RegularKey !== d)) return "tefBAD_SIGNATURE";
        w += e.SignerWeight;
      }
      if (w < a.signerList.quorum) return "tefBAD_QUORUM";
    } else {
      if (!xrpl.verifyKeypairSignature(xrpl.encodeForSigning(unsigned), tx.TxnSignature, tx.SigningPubKey)) return "temINVALID";
      const d = xrpl.deriveAddress(tx.SigningPubKey);
      if (d === tx.Account) { if (a.Flags & LSF_DISABLE_MASTER) return "tefMASTER_DISABLED"; }
      else if (a.RegularKey !== d) return "tefBAD_AUTH";
      if (BigInt(tx.Fee) < FEE) return "telINSUF_FEE_P";
    }
    if (tx.TransactionType === "EscrowCreate" && tx.CancelAfter !== undefined && tx.FinishAfter !== undefined && tx.CancelAfter <= tx.FinishAfter) return "temBAD_EXPIRATION";
    return null;
  }
  reserve(a) { return BASE + INC * BigInt(a.owner); }
  apply(tx) {
    const a = this.accounts.get(tx.Account), now = this.closeTime;
    switch (tx.TransactionType) {
      case "Payment": {
        if (typeof tx.Amount !== "string") return "temBAD_AMOUNT";
        const amt = BigInt(tx.Amount); let d = this.accounts.get(tx.Destination);
        if (a.Balance - amt < this.reserve(a)) return "tecUNFUNDED_PAYMENT";
        if (!d) { if (amt < BASE) return "tecNO_DST_INSUF_XRP"; d = this.acct(tx.Destination, true); }
        if ((d.Flags & LSF_REQUIRE_DEST) && tx.DestinationTag === undefined) return "tecDST_TAG_NEEDED";
        if (d.Flags & LSF_DEPOSIT_AUTH) return "tecNO_PERMISSION";
        a.Balance -= amt; d.Balance += amt; return "tesSUCCESS";
      }
      case "AccountSet": {
        if (tx.SetFlag === 4 && !a.signerList && !a.RegularKey) return "tecNO_ALTERNATIVE_KEY";
        if (tx.SetFlag && ASF[tx.SetFlag]) a.Flags |= ASF[tx.SetFlag];
        if (tx.ClearFlag && ASF[tx.ClearFlag]) a.Flags &= ~ASF[tx.ClearFlag];
        return "tesSUCCESS";
      }
      case "SetRegularKey": a.RegularKey = tx.RegularKey; return "tesSUCCESS";
      case "SignerListSet": {
        if (!a.signerList) { if (a.Balance < this.reserve(a) + INC) return "tecINSUFFICIENT_RESERVE"; a.owner += 1; }
        a.signerList = { quorum: tx.SignerQuorum, entries: tx.SignerEntries.map(e => ({ Account: e.SignerEntry.Account, SignerWeight: e.SignerEntry.SignerWeight })) };
        return "tesSUCCESS";
      }
      case "EscrowCreate": {
        const amt = BigInt(tx.Amount);
        if (!this.accounts.get(tx.Destination)) return "tecNO_DST";
        if (tx.CancelAfter !== undefined && tx.CancelAfter <= now) return "tecNO_PERMISSION";
        if (tx.FinishAfter !== undefined && tx.FinishAfter <= now) return "tecNO_PERMISSION";
        if (a.Balance - amt < this.reserve(a) + INC) return "tecUNFUNDED";
        a.Balance -= amt; a.owner += 1;
        this.escrows.set(`${tx.Account}:${tx.Sequence}`, { Account: tx.Account, Destination: tx.Destination, Amount: tx.Amount,
          ...(tx.Condition ? { Condition: tx.Condition } : {}), ...(tx.FinishAfter !== undefined ? { FinishAfter: tx.FinishAfter } : {}), ...(tx.CancelAfter !== undefined ? { CancelAfter: tx.CancelAfter } : {}) });
        return "tesSUCCESS";
      }
      case "EscrowFinish": {
        const k = `${tx.Owner}:${tx.OfferSequence}`, e = this.escrows.get(k); if (!e) return "tecNO_TARGET";
        if (e.FinishAfter !== undefined && now <= e.FinishAfter) return "tecNO_PERMISSION";
        if (e.CancelAfter !== undefined && now > e.CancelAfter) return "tecNO_PERMISSION";
        if (e.Condition) {
          if (!tx.Fulfillment || !tx.Condition || tx.Condition !== e.Condition) return "tecCRYPTOCONDITION_ERROR";
          const pre = tx.Fulfillment.slice(8), cond = "A0258020" + bytesToHex(sha256(hexToBytes(pre))).toUpperCase() + "810120";
          if (!tx.Fulfillment.toUpperCase().startsWith("A0228020") || tx.Fulfillment.length !== 72 || cond !== e.Condition.toUpperCase()) return "tecCRYPTOCONDITION_ERROR";
        }
        const d = this.accounts.get(e.Destination);
        if ((d.Flags & LSF_DEPOSIT_AUTH) && tx.Account !== e.Destination) return "tecNO_PERMISSION";
        d.Balance += BigInt(e.Amount); this.accounts.get(e.Account).owner -= 1; this.escrows.delete(k); return "tesSUCCESS";
      }
      case "EscrowCancel": {
        const k = `${tx.Owner}:${tx.OfferSequence}`, e = this.escrows.get(k); if (!e) return "tecNO_TARGET";
        if (e.CancelAfter === undefined || now <= e.CancelAfter) return "tecNO_PERMISSION";
        const o = this.accounts.get(e.Account); o.Balance += BigInt(e.Amount); o.owner -= 1; this.escrows.delete(k); return "tesSUCCESS";
      }
      default: return "temUNKNOWN";
    }
  }
}

/** A funded test wallet on the fake ledger. */
export function wallet(ledger, drops = 100_000_000n) { const w = xrpl.Wallet.generate("ed25519"); ledger.fund(w.address, drops); return w; }
