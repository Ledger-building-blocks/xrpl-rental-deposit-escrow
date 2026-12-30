// SPDX-License-Identifier: Apache-2.0
import { submit } from "../blocks/xrpl-safe.js";
import { attack, control, finish } from "./harness.js";
const hash = "A".repeat(64);
const found = { result: { hash, validated: true, meta: { TransactionResult: "tesSUCCESS" } } };
const missing = { data: { error: "txnNotFound" } };
async function check(message, replies, index = 12) {
  let sends = 0, reads = 0;
  const client = {
    pause: async () => { index = 13; },   // waiting: the ledger moves past the last one it was allowed in
    autofill: async () => ({ Fee: "12", LastLedgerSequence: 12, Sequence: 1 }),
    submitAndWait: async () => { sends++; throw new Error(message); },
    request: async q => {
      if (q.command === "ledger" && q.ledger_index === "validated" && reads)
        return { result: { validated: true, ledger_index: index } };
      if (q.command !== "tx" || q.transaction !== hash) throw new Error("unexpected request");
      const value = replies[reads++];
      if (value?.result) return value;
      throw value;
    }
  };
  const result = await submit(client, { sign: () => ({ hash, tx_blob: "fixture" }) }, {}).catch(e => e);
  if (sends !== 1 || !reads || reads !== replies.length || result.hash !== hash) return "invalid trace";
  return result.unknownOutcome ? "unknown" : result.notApplied ? "absent" :
    result.code ?? (result.validated === true ? "final" : "invalid");
}
await control("recover validated result after disconnect", async () => await check("lost", [found]) === "final");
await control("late validation wins over expiry", async () => await check("lost", [missing, found], 13) === "final");
await control("confirmed absence after expiry", async () => await check("lost", [missing, missing], 13) === "absent");
await control("malformed refusal, once its last ledger has passed", async () => await check("temMALFORMED", [missing, missing]) === "absent");
await attack("reconciliation", "the server sends it on, then calls it malformed: reported as never applied, so it is sent again", async () => (await check("temMALFORMED", [missing, found])) !== "final");
await control("validated failure", async () => await check("lost", [{result:{...found.result,meta:{TransactionResult:"tecFAILED_PROCESSING"}}}]) === "TX_FAILED");
await attack("reconciliation", "unresolved at expiry boundary", async () => (await check("LastLedgerSequence", [missing])) !== "unknown");
await control("unavailable lookup stays unknown", async () => await check("lost", [null, null], 13) === "unknown");
await control("embedded code stays unknown", async () => await check("reported temMALFORMED earlier", [missing]) === "unknown");
await control("mixed case stays unknown", async () => await check("temBad", [missing]) === "unknown");
await control("other hash stays unknown", async () => await check("lost", [{result:{...found.result,hash:"B".repeat(64)}}]) === "unknown");
await control("validated lookup takes priority over tem", async () => await check("temBAD", [found]) === "final");
finish("reconciliation");
