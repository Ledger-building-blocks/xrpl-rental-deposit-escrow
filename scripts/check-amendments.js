// SPDX-License-Identifier: Apache-2.0
/* Checks, on the live network, that every amendment this add-on relies on is enabled. Run before relying on them:
     node scripts/check-amendments.js [wss://endpoint]
   Only core features are used: Escrow (with crypto-conditions), MultiSign, and fix1571 (lets anyone, such as the
   arbiter, finish a conditional escrow). The testnet integration test also proves each of them by using it. */
import * as xrpl from "xrpl";
import { sha512 } from "@noble/hashes/sha2.js";
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils.js";

export const NEEDED = ["Escrow", "MultiSign", "fix1571"];
const AMENDMENTS_INDEX = "7DB0788C020F02780A673DC74757F23823FA3014C1866E72CC4CD8B226CD6EF4";
const idOf = name => bytesToHex(sha512(utf8ToBytes(name)).slice(0, 32)).toUpperCase();

/** { name: "enabled" | "not enabled" | "unknown" } for each needed amendment. */
export async function checkAmendments(client, names = NEEDED) {
  const out = {};
  let listed = null;
  try { const r = await client.request({ command: "ledger_entry", index: AMENDMENTS_INDEX, ledger_index: "validated" }); listed = new Set(r.result.node.Amendments || []);
    if (process.env.VERBOSE) console.log("Amendments object:", listed.size, "entries; needed listed:", names.map(n => `${n}=${listed.has(idOf(n))}`).join(" ")); }
  catch (e) { if (process.env.VERBOSE) console.log("Amendments object unreadable:", e.message); }
  for (const n of names) {
    let state = "unknown";
    try {
      const r = await client.request({ command: "feature", feature: n });
      if (process.env.VERBOSE) console.log(n, JSON.stringify(r.result));
      const f = Object.values(r.result).find(v => v && typeof v === "object" && v.name === n) || r.result[idOf(n)];
      if (f && typeof f.enabled === "boolean") state = f.enabled ? "enabled" : "not enabled";
    } catch (_) {}
    if (state === "unknown" && listed) state = listed.has(idOf(n)) ? "enabled" : "not listed";
    out[n] = state;
  }
  return out;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const client = new xrpl.Client(process.argv[2] || process.env.XRPL_ENDPOINT || "wss://s.altnet.rippletest.net:51233");
  await client.connect();
  const res = await checkAmendments(client);
  await client.disconnect();
  for (const [n, s] of Object.entries(res)) console.log(`${s === "enabled" ? "✓" : "?"} ${n}: ${s}`);
  if (Object.values(res).includes("not enabled")) { console.log("An amendment this add-on needs is not enabled on this network."); process.exit(1); }
}
