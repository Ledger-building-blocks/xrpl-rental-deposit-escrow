// SPDX-License-Identifier: Apache-2.0
/* Shared setup for offline tests: three parties, a settlement account and a locked deposit on the fake ledger. */
import { FakeLedger, wallet } from "./fake-ledger.js";
import * as de from "../blocks/deposit-escrow.js";

export async function lease({ confirmArbiter = true, arbiter = true, amountDrops = "2000000000", graceDays = 30, leaseInSeconds = 3600 } = {}) {
  const L = new FakeLedger();
  const tenant = wallet(L, 5_000_000_000n), landlord = wallet(L), arb = arbiter ? wallet(L) : null;
  const s = await de.createSettlementAccount(L, tenant, { tenant: tenant.address, landlord: landlord.address, arbiter: arb?.address });
  const lz = de.newLease();
  const leaseEnd = L.closeTime + 946684800 + leaseInSeconds;
  const terms = de.makeTerms({ leaseId: lz.leaseId, tenant: tenant.address, landlord: landlord.address, arbiter: arb?.address,
    settlementAccount: s.address, amountDrops, condition: lz.condition, leaseEnd, graceDays });
  if (arb && confirmArbiter) await de.confirmReleaseSecret(L, arb, { terms, releaseSecret: lz.releaseSecret });
  const ref = await de.createDeposit(L, tenant, terms);
  return { L, tenant, landlord, arb, s, lz, terms, ref };
}
/** Move ledger time past the lease end (into the settle window). */
export const toSettleWindow = c => c.L.advance(c.terms.finishAfter - c.L.closeTime + 10);
export const toRefundable = c => c.L.advance(c.terms.cancelAfter - c.L.closeTime + 10);
