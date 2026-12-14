# Design: XRPL Rental Deposit Escrow

## Purpose

A rental security deposit is the tenant's money, held by the landlord. In practice the landlord holds it alone: deductions are decided by one side, refunds arrive late or not at all, and move-in condition is argued from memory. This add-on holds the deposit on the XRP Ledger so that:

- the landlord can't take it alone;
- it goes back to the tenant in full by default, automatically after a deadline;
- a deduction happens only when two of three parties sign it (tenant + landlord agreeing, or an arbiter + one side in a dispute);
- move-in and move-out photo sets are timestamped by the ledger, without the photos (or anything personal) going on-ledger;
- the money can never be stuck forever.

## Who uses it

- **Tenant:** locks the deposit, keeps the release secret, anchors photos, signs or refuses a deduction.
- **Landlord:** checks the deposit on the ledger before handing over keys, anchors photos, proposes and signs a deduction.
- **Arbiter (optional, chosen by both):** a mediator, rental board or property manager the two sides trust to break a tie. Holds a copy of the release secret and one vote.
- **Anyone:** can trigger the default refund after the deadline, and can read the public trail.

## XRPL primitives and why

| Primitive | Used for | Why this one |
|---|---|---|
| **Escrow** (`EscrowCreate` / `EscrowFinish` / `EscrowCancel`) | Holding the deposit | The ledger itself holds the money. `CancelAfter` gives a refund path nobody can block; `FinishAfter` stops early settlement. |
| **Crypto-condition** (PREIMAGE-SHA-256) on the escrow | Gate into settlement | Only the release-secret holders (tenant, arbiter) can finish the escrow, so the landlord can't even move it into settlement alone. |
| **Settlement account with a signer list** (`SignerListSet`, quorum 2) and **master key disabled** (`AccountSet asfDisableMaster`) | Paying out a split | XRPL escrows pay all-or-nothing to one destination. A split needs a second step; a 2-of-N multi-signed account makes "two must agree" a ledger rule, not a promise. |
| **Memos** on a no-op `AccountSet` | Photo-set anchors | Cheapest way to put a 32-byte commitment on-ledger with a ledger close time. Memos are evidence only, never authorization. |

Only these core features are used: `Escrow`, `MultiSign` and `fix1571` (which lets any account, such as the arbiter, finish a conditional escrow). On Testnet in December 2026 the server's amendment list doesn't flag these old amendments as enabled, yet the ledger enforces them; so `scripts/check-amendments.js` shows what the server reports, and the testnet integration test proves each one by using it (a wrong secret gets `tecCRYPTOCONDITION_ERROR`, one signature of two gets `tefBAD_QUORUM`, the arbiter finishes a dispute). Token deposits (Token Escrow, XLS-85), atomic batches (XLS-56) and Smart Escrows are left for later (see README, Future tech).

The crypto-condition is the PREIMAGE-SHA-256 type, whose DER layout is fixed by the crypto-conditions spec. The usual library, `five-bells-condition`, hasn't been released since 2017 and pulls in a native module with an install script, and `xrpl.js` has no condition helpers, so this add-on writes the fixed layout around SHA-256 from `@noble/hashes`, and tests it against the spec's own test vector and the live ledger. No cryptographic primitive is implemented here.

## Data flow

```
setup     tenant funds a fresh SETTLEMENT ACCOUNT S → S sets signer list {tenant, landlord, arbiter}, quorum 2 → S disables its master key
          both sides check S on the ledger (settlementAccountProblems): master off, no regular key, exactly that list, owns nothing else
          newLease(): random lease ID + release secret (32 random bytes); the secret goes to tenant + arbiter only
          arbiter: confirmReleaseSecret() checks the secret opens the condition, then notes {lease ID, condition fingerprint}
          on-ledger from the arbiter's own account (never the secret)
deposit   tenant: EscrowCreate tenant → S, Amount, Condition, FinishAfter = lease end, CancelAfter = lease end + grace, memo {lease ID}
          landlord: verifyDeposit() against the agreed terms (and the arbiter's confirmation, by its hash) before handing over keys
photos    each party: AccountSet with memo {lease ID, "move-in", commitment}; the same again at move-out
          photoAgreement(): did both anchor the same set, and when (ledger close time)?
default   nobody does anything → after CancelAfter anyone sends EscrowCancel → full deposit back to the tenant
deduction someone proposes {to tenant, to landlord} (sums to exactly the deposit) → every signer REBUILDS the payout
          transactions from the proposal's terms and checks them on the ledger → 2 signers sign → the secret holder runs
          settle(): checks all signatures and keys, THEN reveals the secret (EscrowFinish into S), then submits the
          already fully signed payouts from S
held      a payee who refuses incoming payments doesn't block the other share: theirs waits in S. Later, 2 signers sign a
          "held" proposal (payHeld) that pays what is still in S. A payout run cut short is finished with submitPayouts(),
          which skips payouts already applied and needs proof (the finish's hash) that the deposit really went into S
```

Signing comes before revealing on purpose: once the escrow is finished into S, the payouts are already fully signed, so nobody can stop half-way to their own advantage.

## On-ledger vs off-ledger

| On-ledger (public) | Off-ledger (private to the parties) |
|---|---|
| The four accounts' addresses, the settlement account's signer list | Names, the property address, the lease document |
| The deposit amount, its two deadlines | The photos themselves, and each photo set's salt |
| A random 32-byte lease ID (links the deposit, anchors and payouts of one lease) | The release secret (until it's revealed by `EscrowFinish`) |
| Salted photo-set commitments and their ledger times | The reason for a deduction (only an optional hash of it goes into the proposal, never on-ledger) |
| The split, once paid | Who proposed what, and any negotiation |

Amounts are visible on any public ledger; that's stated plainly in the README.

## Threat model

| Who | What they try | Defense | Where |
|---|---|---|---|
| Landlord | Take the deposit alone | The escrow needs the release secret, which the landlord never gets; the settlement account needs 2 signatures and has its master key off | Ledger rules; `createSettlementAccount`, `settlementAccountProblems` |
| Landlord | Stall until the tenant gives in | Default refund after `CancelAfter`, which anyone can trigger | `refund` |
| Tenant | Pull the deposit back mid-lease | `EscrowCancel` only works after `CancelAfter` | Ledger rule |
| Tenant | Veto every deduction | With an arbiter, arbiter + landlord can settle without the tenant. Without one, a disagreement ends in the default refund (stated as a trust choice) | Design |
| Setup party | Keep a back door into the settlement account (regular key, a second signer list, a pre-made Check or escrow, a pre-signed master-key transaction) | Both sides verify: master disabled, no regular key, exactly one signer list with the agreed members, no other objects. A master-key-signed transaction fails once the master key is off | `settlementAccountProblems` |
| Either side | Lock the deposit with different amount, deadlines, destination or secret than agreed | Landlord verifies the escrow and its creating transaction against the terms before handing over keys | `verifyDeposit` |
| Signer | Get a signer to sign a different transaction than the one discussed | Signers never sign a transaction they're handed; they rebuild it from the proposal's terms and compare byte for byte | `normalizeCore`, `checkProposal` |
| Signer | Submit forged, duplicated or off-list signatures | Each signature is verified, each signer counted once, must be on the list, and its key must be allowed for that account on the ledger | `combineSignatures`, `keyAllowed` |
| Anyone | Replay an old proposal or settle twice | Payouts carry the settlement account's exact next sequences and an expiry ledger; processed lease IDs are tracked; the escrow can only be finished once | `checkProposal`, `claimOnce` |
| Anyone | Partial-payment trick on a payout | Payouts are plain XRP with no flags; the delivered amount is checked, not the Amount field | `submitPayouts` |
| Anyone | Fake photo anchors with spoofed memos | Only anchors in validated `AccountSet` transactions sent by the tenant's or landlord's own account count | `readAnchors` |
| Anyone | Link photo sets across leases, or guess a set | Commitments are salted (32 random bytes) and domain-separated; leaves and inner nodes are hashed differently | `commitPhotoSet` |
| A lying or flaky server | Report success that didn't happen, or a fake time | Only validated results count, `LastLedgerSequence` on every transaction, fee cap, unknown outcomes reported with the hash; time is ledger close time | `xrpl-safe.js` |
| A payee account | Make payouts fail (destination-tag or deposit-auth flags) to block a settlement | Checked at lock time; at settle time a refused share stays in the settlement account and the other share is still paid; 2 signers release the rest later | `submitPayouts`, `payHeld` |
| Tenant | Give the arbiter a wrong release secret, quietly removing the dispute path | The arbiter checks the secret and confirms on-ledger before the landlord accepts the deposit | `confirmReleaseSecret`, `verifyDeposit` |
| Anyone | Flood a party's account history with tiny payments so a confirmation, anchor or finish can't be found | Each can be checked by its transaction hash; searches are bounded and fail closed; nothing a settlement needs depends on searching | `arbiterConfirmed`, `verifyAnchor`, `submitPayouts` |
| Anyone | Use signed payouts after the deposit was refunded (paying from other money in the settlement account) | Payouts need a validated finish of this exact deposit into the settlement account | `submitPayouts` |
| Anyone | Race two settlements or releases | The lease (or release) is claimed atomically before any check; ledger sequences stop a second payout anyway | `claimOnce`, `settle`, `payHeld` |
| Arbiter + landlord colluding | Settle everything to the landlord | Not prevented: the arbiter is a tie-breaker both sides choose, and the trail is public. Stated in the README | Trust assumption |
| Release secret leaks (or a sent finish fails on the ledger, which makes the secret public) | Push the deposit into the settlement account early | Still can't leave without 2 signatures, and not before the lease end; leaking only loses the automatic refund. `settle()` checks everything before sending the finish, so a failed finish is unlikely | Design |
| Supply chain | A hijacked dependency or workflow | Exact versions, lockfile with integrity hashes, no install scripts, read-only CI, `npm audit` | `test/setup.test.js`, CI |

## Not in scope (yet)

Whether a photo shows the right home or was edited before hashing; disputes about what's "fair wear and tear" (that's the arbiter's job); local deposit laws (interest, deadlines, itemized statements). This is a reference building block, not legal advice.
