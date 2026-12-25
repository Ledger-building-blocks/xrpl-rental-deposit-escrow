# xrpl-rental-deposit-escrow

A rental security deposit held fairly on the XRP Ledger: the landlord can't take it alone, it goes back to the tenant by default, and move-in and move-out photos are timestamped by the ledger without the photos going on it.

**Status:** core building block, tested on XRPL Testnet, not yet audited by an outside party. Testnet and Devnet only.

## Why

Today the landlord usually holds the deposit alone. Deductions are decided by one side, refunds come late, and the condition of the home at move-in is argued from memory. Here the ledger holds the money and enforces three rules:

- **Nobody takes it alone.** Paying out a deduction needs two of three signatures: tenant and landlord agreeing, or an arbiter both chose plus one side.
- **It can't be stuck.** If nobody settles, anyone can return the full deposit to the tenant once the grace period after the lease ends is over.
- **Photos are evidence, not data.** Each side anchors a salted fingerprint of their photo set. The ledger timestamps it; the photos stay with the people.

## How it works

1. The tenant funds a fresh **settlement account** that only a 2-of-3 signer list can use (its own key is switched off). Both sides check it on the ledger.
2. A random **release secret** goes to the tenant and the arbiter. The arbiter checks it and confirms on-ledger, without revealing it.
3. The tenant locks the deposit in an **escrow** to the settlement account: it can't be released before the lease ends, it can only be released with the secret, and after `lease end + grace` anyone can cancel it back to the tenant. The landlord checks it against the agreed terms before handing over the keys.
4. At move-in and move-out each side anchors their photo set's commitment.
5. To settle, someone proposes a split. Each signer rebuilds the payout transactions from the proposal and signs them. Then whoever holds the secret runs `settle()`, which checks every signature, releases the escrow into the settlement account and pays out the already signed split.

If a payee's account refuses incoming payments, the other share is still paid and theirs waits in the settlement account until two signers release it (`payHeld`). If the connection drops half-way, `submitPayouts` finishes the job without paying anyone twice.

More detail, including the threat model, is in [`DESIGN.md`](DESIGN.md).

## What's in it

| File | What it does |
|---|---|
| `blocks/deposit-escrow.js` | Settlement account, release secret (crypto-condition), the deposit, the landlord's check, proposals, signing, settling, releasing held money and the default refund. |
| `blocks/photo-proof.js` | Photo fingerprints, salted Merkle commitments, single-photo proofs, anchoring, and reading anchors (also by transaction hash). |
| `blocks/xrpl-safe.js` | Input checks, network guard, validated-only submitting, one-time action IDs and redacting logs. |
| `demo/testnet-demo.js` | Three full stories on Testnet: an agreed split, a dispute settled with the arbiter, and the default refund. |
| `scripts/check-amendments.js` | Shows what the network reports for the amendments relied on. |

It's a building block: a property app, a rental board or a wallet can put its own screens and storage around it. See [Future tech](#future-tech) for where it can grow.

## Quick start

Needs Node 22 or later.

```
npm ci --ignore-scripts
npm test
```

`npm test` runs the honest-use checks and every attack round on an in-memory ledger. No network needed.

## Run the Testnet demo

```
cp .env.example .env      # optional: leave values blank to use fresh faucet wallets
node --env-file=.env demo/testnet-demo.js split     # or: dispute, refund
```

With the seeds blank, the demo gets fresh Testnet faucet wallets for tenant, landlord and arbiter. Never put a real or mainnet seed in `.env`. Each story takes a few minutes because it waits for real ledger time (a short lease and grace period). `npm run test:testnet` runs the Testnet checks: the three stories plus the main failure paths sent straight to the ledger. Both run in GitHub Actions on every push to `main` (the **testnet** workflow).

## Which XRPL features it uses

Only core features: `Escrow` with a PREIMAGE-SHA-256 crypto-condition, `MultiSign` (`SignerListSet`), `fix1571` (any account, such as the arbiter, can finish a conditional escrow), and `AccountSet` to switch off the master key and to carry memos. No newer amendments.

On Testnet in December 2026, the server's amendment list doesn't flag these old amendments as enabled (they're not in the ledger's Amendments object), yet the ledger enforces every one of them. So the check here is behaviour: the Testnet checks show a wrong secret refused with `tecCRYPTOCONDITION_ERROR`, a single signature refused with `tefBAD_QUORUM`, and the arbiter finishing a dispute. `npm run amendments` shows what the server reports.

## What is public

The ledger shows the four account addresses and the signer list, the deposit amount and its two deadlines, a random lease ID linking one lease's transactions, the photo-set commitments and their times, and the split once it's paid. It never holds names, the property address, the lease, the photos, their salts, or the reason for a deduction. Accounts that pay each other can be linked by anyone, as on any public ledger.

## Trust assumptions

- **The arbiter is a tie-breaker.** Arbiter plus one side can settle without the other. Choose someone both sides trust.
- **The release secret matters.** It stays with the tenant and the arbiter until a settlement. If it leaks, nobody can take the deposit with it, but the deposit could be moved into the settlement account early, after which two signatures are needed to pay it out and the automatic refund no longer applies.
- **Without an arbiter**, a disagreement ends in the default refund to the tenant.
- **One server is trusted** for reads, and only validated results count. A real deployment should read from more than one. `blocks/ledger-quorum.js` reads from several servers at once and stops if they disagree.
- **One-time action IDs** are kept in memory in the examples. A real deployment passes a store with an atomic `claim(id)` backed by a database.

## How it's been tested

- 27 honest-use checks and 8 setup checks.
- Six rounds of deliberate attacks (119 attacks), each run after the last round's fixes. 18 problems were found and fixed; the fifth round found two minor ones and nothing serious, and the sixth (an attack for every check no test was watching) found none. A seventh round (21 more attacks, from an outside review by a second AI) found 4 more problems; 16 of its attacks got through before the fixes. An eighth round (18 attacks) went after the code those fixes added and found nothing. Use one settlement account per lease: sharing one between leases is not supported. The rounds are in [`SECURITY-LOG.md`](SECURITY-LOG.md), the fixes in [`CHANGELOG.md`](CHANGELOG.md).
- Testnet checks of the three stories and the main failure paths, on every push.
- CI runs lint, all tests and `npm audit` on every push and pull request, with read-only permissions. Dependencies are pinned and locked; install scripts don't run.

## Reading from more than one server

By default every read trusts the one server you connect to. `blocks/ledger-quorum.js` takes that trust away: give it two or more independent servers and use the result anywhere a `client` is expected.

```js
import xrpl from "xrpl";
import { quorumClient } from "./blocks/ledger-quorum.js";

const client = quorumClient([
  new xrpl.Client("wss://s.altnet.rippletest.net:51233"),
  new xrpl.Client("wss://testnet.xrpl-labs.com"),
]);
await client.connect();
```

Every read is pinned to the same validated ledger on all the servers, and the answers must match or the read stops with an error. A submitted transaction's final result is confirmed on the other servers too. The same server given twice is refused. `test/ledger-quorum.test.js` runs 40 lying-server attacks against it (hidden records, invented records, a wrong balance, a server that is behind, a different network), all blocked.

## Future tech

- **Token Escrow (XLS-85):** hold a deposit in a stablecoin instead of XRP.
- **Batch transactions (XLS-56):** release the escrow and pay the split in one all-or-nothing step, so money never waits in the settlement account.
- **Smart Escrows:** let the escrow itself check the agreed split, without a settlement account.
- **XRPL Credentials:** show that an arbiter is a recognised rental board or mediator.
- **Sealed delivery of the release secret** to the arbiter, encrypted to them alone.

## Security

Please report problems privately, as described in [`SECURITY.md`](SECURITY.md).

## How this was built

Built with AI assistance, then tested with the attack rounds above. Review it as you would any code before relying on it. It's a reference building block, not legal advice: local deposit laws (interest, deadlines, itemised statements) still apply.

## License

Apache-2.0. See [`LICENSE`](LICENSE).
