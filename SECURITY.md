# Security policy

## Reporting a problem

If you find a way around any check in this project, or a way it leaks something it shouldn't, **please report it privately first**, so it can be fixed before it's public:

- On GitHub, open the **Security** tab of this repository and choose **Report a vulnerability**. Only the maintainers can see the report.

Please include what you tried, what you expected and what happened. A test file that shows the problem is the most helpful thing you can send.

## What happens next

1. We confirm we can reproduce it.
2. We fix it and add a test that proves the fix, so it can't come back unnoticed.
3. Only after the fix is published do we describe the problem in `CHANGELOG.md` and `SECURITY-LOG.md`, in general terms, with credit to you if you'd like it.

We never publish a problem before it's fixed.

## Threat model

The full threat model (who could attack the deposit, how, and the defense for each) is in [`DESIGN.md`](DESIGN.md#threat-model). Every attack round run so far is summarised in [`SECURITY-LOG.md`](SECURITY-LOG.md).

In short: the ledger holds the money, so the landlord can't take it alone, nothing is paid out without two of three signatures, and the deposit goes back to the tenant automatically after the grace period. The ledger only holds account addresses, amounts, deadlines, a random lease ID and salted photo commitments. Release secrets, seeds, photos and salts stay off the ledger and out of logs.

## Scope

Everything in this repository. Problems in the XRP Ledger itself, in the `xrpl` library or in `@noble/hashes` should be reported to those projects.

## Status

This add-on is tested hard (see `SECURITY-LOG.md`) but hasn't had an outside security audit yet. It runs on Testnet and Devnet only.
