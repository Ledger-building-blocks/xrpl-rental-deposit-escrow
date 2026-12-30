# Changelog

Every fix here was found by a round of deliberate attacks against the code, run after the previous round's fixes. Problems are described only after they're fixed, in general terms, and each fix comes with a test that proves it (`test/attacksN.test.js`). The rounds themselves are summarised in [`SECURITY-LOG.md`](SECURITY-LOG.md).

## Shared helpers brought up to date (December 30, 2026)

Five AIs reviewed other add-ons that use the same helper files. What they found there is fixed here too, before this add-on gets a review of its own. The attacks are in the tests of the add-on each was found in; this add-on's own tests all pass with the new files.

- **The several-servers guard** now says when a history is too long to read, and can give just the start of a list, so a reader with another way in can take it (`ledger-quorum.js`).
- **"Refused" is one server's word.** A server could pass a payment on and then answer that it was malformed. That was read as "never sent", so it could be sent again. And when the look-up afterwards failed, that counted as "not there". Now the ledger itself is waited for (about a minute) until the transaction is found or can no longer land.

## Round 8: a fresh round on the new code (December 25, 2026)

`test/attacks8.test.js`: 18 attacks, 2 honest checks, aimed at the count of what is left of a lease that the outside review's fixes added. They try to start the count at the wrong point (a failed second release, another lease's release, some other transaction named as the release), to move the held money out another way before releasing it again, and to feed the count bad limits. Nothing got through; no code changed.

## Round 7: outside review (December 2026)

A second AI was given this repo cold and asked to break it (Dec 24-25). 21 new attacks, 16 got through before these fixes.

- **A held release could pay more than was left of the lease.** A release of money waiting in the settlement account was capped only at the lease's original deposit and at the account's whole balance. After a lease was paid in full, a held proposal against it could pay again: up to about 0.5 XRP out of the fee float, or, where two leases shared one settlement account, the other lease's whole deposit. Now everything the settlement account has sent since the lease's deposit arrived is counted against that lease, and a release can't be proposed, signed or paid beyond what is left. The same limit applies when unsent payouts are sent later. The count reads the settlement account's history, which anyone can lengthen by sending it dust: the read then stops with `TOO_MUCH_HISTORY` (it never guesses), and `historyPages` lets the caller read further.
- **One settlement account per lease.** This was always the design; it is now stated in the README. With a shared account each lease's count includes the other's payouts, so an honest release may be refused, but none can be overpaid.
- **One account could "agree" with itself on photos.** Naming the same account as tenant and landlord gave a two-party agreement. Each role must be its own account now, and an agreement needs anchors from two different accounts.
- **Log redaction.** The bare 32 bytes inside a release secret, quoted in a sentence, weren't redacted. `createLogger(sink, { secrets })` now strikes known secrets (and the bytes inside them) wherever they appear.
- **Dates that don't exist.** A lease end written as Feb 31 was moved to March 3 without a word. Refused now.
- Four checks no test was watching now have attacks: the deposit's condition in the landlord's check, that the arbiter's confirmation is validated, the balance check before payouts, and that the release delivered the exact deposit.

## Round 6: the checks no test was watching (December 2026)

Round 6 (Dec 23, `test/attacks6.test.js`): the checks no test was watching. Every fail-closed check in the code was switched off, one at a time, and the whole suite run. A check that could be switched off without a test failing got an attack of its own. No hole was found. 6 attacks, all blocked; 1 honest check. Each new attack was run with its check off (it got through) and on (blocked).

## Lying-server guard (December 2026, second note)

Lying-server guard replaced with the stronger version the home, recall, stolen-item and vehicle add-ons already carry (Dec 23, `blocks/ledger-quorum.js`). Found by comparing the two versions: the one here compared a paged list page by page and followed the first server's paging cursor, so a lying first server could end an account's history or its list of escrows early, and the answer still came back as agreed by both servers (measured: 1 of 2 entries returned, no error). Each server is now paged to the end on its own and the complete lists must match. The stronger version also refuses servers on different networks, servers whose latest ledgers are far apart or far from this computer's clock, and an unsigned submit. `test/ledger-quorum.test.js` now runs 40 attacks, 6 of them on paged lists.

## Garbage-in check, second pass (December 2026)

Garbage-in check, second pass (Dec 23): a transaction whose metadata a server left out or mangled is now refused as `BAD_SERVER` wherever the money that moved is read from it. Before, it crashed inside a library call. Found by comparing the shared helper across the add-ons that carry it: two already had this refusal, five didn't.

## Lying-server tests (December 2026)

Lying-server tests (Dec 23, `test/ledger-quorum.test.js`): 7 more attacks, for checks that could be switched off without any test failing (a server that reports no validated ledger, a transaction that isn't validated on any server, a payment the second server never shows). All blocked; no hole found.

## Garbage-in check (December 2026)

`sameSecret` no longer says two missing values, two empty strings or two non-strings are the same secret (`test/garbage.test.js`). No caller passed it such values; this closes it at the helper.

## Lying-server guard (December 2026)

Added `blocks/ledger-quorum.js`: read through two or more independent servers that must agree, with every read pinned to the same validated ledger and every submitted transaction's result confirmed on the other servers. `test/ledger-quorum.test.js` runs 20 lying-server attacks against it, all blocked, plus 6 honest checks.

## 0.1.0 — first release (December 2026)

The core building block: a locked-down 2-of-3 settlement account, a deposit escrow gated by a release secret with an automatic refund deadline, the landlord's check before move-in, the arbiter's on-ledger confirmation of the secret, signed split proposals that every signer rebuilds before signing, settling, releasing held money, salted photo-set commitments with single-photo proofs and ledger-timestamped anchors, validated-only submitting and redacting logs. Five attack rounds; the fifth found nothing serious.

### Round 5: retries, what goes public, the repository itself

12 attacks; 2 minor problems before the fix (`test/attacks5.test.js`).

- **A settlement refused before anything was sent** (for example a fee spike) kept its one-time claim, so a retry was wrongly refused as a duplicate. The claim is now kept only when the outcome is unknown.
- **Refunding a deposit that had already been settled** returned an answer that could be read as a refund. It now says only that the deposit is no longer in escrow.

### Round 4: the order of events before move-in

13 attacks; 2 problems before the fix (`test/attacks4.test.js`).

- **An arbiter who confirmed the release secret after the deposit was locked** made every later settlement fail. The arbiter's confirmation is now the landlord's check before move-in (and can be checked by its transaction hash); settling checks the release secret itself instead.
- **The shortest allowed grace period left no time to settle.** The minimum now leaves a window, and grace periods under a day come back as warnings for the landlord's review.

### Round 3: keys changing, races, flooded account histories, logs

14 attacks; 4 problems before the fix (`test/attacks3.test.js`).

- **Flooding an account's history with tiny payments** could hide the arbiter's confirmation, the finish of the deposit or a photo anchor from searches. Each can now be checked by its transaction hash, searches are bounded and fail closed, and `settle()` passes the finish's hash on (also to the caller when the outcome is unknown).
- **A secret inside a longer log message or an error object** wasn't always redacted. Seeds and release secrets are now removed from free text too, and errors are logged by name, code and redacted message only.

### Round 2: the paths round 1 added, photos, input, lying servers, timing

39 attacks; 4 problems before the fix (`test/attacks2.test.js`).

- **Signed payouts could still be used after a refund** if the settlement account later received other money. Payouts now need a validated finish of this exact deposit into the settlement account.
- **A share held back because a payee refused payments, or payouts cut short after the finish, had no release path in the library.** New "held" proposals let two signers pay out what is still in the settlement account, and `submitPayouts` skips payouts already applied.
- **Amounts were accepted as JavaScript numbers.** Amounts are now whole drops as strings (or BigInt) only.
- **An answer from a not-yet-validated ledger** was reported as a failure instead of an unknown outcome. It's now an unknown outcome, with the hash to look up.

### Round 1: the money paths

35 attacks; 6 problems before the fix (`test/attacks1.test.js`).

- **Two settlements started at the same moment** could both pass the checks. The lease is now claimed atomically before any check.
- **Signed payouts could be sent without releasing the escrow**, paying them from the settlement account's fee buffer. Payouts now refuse unless the deposit is in the settlement account.
- **The tenant could give the arbiter a wrong release secret**, quietly removing the dispute path. The arbiter now checks the secret and confirms it on-ledger before the landlord accepts the deposit.
- **Anyone could open an escrow to the settlement account** and make its safety check fail, blocking settlement. Only objects the settlement account owns now count.
- **A payee who switched on deposit authorization** could block a settlement they disagreed with. Their share now waits in the settlement account and the other share is paid.
- **Signing and anchoring didn't check the network.** Every step that signs now refuses anything but Testnet or Devnet.
