# Security log

One entry per attack round, in general terms. Each round was run against the code as it stood after the previous round's fixes, and every attack in it is a test that runs on every push (`npm test`). "Blocked" means the attack was refused for the expected reason. What was fixed in each round is in [`CHANGELOG.md`](CHANGELOG.md).

| Round | Areas | Attacks | Got through before the fix | Serious |
|---|---|---|---|---|
| Setup | Repository and dependency setup (same checks as the other add-ons) | 7 | 0 | — |
| 1 | Replay and double settlement, tampered proposals, forged and duplicated signatures, back doors in the settlement account, deposits that don't match the terms, griefing, wrong network | 35 | 6 | Yes |
| 2 | Releasing held money, finishing payouts, the arbiter's confirmation, photo proofs and privacy, malformed and oversized input, a lying or flaky server, timing at the window edges | 39 | 4 | Yes |
| 3 | Signing keys changing under a settlement, races on the newer paths, flooded account histories, proposals moved between leases, secrets in logs | 14 | 4 | Yes |
| 4 | The order of events before move-in, more settlement-account back doors, terms with no time to settle, a leaked release secret, misbehaving stores and logs | 13 | 2 | Yes |
| 5 | Retries after failures, what goes on-ledger, letter case and encoding, photo input, the repository itself (secrets, endpoints, CI permissions, pinned dependencies) | 12 | 2 | No (both minor) |

After round 5 every attack is blocked and every honest-use check works. The rounds stopped there because round 5 found nothing serious.

## Testnet

The Testnet checks send the main failure paths straight to the ledger, without the library's own checks in the way, to show that the ledger itself refuses them: releasing the deposit before the lease ends, cancelling before the grace period is over, paying out of the settlement account with one party's key, one signature where two are needed, and a made-up release secret. They also run the agreed split, the arbiter's dispute settlement and the default refund end to end.

## Known limits

These are design choices, stated in the README, not open problems: the arbiter plus one side can settle without the other; a leaked release secret can move the deposit into the settlement account early (it still needs two signatures to leave); reads trust one server; and the example one-time ID store is in memory.

## Round 6 (Dec 23): the checks no test was watching

Round 6 (Dec 23, `test/attacks6.test.js`): the checks no test was watching. Every fail-closed check in the code was switched off, one at a time, and the whole suite run. A check that could be switched off without a test failing got an attack of its own. No hole was found. 6 attacks, all blocked; 1 honest check. Each new attack was run with its check off (it got through) and on (blocked).

## Attack round 7 (Dec 25): outside review

Attack round 7 (Dec 25, `test/attacks7.test.js`): a second AI was given the repo cold. 21 attacks, 16 got through before the fixes: held releases paying more than was left of a lease (out of the fee float, or out of another lease's deposit in a shared settlement account), one account agreeing with itself on photos, and a release secret's inner bytes reaching a log. In this file a crash counts as "got through", and a refusal counts only with the right error code. The fixes are in the changelog.

## Round 8: a fresh round on the new code (December 25, 2026)

`test/attacks8.test.js`: 18 attacks, 2 honest checks, aimed at the count of what is left of a lease that the outside review's fixes added. They try to start the count at the wrong point (a failed second release, another lease's release, some other transaction named as the release), to move the held money out another way before releasing it again, and to feed the count bad limits. Nothing got through; no code changed.
