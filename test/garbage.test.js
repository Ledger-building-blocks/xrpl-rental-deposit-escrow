// SPDX-License-Identifier: Apache-2.0
/* Garbage-in check (go-public sweep, Dec 23). sameSecret compared the text form of whatever it was given, so two
   missing values ("undefined" and "undefined"), two empty strings or two plain objects counted as the same secret.
   No caller passed it such values, but a comparison of secrets must never say yes to nothing. */
import { sameSecret } from "../blocks/xrpl-safe.js";
let bad = 0; const check = (what, ok) => { console.log(`${ok ? "✓" : "✗"} ${what}`); if (!ok) bad++; };
check("two missing values are not the same secret", sameSecret(undefined, undefined) === false && sameSecret(null, null) === false);
check("two empty strings are not the same secret", sameSecret("", "") === false);
check("two objects, numbers or arrays are not the same secret", sameSecret({}, {}) === false && sameSecret(7, 7) === false && sameSecret([], []) === false && sameSecret(["AB"], "AB") === false);
check("the same hex still matches, in either letter case", sameSecret("ab12", "AB12") === true && sameSecret("AB12", "AB12") === true);
check("different or different-length values don't match", sameSecret("AB12", "AB13") === false && sameSecret("AB12", "AB1") === false);
console.log(`\nGarbage-in check: ${bad ? bad + " failed" : "all pass"}`); process.exit(bad ? 1 : 0);
