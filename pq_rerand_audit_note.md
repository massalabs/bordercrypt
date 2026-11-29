# pq-rerand audit (MASSA-01, draft 1): consequences for bordercrypt

**Audience:** bordercrypt and pq-rerand maintainers, paper co-authors.
**Date:** 12 November 2026. **Branch:** `audit-fixes-and-paper`.

## Summary

Symbolic Software's draft audit of pq-rerand (7 Nov 2026) has 27 findings
and 5 theory points. Bordercrypt pins a pq-rerand revision whose source is
byte-identical to the audited one, so every library finding applies to it.

Three findings needed a bordercrypt code fix, and all three are done and
tested. A fourth issue of the same kind, outside the audit, was found and
fixed along the way. The paper, README and summary of changes are updated.
One audit recommendation is declined, with reasons.

| Finding | Severity | Effect on bordercrypt | Status |
|---|---|---|---|
| F11 decryption oracle | High | Metadata fallback leaked one accept bit per probe | Fixed |
| F13 unauthenticated public keys | Medium | Key substitution identified the writing session | Fixed |
| F22 secrets left on the stack | High | Whole lattice key recoverable after lock | Fixed |
| Root key on the stack | not in audit | One copy after lock, release builds | Fixed |
| F11 failure counting and rotation | recommendation | Conflicts with the design | Declined |
| F02, F04–F09, F17, F18, TP-A, TP-B | Info to Low | Paper claims were too strong | Paper qualified |
| F12, F23, TP-D, TP-E, others | | None | No action |

Two things to know before reading further:

- **Format break.** The public-key fix changes the keyslot format.
  Containers created before it no longer unlock.
- **Anonymity.** The audit names Massa Labs and Bordercrypt, so it cannot
  be cited in the anonymous PoPETs submission. The paper changes stand on
  their own content.

## 1. Metadata fallback leaked the accept bit (F11)

**Problem.** pq-rerand is malleable, so an adversary who can modify a
ciphertext and learn whether decryption still succeeds can recover the
lattice key (about 15,700 queries in the auditors' test). Bordercrypt's
position was that no decryption outcome ever reaches the store. That was
false for the two metadata blocks: `Volume::open` took the newest length
record that authenticated and fell back to the other one otherwise, and
the next append then rewrote the opposite metadata stripe. The outcome
therefore chose which of stripes 0 and 1 changed in the next image.

The auditors rate the likelihood low for bordercrypt: a rejected probe is
overwritten by the next append, so each probe yields one answer, and the
attack needs thousands.

**Fix.** Every commit is journaled, so in a container written only by the
library both length records always authenticate. `Volume::open` now
refuses with `Corrupted` unless both do. `Volume::open_degraded` keeps the
old fallback as an explicit, user-confirmed recovery path for media
damage.

**Tests.** A refused open writes nothing. Damage to the older record is
detected too. The degraded path still recovers the previous length.

## 2. Substituted public keys identified the writer (F13)

**Problem.** Slot public keys are stored in the clear so that anyone can
re-randomize, and nothing checked them against the secret key. An
adversary with write access between two images could replace them. A
session that then wrote would encrypt its own block under the adversary's
key. The adversary could decrypt that block, see fresh noise in exactly
one column, and so tell a write from a cover tick and name the slot.

**Fix.** The keyslot's associated data now includes a SHA-256 of the
slot's stored public key. Unlocking a slot whose key was replaced fails
with the generic `WrongSecret`, and nothing is written.

**Not adopted.** The auditors also suggest storing a hash of the whole key
table in each keyslot. One session cannot update another session's keyslot
when a slot is created or deleted, so that hash would break multi-session
use. Replacing *other* slots' keys therefore remains a denial of service,
which raw write access always allows.

**Tests.** With a substituted key, `open` and `reset_scrub` fail and the
store is unchanged. Other sessions are unaffected. Restoring the key
restores access.

## 3. Lattice key left on the stack after lock (F22)

**Problem.** pq-rerand returns keys and 16 to 32 KiB temporaries by value.
Each move leaves a copy in a dead stack frame, and zeroize-on-drop only
clears the final location. With the lattice key, an adversary who obtains
memory after lock can tell fresh writes from re-randomizations: the hidden
session's existence is exposed, though not its content.

**Reproduced on bordercrypt.** A new test, `tests/stack_residue.rs`, scans
3 MiB of stack for the key in its four forms. Before the fix it found
essentially the whole key (about 4,080 of 4,088 windows per form), both
after session creation and after unlock, use and lock.

**Fix.** Lattice keys are boxed inside the frame that creates them and
never moved again. Every lattice operation runs in an isolated frame whose
stack region is overwritten after it returns. Decryption output is treated
the same way, since a crafted ciphertext can make it equal the negated
key.

**Result.** The scan finds nothing, in test and release profiles.

**Limits.** This is best effort, since Rust gives no control over compiler
temporaries. It was checked on x86-64 Linux only. It costs 6 to 9% per
lattice operation. The proper fix belongs in pq-rerand (in-place
arithmetic, zeroized products); bordercrypt should bump its pin once that
lands and re-run the scan.

## 4. Root key on the stack (found here, not in the audit)

The same scan, extended to symmetric keys, found one copy of the 32-byte
AES-SIV root key on the stack after unlock and lock, in the release
profile. This key protects content, so it matters more than the lattice
key. It is now created and unwrapped directly on the heap. The scan finds
no copy of it, nor of a block key, in either profile. A positive control
confirms that the scanner does find a planted value.

## 5. Declined: failure counting with key rotation (F11 recommendation)

The auditors recommend counting authentication failures per key and
rotating the key after a small threshold. This does not fit bordercrypt.

- **The counter would be a reaction.** To survive a lock it must be written
  to the store, and a write that depends on a decryption outcome is the
  channel that fix 1 closes. A counter kept only in memory resets at each
  unlock, and locking on a failed read already limits an attacker to one
  rejection per unlock.
- **Rotation is not deniable.** The only way to change a lattice key is to
  re-create the session. That replaces the slot's public key and shows in
  the next image, so an attacker could force a visible event by causing a
  few failures.

The rules already in place serve the same purpose: refuse on tampering,
lock the session, tell the user. The recommendation fits relay
deployments, where the recipient keeps private state the adversary cannot
image.

## 6. Paper and documentation changes

- **§3 threat model.** States that the adversary may modify the store
  between images, and that this must gain it no distinguishing power.
- **§4 "Active tampering".** Replaces "Reaction attacks". Covers the
  two-record rule and the key binding, and corrects the earlier claim that
  no accept bit reaches the store.
- **Constant-time claim (F17, F18).** Now limited to aarch64 and x86-64-v2
  or later. Flood sampling is not constant-time on older x86-64 or armv7.
- **Budget (F02).** "Decades of continuous cover traffic" was optimistic
  for an idle session's metadata blocks, which age fastest. The text now
  says centuries at human rates and years at maximum throughput.
- **Zeroization.** The implementation section describes the heap-held keys
  and the stack overwrite instead of claiming all copies are zeroized.
- **Gaussian model (F04, F06, F09, TP-A, TP-B).** Appendix B.1 notes that
  the implemented samplers approximate the model. The figures quoted there
  come from the audit and were not re-derived by us.
- **Appendices A and C.** Describe the new `open` rule and the new tests.
- **Conclusion.** Its last sentence, on future work, was cut to keep the
  body within 12 pages.
- **README.** New guidance on `Corrupted` at open, key binding, memory
  after lock, target CPU and the re-randomization budget.

## 7. Findings with no bordercrypt action

- **Batch seed reuse (F12).** Bordercrypt draws a fresh seed from the OS on
  every call. The audit states it is unaffected.
- **Stack size (F23).** Key generation needs 660 KiB and encryption
  596 KiB, above the 512 KiB default of iOS secondary threads. The README
  already asks for 8 MiB threads.
- **Flooding and the age channel (TP-D).** The auditors' numbers match the
  paper, and they note the scrub design already handles it.
- **Ciphertext tagging (TP-E).** Stated not to apply to the storage model.
- **Remaining findings.** Library API, documentation, test and dependency
  items, for the pq-rerand maintainers.

## 8. Open items

- **Benchmarks.** The paper's performance figures were measured before the
  stack overwrite and have not been re-run.
- **Other platforms.** The stack scan should be run on aarch64 (macOS, iOS,
  Android) before claiming the result there.
- **pq-rerand fixes.** F22, F13 and F14 need library changes. When they
  land, bump the pin and re-run the scan and the oracle test.
- **Oracle test.** The auditors ask that their F11 test be run against
  bordercrypt's full decryption path. That has not been done; the fix here
  rests on code review and the new tests.

## Update, 29 November 2026 (MASSA-01 draft 2 & `pq-rerand` v0.3.0, branch `popets-final`)

Symbolic Software's draft 2 report reviewed PRs #11–#16 of `pq-rerand`
and marked **26 of 27 findings Fixed** (PR #17 then added the requested
two-out-of-range-coefficients decoder test); only **F11** (the
application-level requirement to hide decryption outcomes) remains Open.

On `popets-final`, `bordercrypt` now pins `pq-rerand` v0.3.0 (`6d9a18ba`),
which resolves all remaining items from Section 8 above:

- **F04–F09, F17, F18, F21 (samplers & constant-time):** exact 29-entry
  base CDT table (TV $2^{-60.97}$ from $D_{\mathbb{Z},3.2}$), pure-integer
  8-digit base-4 flood sampler (zero floating-point instructions on
  x86-64, aarch64, and armv7), branchless NTT/decryption across all
  audited targets. Lemma 6.2 in the paper is now proved directly for
  these exact discrete tables via one-step Hellinger distance (no
  `A-Gauss` assumption).
- **F13, F14, F16 (key hardening & versioning):** `unlock_keyslot`
  verifies `PublicKey::verify_against(&sk)` in constant time in addition
  to the keyslot AAD hash binding; keys carry `FORMAT_VERSION = 1` and
  container format version is bumped to `VERSION = 3`.
- **F11 (single-call decryption & oracle test):** `decrypt_block` now
  passes AES-SIV verification directly into `pq_rerand::decrypt_slot`'s
  single-call zeroized buffer, and `tests/e2e.rs` includes
  `reaction_oracle_probes_leave_no_store_trace` (probing data and both
  metadata blocks across the $q_2/2$ wrap boundary and asserting zero
  stored-byte difference).
- **F22, F23 (stack hygiene & stack size):** `pq-rerand` v0.3.0 keeps all
  keys/ciphertexts/intermediates on the heap and wipes its own sampling
  and encryption frames, fitting in a 16 KiB stack (`bordercrypt`'s
  per-operation 1 MiB `bleached` wrapper is no longer needed;
  `tests/stack_residue.rs` finds zero copies of all four lattice key
  forms and symmetric keys in 3 MiB of dead stack in both test and
  release profiles, and `tests/e2e.rs` confirms operations fit in a
  256 KiB stack).
- **Benchmarks:** all desktop, symmetric-baseline, Android (Firebase Test
  Lab), and iOS (Developer Device Platform XCTest) benchmarks were re-run
  on `pq-rerand` v0.3.0 (`6d9a18ba`) and updated in the paper and READMEs.

> **Anonymity note:** This file (`pq_rerand_audit_note.md`) is for
> maintainers only and names Massa Labs / Symbolic Software; exclude it
> when preparing the anonymized artifact snapshot at
> `anonymous.4open.science`.

## How to check

```
cargo +stable test --features forensics
cargo +stable test --release --features forensics --test stack_residue
cargo +stable clippy --all-targets --all-features -- -D warnings
```
