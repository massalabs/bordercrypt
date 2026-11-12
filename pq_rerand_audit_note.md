# pq-rerand audit (MASSA-01, draft 1): what concerns bordercrypt

Source: `~/Downloads/massa-01-draft1.pdf`, Symbolic Software's draft audit
of pq-rerand (Nov 7, 2026): 27 findings (2 High, 2 Medium, 11 Low, 12 Info)
and 5 theory points. Bordercrypt pins a pq-rerand revision whose source is
byte-identical to the audited one, so every library finding applies as is.

Status: the three code fixes and the paper changes below are implemented
(see "What was done" at the end).

The report names Massa Labs and Bordercrypt, so it cannot be cited in the
anonymous submission. Paper changes have to stand on their own content.

## Needs a code fix and a paper change

### 1. Metadata fallback leaks the accept bit (F11, High)

- `Volume::open` takes the newest metadata record that authenticates, and
  the next append writes the *other* metadata stripe (`src/session.rs`,
  `meta_next = 1 - block`). Confirmed in the code.
- If the adversary tampers with the newer record, acceptance or rejection
  decides which of stripes 0 and 1 the next append rewrites. That shows in
  the next image through the changed-stripe set.
- The §4 "Reaction attacks" paragraph says a tampered block "yields no
  accept bit in the next one". That is false for metadata blocks.
- The auditors rate the likelihood low for bordercrypt: a rejected probe is
  overwritten by the next append, so each probe gives one answer, and the
  attack needs thousands of rejections on one ciphertext. If the adversary
  corrupts the other record to preserve the probe, the volume fails to open
  and the owner is alerted.
- **Fix:** commits are journaled, so a metadata record that fails to
  authenticate means tampering or media failure. `open` could refuse
  instead of falling back. This removes the channel but gives up the
  damaged-journal fallback. Decision needed.
- **Paper:** restrict the "no trace" claim to data blocks, describe the
  metadata case and its fix.

### 2. Substituted public keys identify the writer (F13, Medium)

- All public keys, including the session's own, are read from the
  unauthenticated header and never checked against the secret key.
- An adversary who replaces them between two images can decrypt the
  writer's fresh block and see fresh noise in exactly one column. Every
  other column keeps its old noise plus a small increment, and a cover tick
  re-randomizes all columns. So a write is told apart from a cover tick and
  the writing slot is named. This defeats attribution hiding against an
  adversary with write access.
- **Fix:** at `open` and before each pass, check the stored public key
  against the secret key and refuse to write on mismatch. The auditors also
  suggest a hash of the whole key table inside the keyslot (keyslot format
  change). They advise refusing rather than wiping, because a wipe is
  visible in the next image.
- **Paper:** the threat model never says whether the adversary may modify
  the store between images. It should, and should state this check.

### 3. Secret key stays on the stack after lock (F22, High)

- In a lifecycle test modeled on bordercrypt (unlock, read four blocks,
  lock), one full limb of the hidden key was still on the thread stack. One
  limb determines the key.
- With the lattice key an adversary distinguishes fresh writes from
  re-randomizations across images: existence deniability is lost, content
  is not.
- A planted crafted ciphertext makes decryption return the negated secret
  key, so decryption output is key material too.
- `SECURITY.md` puts memory hygiene in scope. The paper says "key material
  is zeroized on drop" (§4) and "copied secrets are zeroized" (§8).
- **Fix:** mostly in pq-rerand. On the bordercrypt side, keep the secret
  key boxed on the heap so it is never moved, and bump the pin once the
  library is fixed.
- **Paper:** soften both zeroization sentences until the stack scan passes.

## Paper or README mention only

- **Re-randomization budget (F02).** Nothing counts re-randomizations, and
  an idle slot's two metadata blocks age fastest (half the combined rate of
  appends and cover ticks). The auditors compute about 4 years at sustained
  desktop maximum throughput with equal cover, and centuries at human
  rates. §4 says "decades of continuous cover traffic", which is optimistic
  for the metadata blocks. One sentence, noting that the owner's keyed pass
  resets the count.
- **Sampler deviations (F04, F06, F09, TP-A, TP-B).** The implemented
  samplers differ from ideal Gaussians: about 2^-50 statistical distance
  per narrow sample, flood probabilities off by up to 0.4% in places, one
  outlier at 2^-39 per encryption. Correctness and the budget still hold.
  The Gaussian modelling assumption in Appendix B.1 should say the
  implementation approximates the model to these tolerances.
- **Constant-time claim (F17, F18).** "Samplers are constant-time" holds on
  Apple aarch64 and x86-64-v2 or later. It fails for flood sampling on
  baseline x86-64 without SSE4.1 and on armv7. Qualify the sentence in §4
  and add a build note to the README.
- **Stack size (F23).** Key generation needs 660 KiB and encryption
  596 KiB, above the 512 KiB default of iOS secondary threads. The README
  already asks for 8 MiB threads. No change needed.
- **Failure counting (F11 recommendation).** Count authentication failures
  per key and rotate after a small threshold. Bordercrypt has no lattice-key
  rotation short of re-creating the session. A line of future work,
  alongside the lock-on-failure rule.

## No action

- **Batch seed reuse (F12).** The audit states bordercrypt draws a fresh
  seed from the OS on every call and is unaffected.
- **Flooding and the age channel (TP-D).** Their numbers match the paper:
  about 2.2% single-image error, exact flood cancellation across two
  images. They note the scrub design already handles it.
- **Ciphertext tagging (TP-E).** Stated not to apply to the storage model.
- **Remaining findings.** Library API, documentation, test and dependency
  items with no bordercrypt-side consequence.

## What was done

1. **Metadata (F11).** `Volume::open` now refuses with `Corrupted` unless
   both length records authenticate. `Volume::open_degraded` is the
   explicit recovery path. Tests: refused open writes nothing; damage to
   the older record is detected too.
2. **Public keys (F13).** The keyslot AAD now includes a SHA-256 of the
   slot's stored public key, so unlocking a slot whose key was replaced
   fails with the generic `WrongSecret` and nothing is written. This is a
   keyslot format change: containers created before it no longer unlock.
   The key-table hash the auditors suggest was not adopted, because one
   session cannot update another session's keyslot when a slot is created
   or deleted; substituting *other* slots' keys remains a denial of
   service.
3. **Stack residue (F22).** Lattice keys are boxed inside the frame that
   creates them, and every lattice operation runs in an isolated frame
   whose stack region is overwritten afterwards (`crypto::bleached`).
   `tests/stack_residue.rs` reproduces the finding on bordercrypt itself:
   before the fix it finds the whole key (about 4,080 of 4,088 windows in
   each of the four forms) after creation and after unlock, use and lock;
   after the fix it finds none, in test and release profiles. Cost: 6 to
   9% per lattice operation. Checked on x86-64 Linux only.
4. **Paper.** §3 states the tampering adversary; §4 "Active tampering"
   replaces "Reaction attacks" and covers the metadata rule and key
   binding; the constant-time, zeroization and budget sentences are
   qualified; Appendix B.1 notes the sampler approximation; Appendices
   A and C describe the new open rule and tests. Body still ends on
   page 12.
5. **README and summary of changes** updated to match.

6. **Root key (beyond the audit).** The same scan, extended to symmetric
   keys, found one copy of the 32-byte AES-SIV root key on the stack after
   unlock and lock in the release profile. The root key is now created
   and unwrapped directly on the heap; the scan finds no copy of it, nor
   of a block key, in test and release profiles. A positive control
   checks that the scanner does find a planted value.

## Declined: failure counting with key rotation (F11 recommendation)

The auditors recommend counting authentication failures per key and
rotating the key after a small threshold. This does not fit bordercrypt:

- **The counter would be a reaction.** To survive a lock it must be written
  to the store, and a write that depends on a decryption outcome is the
  channel the metadata fix closes. A counter kept only in memory resets at
  each unlock, and locking on a failed read already limits an attacker to
  one rejection per unlock.
- **Rotation is not deniable.** The only way to change a lattice key is to
  re-create the session, which replaces the slot's public key and shows in
  the next image. An attacker could force that visible event by causing a
  few failures.

The rules already in place serve the same purpose here: refuse on
tampering, lock the session, tell the user. The recommendation fits relay
deployments, where the recipient keeps private state the adversary cannot
image.

Not done: the paper's benchmark figures were not re-measured after the
stack overwrite.
