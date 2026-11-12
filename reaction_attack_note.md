# The reaction attack on pq-rerand (arXiv:2608.21986) and bordercrypt

Revised after co-author review. The first version of this note overstated
the disagreement: every *conclusion* in the original argument was right,
and one claim of the note itself (the "bounded payoff" point) was wrong.
What follows is the agreed position, the one mechanism I would still
describe differently and why it matters for the paper, and the paragraph as
it now stands.

## The citation

Lukasz Olejnik and Bartosz Naskrecki. *AI Grinding for Fun and
Cryptanalysis.* arXiv:2608.21986, August 2026 (cs.CR). Section 4.6, "A
rerandomisable ciphertext answers whether its noise wrapped." The paper
cites the scheme as "two-limb CRT Ring-LWE encryption with exact decryption
and public re-randomization," IACR ePrint 2026/1618; it never uses the name
pq-rerand. Its summary table classifies the result as "Break, conditional
on an observable reaction."

Cited as `\cite{aigrinding}` in §4 of the paper ("Reaction attacks"), in
the README's operational guidance, and in the summary of changes.

## What the attack is

A chosen-ciphertext **reaction attack**, the standard exposure of any
lattice scheme without a CCA transform, made concrete for this scheme:

1. Take one captured ciphertext `(c0, c1)`.
2. Add an integer offset `δ` to one coefficient of `c0` (both limbs), leave
   `c1` unchanged. No re-randomization randomness is chosen or sampled; the
   only requirement is to modify the ciphertext the key holder will
   decrypt.
3. Have the key holder decrypt it and observe one bit: did decryption still
   succeed (the inner authenticated payload verifies) or not? While
   `ν_j + δ` stays below the wrap threshold the centre lift is unchanged and
   decryption succeeds; past it, it fails. The bit is a threshold test on
   the noise coefficient `ν_j`.
4. Binary search on `δ` recovers `ν_j` in about 30 queries; all
   coefficients give the noise vector, hence the secret from
   `c1·s = c0 − ν`. At N = 4096: at most **131,072 adaptive queries from one
   captured ciphertext**.

The authors state the precondition themselves: "The attack is conditional
on the acceptance being observable," and "a recipient exposing no
difference between acceptance and failure admits no oracle." They also note
that returning one generic failure does not help, since the attack only
needs *whether* decryption failed, not why.

## Where we agree

All four conclusions of the original argument hold:

- **No oracle.** bordercrypt's adversary is an offline image adversary
  (§3). Only the owner decrypts a hidden session's blocks, on a device the
  adversary does not control, and nothing in the store reacts to a
  decryption: reads write nothing, a failed authentication returns one
  generic error and changes no stored byte, recovery at `open` rewrites
  only the journal's public constant. A block tampered with between two
  images leaves no accept bit in the next one. The crash suite pins "reads
  do not mutate the container."
- **The AES layer is independent of the lattice key.** `create_session`
  draws the lattice keypair (`pq_keygen()`) and the AES-SIV root key
  (`random_root_key()`) independently, and the keyslot wraps them together
  under the unlock secret. Nothing about the root key follows from the
  lattice key.
- **Login gives no oracle.** Unlocking is an AES-SIV unwrap of the keyslot;
  no lattice ciphertext is involved. Offline guessing of unlock secrets is
  a separate matter, handled by requiring high-entropy secrets.
- **A recovered lattice key kills deniability for that session but not its
  content.** This is the point the first note got wrong (below).

## The one thing I would still phrase differently

The original argument says: to know whether a tampered block decrypts, one
must verify the inner AES-SIV frame; so an attacker able to run the oracle
already has the key.

This gets the mechanism of a reaction attack backwards, and the difference
is what a cryptography reviewer will look for. The attacker never verifies
anything. The *victim* decrypts the tampered block with its own keys, and
the attacker only observes the outcome. The AES-SIV check is not an
obstacle to the attack; it *is* the oracle. So the question the paper must
answer is not "can the attacker compute the accept bit" (it cannot, and it
does not need to) but "can the attacker observe it" (it cannot, by the
threat model and by the fact that no reaction reaches the store). The same
conclusion, reached by the argument that survives review.

Two smaller points: the keys are independent draws, not derived from one
KDF, which is the stronger statement and the one now in the paper; and the
login path does not need discussing, because it is not a path on which the
attack could run at all.

## What the first note got wrong: the payoff

The first note claimed that a recovered lattice key would only give the
adversary "the age channel of that slot," which the daily keyed pass
erases, and that "kills PD" was too strong. That is incorrect, and the
original argument was right.

A reaction attack, if it could run, targets the **hidden** slot (the decoy
keys are obtained by coercion anyway). Whoever holds the hidden slot's
lattice secret key can, without the root key:

- tell a **freshly encrypted** block from a **re-randomized** one: between
  two images a fresh encryption shows up in the age estimator as a
  flood-level jump (≈ 2κ_f), while re-randomized blocks show small ages. A
  fresh block in the hidden column is a hidden write. This is the age
  channel at its strongest, and it is not what the paper's key-holder
  analysis covers (that analysis is a *decoy* key holder watching other
  columns through shared re-randomization);
- before the owner's first keyed pass, tell the session's written blocks
  from format-time filler in a **single** image: filler was encrypted under
  the slot's pre-`create_session` key, so its recovered noise is uniform
  modulo q₂ rather than Gaussian (documented at `noise_sq_distance` in
  `src/crypto.rs`).

So the loss would be the hidden session's **existence**, which is what
plausible deniability protects, and the daily pass does not repair it (the
lattice key stays valid until the slot is re-created). What stays safe is
**content**: the per-block AES-SIV keys derive from the independent root
key. "They kill PD but the underlying AES persists" is exactly right. The
paper, the README and the summary of changes now say so.

## The lock-the-session rule

The suggestion to lock (wipe) the session on a failed read is correct and
complementary to the no-rewrite rule, and it is now in the paper and the
README:

- **Never rewrite a block because a read failed.** This protects the stored
  bytes against the image adversary: a rewrite would make the next image
  correlate with the decryption outcome (changed if rejected, changed only
  by cover if accepted), which is a noisy oracle across image pairs. With
  no rewrite, whether a stripe changed between images is independent of
  the outcome.
- **Lock the session on a failed read.** This does not remove an oracle
  from a *live* observer (the lockout is itself observable), but it makes
  every rejected query cost a user-visible lockout and a re-entry of the
  hidden secret. A search that minimises rejections still needs at least
  one per coefficient, so at N = 4096 that is thousands of lockouts for one
  key. A live observer is outside the threat model in any case, and one
  that can watch the hidden session being used already learns its
  existence without any lattice cryptanalysis.

## Update, November 2026

The claim below that no accept bit reaches the store was wrong for the two
metadata blocks: `open` used to fall back to the surviving length record,
which let the outcome choose the stripe the next append rewrites. `open`
now requires both records to authenticate, and the paper paragraph was
rewritten as "Active tampering". See `pq_rerand_audit_note.md`.

## The paragraph as it stood in October (§4, "Reaction attacks")

> Public re-randomizability is malleability by design: pq-rerand is IND$
> but not IND-CCA. Olejnik and Naskrecki [19] turn this into key recovery.
> The attacker adds an offset to one coefficient of c₀ in a captured
> ciphertext, has the key holder decrypt it, and observes one bit: whether
> decryption still succeeds. That bit is a threshold test on one noise
> coefficient, and a binary search per coefficient (at most 131,072
> adaptive queries at N=4096) recovers the secret key. The attack therefore
> needs an *online oracle*: a party that decrypts attacker-chosen
> ciphertexts and reveals whether each was accepted. bordercrypt offers
> none. Only the owner decrypts a hidden session's blocks, the adversary of
> §3 sees the store offline, and a decryption leaves no trace in the store
> (reads write nothing; a failed authentication returns one generic error
> and changes no byte; recovery rewrites only the journal's public
> constant), so a block tampered with between two images yields no accept
> bit in the next one. The application must keep it so by treating a
> failed read as tampering: never rewrite the block, since a rewrite would
> correlate the next image with the outcome, and lock the session, so that
> even a live observer (outside our model) pays a user-visible lockout per
> rejected query. Were the key nevertheless recovered, the loss would be
> that session's existence, since its key holder can tell fresh
> encryptions in its column from re-randomized blocks, but not its
> content: the per-block AES-SIV keys derive from a root key drawn
> independently of the lattice key (§5).
