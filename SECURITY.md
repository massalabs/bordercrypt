# Security policy

`bordercrypt` is research-grade software. It has an extensive test suite
(including exhaustive power-loss fault injection) and a companion paper with
security reductions, but **neither `bordercrypt` nor its cryptographic
foundation `pq-rerand` has received a third-party audit yet**. Do not rely
on it to protect people at risk until that changes.

## Reporting a vulnerability

Please report suspected vulnerabilities privately to **dv@massa.net** —
do not open a public issue for anything you believe is exploitable.
You should receive an acknowledgment within a few days. Coordinated
disclosure is appreciated; we will credit reporters unless they prefer
otherwise.

Reports that are especially valuable:

- deniability leaks: any way an at-rest container image (or a sequence of
  images) reveals more than the documented changed-stripe channel;
- crash-consistency violations: a power-loss schedule the journal's
  recovery mishandles (the fault model is documented in
  `src/journal.rs` and `tests/crash.rs`);
- unlock oracles: any observable difference between wrong secret, dummy
  slot, and corrupted keyslot;
- memory hygiene: key or plaintext material that outlives its use
  unzeroized.

## Scope notes

Availability under raw-store vandalism, container-existence hiding,
rollback protection, and live compromise of an unlocked device are
explicitly out of scope (see the README and paper threat model).
