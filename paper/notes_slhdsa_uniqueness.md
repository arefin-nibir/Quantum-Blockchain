# SLH-DSA uniqueness given R, and the abort-channel bound

Draft theorem + proof for the "which schemes can be made exfiltration-proof" section.
Empirical support: `code/exfil/slhdsa_unique.py` (`results/slhdsa_uniqueness.csv`,
`results/slhdsa_abort_channel.csv`). Notation follows FIPS 205.

## Setup

An SLH-DSA signature is `σ = (R, σ_FORS, σ_HT)`. Verification computes
`digest = H_msg(R, PK.seed, PK.root, M)`, parses `(md, idx_tree, idx_leaf)` from `digest`,
reconstructs a FORS public key `pk_FORS` from `σ_FORS` and `md`, and accepts iff the hypertree
signature `σ_HT` carries `pk_FORS` up to `PK.root`. All of `H_msg`, the FORS node hashes `F/H`,
the WOTS+ chains, and the tree hashes are instances of one tweakable hash family `Th`, each call
tweaked by a unique address `ADRS`.

In the commit–reveal anti-exfil protocol (`antiexfil.py`), `R` is pinned to `H(r_d ‖ ρ)` with
`r_d` committed by the device before the host sends `ρ`; neither party controls `R`, and in
particular the device cannot grind it. So we analyse a signer that holds `SK` and must produce a
valid signature **for a given, externally fixed `R`**.

## Theorem (computational uniqueness given R)

Fix `PK`, a message `M`, and a randomizer `R`. If an adversary holding `SK` outputs two distinct
signatures `σ = (R, σ_FORS, σ_HT)` and `σ' = (R, σ'_FORS, σ'_HT)` that both verify under `PK` for
`M`, then one can extract, in linear time, either a collision or a second preimage for the
tweakable hash `Th`.

Equivalently: under the (SM-)TCR / ITSR assumptions that FIPS 205 already relies on for EUF-CMA,
the valid signature for each `(PK, M, R)` is unique except with negligible probability. The
honest signer, which derives every component deterministically from `SK` and the address
schedule, realises that unique value (verified byte-for-byte in `slhdsa_unique.py`).

## Proof

`R` and `M` fix `digest` and hence `(md, idx_tree, idx_leaf)`; both signatures use the same FORS
keypair and the same hypertree leaf. Since `σ ≠ σ'` but share `R`, they differ in `σ_FORS` or
`σ_HT`. Walk the verification DAG, which is identical for both (same addresses), from the leaves
toward `PK.root`.

1. **Both reach the same root.** Verification accepts both, so both recompute `PK.root` at the
   top node. Thus for every node on the path there exist two input tuples to the *same* `Th`
   instance (same `ADRS`) whose outputs agree at the parent.

2. **Descend to the first disagreement.** `σ ≠ σ'` means some node input differs between the two.
   Let `v` be a highest node (closest to the root) where the two inputs to its `Th` call differ
   while the outputs still agree (such a `v` exists: inputs differ somewhere below, outputs agree
   at the root). At `v` we have `x ≠ x'` with `Th_ADRS(x) = Th_ADRS(x')` — a **collision** in
   `Th` at address `ADRS`.

3. **The leaf case is a second preimage.** If the disagreement first appears at a revealed FORS
   secret value or a WOTS+ chain start — a value the honest scheme defines as `PRF(SK.seed, ADRS)`
   or a fixed chain input — then the adversary presented `x'` with `Th_ADRS(x') = Th_ADRS(x)` for
   the honest `x`, a **second preimage**.

Either way a collision / second preimage for `Th` is extracted by comparing the two verification
transcripts, in time linear in the signature size. ∎

**Remark (contrast with ML-DSA and Falcon).** ML-DSA reveals only `z = y + c·s₁`; the masking `y`
is never exposed, so there is no verifier-checkable node where a deviation must collide — the
precomputation channel lives exactly in that unobserved freedom (see `countermeasure.py`).
Falcon's signature is a short vector `(s₁, s₂)` with `s₁ = H(salt‖M) − s₂·h`; many valid short
vectors exist per `(salt, M)`, so pinning the salt leaves a selection channel (policed only by
timing). SLH-DSA is special because its entire signature is a hash-path opening whose every node
is re-executed by the verifier.

## Corollary (abort channel) and its bound

Once `R` is pinned and the signature is unique, the only remaining degree of freedom is **whether
to emit the signature at all**. Model one session as the signer choosing `emit` or `abort`; the
host grants at most `t` retries before raising an alarm.

- Per *accepted* signature the signer can encode at most which retry index finally succeeded,
  i.e. one of `t+1` outcomes: capacity `≤ log₂(t+1)` bits (0 bits when `t = 0`).
- Every abort is an observable event (a refused or repeated request), so this channel is not
  covert: a host that logs the abort rate `α` detects any device aborting more than the honest
  baseline, and can cap `α` by policy. Driving usable capacity toward 0 costs only `t = 0`
  (no retries) or a fixed small `t` with an abort-rate alarm.

Hence, with commit–reveal fixing `R` and a `t = 0` (or alarmed small-`t`) host policy, SLH-DSA
has **zero covert subliminal capacity** — the unique NIST signature standard for which a
black-box host protocol achieves this without key escrow.

## What the code shows (not a proof, but consistent with it)

| Check (`slhdsa_unique.py`, shake_128f) | Result |
|---|---|
| same `(SK, R, M)` across fresh signer objects → byte-identical σ | True |
| flipping one bit of `R` changes the FORS+HT body (new indices) | True |
| single-byte perturbations of the non-`R` body that still verify | 0 / 64 |

The first line is the honest signer realising the unique value; the third is consistent with no
cheap neighbouring valid signature (any deviation must hit the collision/second-preimage barrier
of the theorem).
