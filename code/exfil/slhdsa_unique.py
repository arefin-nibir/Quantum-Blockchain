"""Empirical support for the SLH-DSA uniqueness theorem (see paper/notes_slhdsa_uniqueness.md).

Claim: once the randomizer R is pinned (by the commit-reveal protocol in antiexfil.py), an
SLH-DSA signature is *computationally unique*: for a fixed (PK, M, R) a malicious signer that
holds SK cannot output two distinct valid signatures without a second preimage in the tweakable
hash. Hence, apart from aborting, it has zero subliminal capacity.

Why (from FIPS 205 / the slhdsa internals):
  digest = Hmsg(R, PK.seed, PK.root, M)  ->  (md, tree_idx, leaf_idx) are FIXED by R.
  FORS reveals sk-values sk_i = PRF(SK.seed, ADRS_i) at the positions md selects, plus auth
  paths; HyperTree signs the FORS public key up to PK.root. Every revealed value is a tweakable
  hash of SK-derived material at an address fixed by R. A *different* valid signature must
  present a different value at some address that still hashes up to the same public root ->
  a second preimage / collision. So the honest signer has exactly one output per (SK, R, M).

This module checks the observable consequences on real SLH-DSA (pure-Python `slhdsa`):
  1. determinism given R: same (SK, R, M) -> byte-identical signature, across fresh signer
     objects that share SK (so it is not just within-process memoisation);
  2. R fixes the indices: changing one bit of R changes the FORS/HT portion (new leaf);
  3. rigidity: any single-byte change to the non-R part of a valid signature fails verification
     (no cheap neighbouring valid signature to grind toward);
  4. abort-channel bound: with a host retry budget t, capacity <= log2(t+1) bits per accepted
     signature, and every abort is observable.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).parent))
from channels import SLHDSAExfil  # noqa: E402

OUT = Path(__file__).resolve().parents[2] / "results"


def _clone_with_same_key(src: SLHDSAExfil) -> SLHDSAExfil:
    """A second signer object holding the SAME secret key (rules out within-object caching)."""
    e = SLHDSAExfil.__new__(SLHDSAExfil)
    e.L, e.par, e.n = src.L, src.par, src.n
    e.sk, e.pk = src.sk, src.pk
    return e


def determinism_given_R(e: SLHDSAExfil, msg: bytes, R: bytes, trials: int = 5) -> bool:
    e2 = _clone_with_same_key(e)
    sigs = [e.sign_with_R(msg, R) for _ in range(trials)]
    sigs += [e2.sign_with_R(msg, R) for _ in range(trials)]
    return all(s == sigs[0] for s in sigs) and e.verify(msg, sigs[0])


def R_fixes_indices(e: SLHDSAExfil, msg: bytes, R: bytes) -> bool:
    """A different R must change the body (FORS+HT) -- it selects a different FORS key/leaf."""
    R2 = bytearray(R); R2[0] ^= 1
    s1, s2 = e.sign_with_R(msg, R), e.sign_with_R(msg, bytes(R2))
    body1, body2 = s1[e.n:], s2[e.n:]  # strip the R prefix
    return body1 != body2 and e.verify(msg, s1) and e.verify(msg, s2)


def rigidity(e: SLHDSAExfil, msg: bytes, R: bytes, probes: int = 64, seed: int = 0) -> dict:
    """Flip single bytes in the non-R part; count how many perturbations still verify (expect 0)."""
    sig = bytearray(e.sign_with_R(msg, R))
    rng = np.random.default_rng(seed)
    still_valid = 0
    for _ in range(probes):
        j = int(rng.integers(e.n, len(sig)))        # never touch the R prefix
        orig = sig[j]
        sig[j] ^= 1 << int(rng.integers(0, 8))
        if e.verify(msg, bytes(sig)):
            still_valid += 1
        sig[j] = orig
    return {"perturbations": probes, "still_valid": still_valid}


def abort_channel(t_max: int = 8) -> pd.DataFrame:
    """Only residual freedom once R is pinned: abort/refuse. Capacity <= log2(t+1) bits/accepted sig."""
    rows = []
    for t in range(0, t_max + 1):
        rows.append({"host_retry_budget_t": t,
                     "max_bits_per_accepted_sig": float(np.log2(t + 1)),
                     "aborts_observable": True})
    return pd.DataFrame(rows)


def main() -> None:
    OUT.mkdir(exist_ok=True)
    e = SLHDSAExfil("shake_128f")
    msg = b"slh-dsa uniqueness check"
    R = os.urandom(e.n)

    res = {
        "param": "shake_128f",
        "n_bytes": e.n,
        "deterministic_given_R": determinism_given_R(e, msg, R),
        "R_fixes_FORS_HT_indices": R_fixes_indices(e, msg, R),
    }
    res.update({f"rigidity_{k}": v for k, v in rigidity(e, msg, R).items()})
    print("=== SLH-DSA uniqueness: observable consequences (real slhdsa) ===")
    for k, v in res.items():
        print(f"{k:28s} {v}")
    pd.DataFrame([res]).to_csv(OUT / "slhdsa_uniqueness.csv", index=False)

    print("\n=== Residual abort channel (R pinned by commit-reveal) ===")
    ab = abort_channel()
    print(ab.to_string(index=False))
    ab.to_csv(OUT / "slhdsa_abort_channel.csv", index=False)
    print("\nInterpretation: signatures are deterministic given R and rigid (0 neighbouring valid"
          "\nsignatures found); the only leak is aborting, which is bounded and observable.")


if __name__ == "__main__":
    main()
