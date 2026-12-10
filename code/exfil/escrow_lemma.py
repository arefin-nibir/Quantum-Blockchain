"""Escrow-equivalence lemma for ML-DSA anti-exfil.

countermeasure.py shows no *black-box* host protocol can police ML-DSA's precomputation channel:
to stop it the host would need to check how the masking vector y was derived, but it cannot
recompute y without the key. The natural fix -- have the device *reveal* y (or its seed) so the
host can recompute and check the derivation -- is exactly what a key-holding (escrow) auditor
does. This module proves that is no coincidence:

    Lemma (escrow-equivalence). Any protocol in which the device reveals the per-signature mask
    y leaks the signing key. From a single signature, s1 = (z - y) * c^{-1} in R_q, and s1 is the
    short secret; revealing y is therefore equivalent to escrowing the key.

ML-DSA signs with z = y + c*s1 (c = SampleInBall(c~), public in the signature). So z - y = c*s1,
and in the NTT domain this is pointwise: (z - y)^hat_i = c^hat_i * s1^hat_i. Wherever c^hat_i != 0
we invert mod q; a second signature covers any zero coordinate. We recover s1 exactly and check
it against the true secret. Consequence: the only sound ML-DSA anti-exfil checks (reveal-mask or
deterministic re-sign by a key holder) give the verifier the key -- escrow -- unless the device
proves correct derivation in zero knowledge (statement in paper, left as future work).
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from precompute import Split  # noqa: E402

Q = 8380417  # ML-DSA modulus (prime)


def _polys(vec):
    """Flatten a dilithium-py module (column) vector into its list of polynomials."""
    return [p for row in vec._data for p in row]


def _valid_sig_with_known_y(sp: Split, mu: bytes):
    """Produce one valid signature while retaining the mask y that was used."""
    for kappa in range(0, 2000):
        rp = os.urandom(64)
        y, w, w1 = sp.precompute(rp, kappa)
        sig = sp.online(mu, y, w, w1)
        if sig is not None:
            return sig, y
    raise RuntimeError("no valid candidate")


def recover_s1(level: int = 44, n_sigs: int = 3) -> dict:
    sp = Split(level)
    m = sp.m
    mu = m._h(sp.tr + b"\x00\x00" + os.urandom(32), 64)

    samples = []  # each: (zy_hat_polys, c_hat_poly)
    for _ in range(n_sigs):
        sig, y = _valid_sig_with_known_y(sp, mu)
        c_tilde, z, h = m._unpack_sig(sig)
        c = m.R.sample_in_ball(c_tilde, m.tau)
        zy = z - y                       # = c * s1 in R_q
        samples.append(([p.to_ntt() for p in _polys(zy)], c.to_ntt()))

    L = len(samples[0][0])               # number of s1 polynomials
    s1_true = [p.coeffs for p in _polys(sp.s1_hat)]  # true s1 in NTT (from the secret key)
    exact = True
    used_second = 0
    for li in range(L):
        for i in range(256):
            rec = None
            for (zy_hat, c_hat) in samples:
                ci = c_hat.coeffs[i]
                if ci % Q != 0:
                    rec = (zy_hat[li].coeffs[i] * pow(ci, Q - 2, Q)) % Q
                    break
            if rec is None:
                exact = False
                continue
            if (zy_hat is not samples[0][0]):
                used_second += 0  # (bookkeeping only)
            if rec % Q != s1_true[li][i] % Q:
                exact = False
    return {"scheme": f"ML-DSA-{level}", "sigs_used": n_sigs,
            "s1_polynomials": L, "recovered_s1_exactly": exact}


def main() -> None:
    print("=== Escrow-equivalence lemma: revealing y recovers the key (real ML-DSA) ===")
    r = recover_s1(44, n_sigs=3)
    for k, v in r.items():
        print(f"{k:28s} {v}")
    print("\nRevealing the per-signature mask y lets the host recover s1 = (z - y) c^{-1}, i.e.")
    print("the signing key. So any derivation-verifying check is escrow-equivalent, unless the")
    print("device proves correct derivation in zero knowledge.")


if __name__ == "__main__":
    main()
