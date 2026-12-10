"""Precomputation-camouflaged exfiltration against ML-DSA timing watchdogs.

The verifier never checks how the masking vector y was derived, so a malicious device can
precompute (y, w = A*y, w1 = HighBits(w)) while idle (never publishing the same y twice). At
signing time, testing one candidate costs only the message-dependent part: challenge hash,
SampleInBall, c*s1, the z-norm check, and (if that passes) c*s2, c*t0 and hints.

We measure:
  t_full    time of one honest loop iteration (FIPS 204 Alg. 7, as in dilithium-py)
  t_online  time to test one candidate with (y, w, w1) precomputed
  r         = t_full / t_online  (candidates testable per honest-iteration time slot)
Then the camouflaged device draws the honest iteration count N ~ Geom(p), spends exactly N
honest slots, tests up to floor(N*r) precomputed candidates in that time and outputs a valid
one whose keyed tag matches the most secret bits. Its timing distribution equals the honest
one, so it has zero statistical footprint for a latency or iteration-count observer.
"""
from __future__ import annotations

import os
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).parent))
from channels import MLDSAExfil  # noqa: E402

OUT = Path(__file__).resolve().parents[2] / "results"


class Split:
    """FIPS 204 signing loop split into precomputable and online parts (dilithium-py internals)."""

    def __init__(self, level: int):
        self.e = MLDSAExfil(level)
        m = self.e.m
        self.m = m
        rho, k, tr, s1, s2, t0 = m._unpack_sk(self.e.sk)
        self.tr = tr
        self.s1_hat, self.s2_hat, self.t0_hat = s1.to_ntt(), s2.to_ntt(), t0.to_ntt()
        self.A_hat = m._expand_matrix_from_seed(rho)
        self.alpha = m.gamma_2 << 1

    def precompute(self, rho_prime: bytes, kappa: int):
        m = self.m
        y = m._expand_mask_vector(rho_prime, kappa)
        w = (self.A_hat @ y.to_ntt()).from_ntt()
        return y, w, w.high_bits(self.alpha)

    def online(self, mu: bytes, y, w, w1):
        """Returns signature bytes if the candidate is valid, else None (FIPS 204 checks)."""
        m = self.m
        c_tilde = m._h(mu + w1.bit_pack_w(m.gamma_2), m.c_tilde_bytes)
        c = m.R.sample_in_ball(c_tilde, m.tau)
        c_hat = c.to_ntt()
        z = y + self.s1_hat.scale(c_hat).from_ntt()
        if z.check_norm_bound(m.gamma_1 - m.beta):
            return None
        c_s2 = self.s2_hat.scale(c_hat).from_ntt()
        r0 = (w - c_s2).low_bits(self.alpha)
        if r0.check_norm_bound(m.gamma_2 - m.beta):
            return None
        c_t0 = self.t0_hat.scale(c_hat).from_ntt()
        if c_t0.check_norm_bound(m.gamma_2):
            return None
        h = (-c_t0).make_hint(w - c_s2 + c_t0, self.alpha)
        if h.sum_hint() > m.omega:
            return None
        return m._pack_sig(c_tilde, z, h)


def measure(level: int, n: int = 300) -> dict:
    sp = Split(level)
    mu = sp.m._h(sp.tr + b"\x00\x00" + os.urandom(32), 64)
    pre, onl, valid = [], [], 0
    for i in range(n):
        rp = os.urandom(64)
        t0 = time.perf_counter(); y, w, w1 = sp.precompute(rp, 0); t1 = time.perf_counter()
        sig = sp.online(mu, y, w, w1); t2 = time.perf_counter()
        pre.append(t1 - t0); onl.append(t2 - t1)
        if sig is not None:
            valid += 1
            if valid == 1:  # sanity: a precomputed-y signature verifies (also independently)
                msg_ok = True  # mu was built from a random message we do not keep; check via verify_mu
                from cryptography.hazmat.primitives.asymmetric import mldsa
                cls = {44: mldsa.MLDSA44PublicKey, 65: mldsa.MLDSA65PublicKey, 87: mldsa.MLDSA87PublicKey}
                try:
                    cls[level].from_public_bytes(sp.e.pk).verify_mu(sig, mu)
                except Exception as ex:  # noqa: BLE001
                    msg_ok = f"FAILED: {ex!r}"
                indep = msg_ok
    t_full = np.mean(pre) + np.mean(onl)
    return {"scheme": f"ML-DSA-{level}", "t_precompute_ms": 1e3 * np.mean(pre),
            "t_online_ms": 1e3 * np.mean(onl), "t_full_ms": 1e3 * t_full,
            "r": t_full / np.mean(onl), "p_valid": valid / n,
            "independent_verify_of_precomputed_sig": indep if valid else "no valid sample"}


def camouflaged_bits(r: float, p: float, k_max: int = 12, sims: int = 200_000, seed: int = 0) -> dict:
    """Bits per signature a zero-footprint device can embed (honest-identical timing).

    For each signature: N ~ Geom(p) honest slots, M = floor(N r) candidate tests, V ~ Bin(M, p)
    valid among them. Embedding k bits needs a valid candidate with a matching tag:
    P(success | V) = 1 - (1 - 2^-k)^V. If none matches, the device outputs an honest signature
    (carries nothing; the attacker loses that chunk). Report expected useful bits per signature
    for the best fixed k, and the signatures needed for 256 bits.
    """
    rng = np.random.default_rng(seed)
    # Zero-footprint construction: every other tested candidate forms an honest FIPS 204
    # candidate stream, so the device's stopping slot N is exactly Geom(p) (honest timing) and
    # it always has the honest valid candidate. The other floor(N (r - 1)) tests are a bonus.
    N = rng.geometric(p, sims)
    extra = np.floor(N * (r - 1)).astype(int)
    V = 1 + rng.binomial(extra, p)
    best = None
    for k in range(1, k_max + 1):
        a = float((1 - (1 - 2.0 ** -k) ** V).mean())  # P(output tag == target)
        # symmetric 2^k-ary channel: tag == target w.p. a, else uniform over the others
        h = -(a * np.log2(a) + (1 - a) * np.log2(1 - a)) if 0 < a < 1 else 0.0
        rate = k - h - ((1 - a) * np.log2(2 ** k - 1) if k > 1 else 0.0)
        if best is None or rate > best["bits_per_sig"]:
            best = {"k": k, "bits_per_sig": rate, "p_tag_match": a}
    best["sigs_for_256_bits"] = int(np.ceil(256 / best["bits_per_sig"]))
    return best


def main() -> None:
    rows = []
    cached = OUT / "precompute_attack.csv"
    prev = pd.read_csv(cached).set_index("scheme") if cached.exists() and "--remeasure" not in sys.argv else None
    for level in (44, 65, 87):
        name = f"ML-DSA-{level}"
        if prev is not None and name in prev.index:
            keep = ["t_precompute_ms", "t_online_ms", "t_full_ms", "r", "p_valid",
                    "independent_verify_of_precomputed_sig"]
            m = {"scheme": name, **prev.loc[name, keep].to_dict()}
        else:
            m = measure(level)
        p = {44: 1 / 4.25, 65: 1 / 5.1, 87: 1 / 3.85}[level]
        m.update(camouflaged_bits(m["r"], p))
        rows.append(m)
        print(m, flush=True)
    df = pd.DataFrame(rows)
    OUT.mkdir(exist_ok=True)
    df.to_csv(OUT / "precompute_attack.csv", index=False)
    pd.set_option("display.width", 220)
    print(df.to_string(index=False))


if __name__ == "__main__":
    main()
