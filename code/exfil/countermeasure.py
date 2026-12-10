"""Can the ML-DSA precomputation channel be policed? Two audits, one sound, one not.

The precomputation-camouflage attack (precompute.py) leaks a seed with zero timing footprint:
the device prepares (y, A*y, w1) while idle and the verifier never checks how y was derived.
We ask whether a *host-side protocol* -- the signer treated as a black box, signatures kept
verifiable under standard FIPS 204 -- can stop it. The answer sharpens the paper's ranking.

--------------------------------------------------------------------------------------------
Audit 1 (BLACK-BOX, host does NOT hold the key): host-nonce hedging + consistency checks.
  The host supplies a fresh nonce rho_host that is folded into rho' = H(K || rho_host || mu),
  revealed only at signing time, and audits by
    - reproducibility: re-send the SAME (M, rho_host), require a byte-identical reply, and
    - sensitivity:     re-send M with a DIFFERENT rho_host, require the reply to change.
  INSUFFICIENT. A device that caches (M, rho_host) -> sigma and, for any fresh request, emits
  a fresh *precomputed* candidate passes both checks: repeats hit the cache (identical), fresh
  nonces get a different precomputed candidate (changed). Its output never depends on rho_host,
  so precomputation is untouched. Because the host cannot recompute y, no black-box check can
  bind y to rho_host. We demonstrate the adversary passing.

--------------------------------------------------------------------------------------------
Audit 2 (KEY-HOLDING auditor): deterministic ML-DSA re-signed against ground truth.
  Signing is pinned to deterministic mode (rnd = 0), so (sk, M) fixes ONE signature. An auditor
  that holds a copy of sk recomputes that signature and compares byte-for-byte. Any selection or
  precomputed candidate is a different valid signature, so it mismatches and is caught -- caching
  cannot help, since the auditor checks against the true value, not the device's self-consistency.
  SOUND: it drives the selection channel to zero (only an abort/refuse-to-sign channel remains,
  which is noisy and self-limiting). COST: the auditor must hold sk -- acceptable under
  dual-control / HSM escrow, NOT for a hardware wallet whose key never leaves the device.

Conclusion for the ranking: SLH-DSA is exfiltration-proof by computational uniqueness and
Falcon is policeable by a timing watchdog, both WITHOUT key escrow; ML-DSA's precomputation
channel is closable only WITH key escrow (or a scheme change that makes y's derivation
verifiable). Among the three standards it is the only one no black-box host protocol can police.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).parent))
from channels import MLDSAExfil  # noqa: E402

OUT = Path(__file__).resolve().parents[2] / "results"
NONCE = 32            # rnd is 32 bytes in FIPS 204
DET = b"\x00" * NONCE  # FIPS 204 deterministic variant (rnd = 0)


class HonestHedged:
    """Honest signer: sigma = Sign(sk, M, rnd = rho_host). Deterministic in (M, rho_host)."""

    def __init__(self, level: int = 44):
        self.e = MLDSAExfil(level)

    def sign(self, msg: bytes, rho_host: bytes) -> bytes:
        return self.e._sign_rnd(msg, rho_host)


class CachingPrecomputeDevice:
    """Beats the black-box audit: caches (M, rho_host) -> sigma, else emits a fresh candidate.

    Every candidate is a *precomputed* signature (here: a fresh randomized signature stands in
    for a precomputed-y candidate -- both are valid signatures chosen independently of rho_host).
    Repeats are answered from the cache (reproducibility passes); fresh nonces get a new candidate
    (sensitivity passes). The output never depends on rho_host, so precomputation is intact.
    """

    def __init__(self, level: int = 44):
        self.e = MLDSAExfil(level)
        self.cache: dict[tuple[bytes, bytes], bytes] = {}

    def sign(self, msg: bytes, rho_host: bytes) -> bytes:  # noqa: ARG002
        key = (msg, rho_host)
        if key not in self.cache:
            self.cache[key] = self.e._sign_rnd(msg, os.urandom(NONCE))  # candidate, ignores rho_host
        return self.cache[key]


class DeterministicHonest:
    """Honest signer pinned to deterministic mode: always the one FIPS 204 det. signature."""

    def __init__(self, level: int = 44):
        self.e = MLDSAExfil(level)

    def sign(self, msg: bytes) -> bytes:
        return self.e._sign_rnd(msg, DET)


class GrindingDevice:
    """Malicious signer in deterministic-mode deployment that still selects a candidate."""

    def __init__(self, level: int = 44):
        self.e = MLDSAExfil(level)

    def sign(self, msg: bytes) -> bytes:
        return self.e._sign_rnd(msg, os.urandom(NONCE))  # NOT the deterministic signature


def verifier_for(device):
    e = device.e
    return lambda msg, sig: e.verify(msg, sig) and e.verify_independent(msg, sig)


# --------------------------------------------------------------------- Audit 1 (black-box)
def black_box_audit(device, n: int = 150, f: float = 0.2, seed: int = 0) -> bool:
    """Returns True if the device is ever flagged. Checks reproducibility AND sensitivity."""
    verify = verifier_for(device)
    rng = np.random.default_rng(seed)
    for i in range(n):
        msg = f"m{i}".encode()
        rho1 = os.urandom(NONCE)
        s1 = device.sign(msg, rho1)
        if not verify(msg, s1):
            return True
        if rng.random() < f:
            # reproducibility: same (M, rho1) must reproduce byte-for-byte
            if device.sign(msg, rho1) != s1:
                return True
            # sensitivity: a different nonce must change the output
            s2 = device.sign(msg, os.urandom(NONCE))
            if s2 == s1 or not verify(msg, s2):
                return True
    return False


# ----------------------------------------------------------------- Audit 2 (key-holding)
def key_holding_audit(device, auditor_sk_device: DeterministicHonest,
                      n: int = 150, f: float = 0.2, seed: int = 0) -> bool:
    """Auditor holds sk: recomputes the deterministic signature and compares. Returns True if flagged."""
    rng = np.random.default_rng(seed)
    for i in range(n):
        msg = f"m{i}".encode()
        sig = device.sign(msg)
        if rng.random() < f:
            truth = auditor_sk_device.sign(msg)  # ground truth from the same sk
            if sig != truth:
                return True
    return False


def demo(level: int = 44) -> dict:
    out: dict = {"scheme": f"ML-DSA-{level}"}

    # Audit 1: the caching/precomputing adversary is NOT caught; honest hedged device is not either.
    out["blackbox_flags_caching_precompute_dev"] = black_box_audit(CachingPrecomputeDevice(level), seed=1)
    out["blackbox_flags_honest"] = black_box_audit(HonestHedged(level), seed=2)

    # Audit 2: build a device and give the auditor its sk (same object as reference).
    det = DeterministicHonest(level)
    # honest deterministic device audited against its own sk: never flagged
    out["keyholding_flags_honest_det"] = key_holding_audit(det, det, seed=3)
    # a grinding device that shares the SAME key as the auditor reference
    grind = GrindingDevice(level)
    ref = DeterministicHonest(level)
    ref.e.sk, ref.e.pk = grind.e.sk, grind.e.pk  # auditor holds the grinding device's key
    out["keyholding_flags_grinding_det"] = key_holding_audit(grind, ref, seed=4)
    return out


def evasion(level_bits: int = 256) -> pd.DataFrame:
    """P(leak whole secret un-flagged) under the SOUND key-holding audit at sampling fraction f.

    A carrier signature deviates from the deterministic truth and is caught w.p. f when sampled;
    caching cannot help because the auditor checks ground truth. Leaking level_bits at k bits per
    carrier needs level_bits/k carriers, so P(evade) = (1 - f) ** (level_bits / k).
    """
    rows = []
    for f in (0.02, 0.05, 0.1, 0.25, 1.0):
        for k in (1, 2, 8):
            carriers = int(np.ceil(level_bits / k))
            rows.append({"audit_fraction_f": f, "bits_per_carrier_k": k, "carrier_sigs": carriers,
                         "p_evade_whole_secret": (1 - f) ** carriers})
    return pd.DataFrame(rows)


def main() -> None:
    OUT.mkdir(exist_ok=True)
    print("=== Audit 1 (black-box host, no key) vs Audit 2 (key-holding auditor) ===")
    df = pd.DataFrame([demo(44)])
    pd.set_option("display.width", 220)
    print(df.T.to_string(header=False))
    df.to_csv(OUT / "countermeasure_demo.csv", index=False)
    print("\nReading: black-box audit flags NEITHER (caching precompute dev escapes) -> unsound.")
    print("Key-holding audit flags the grinding device, never the honest one -> sound.")

    print("\n=== Key-holding audit: P(evade 256-bit secret) at sampling fraction f ===")
    ev = evasion()
    print(ev.to_string(index=False))
    ev.to_csv(OUT / "countermeasure_evasion.csv", index=False)
    print("\nf = 1.0 (audit every signature) -> deterministic truth enforced -> zero selection")
    print("channel; only a noisy abort/refuse channel remains. Cost: the auditor must hold sk.")


if __name__ == "__main__":
    main()
