"""Cost of the anti-exfil protocols on a hardware-wallet / HSM-class device (next-step 5).

Commit-reveal (SLH-DSA, Falcon), per signature, on top of the ordinary signing cost:
  round-trips : +1  (device -> host commit C = H(r_d); host -> device nonce rho; device opens r_d)
  device work : one PRF to draw r_d, one hash H(r_d||rho) to derive the pinned randomness
  host work   : two hashes -- H(r_d) to open the commit, H(r_d||rho) to recompute the field
  bandwidth   : +|C| + |rho| + |r_d| = 3 * 32 B = 96 B  (commit, nonce, opening)
The pinned public-randomness field (SLH-DSA R, n bytes; Falcon salt, 40 B) is already part of the
signature, so it is not extra. Hashes are SHAKE-256 over < 100 B: microseconds, negligible beside
one lattice/hash signing operation. The real cost is the extra round trip's latency.

ML-DSA has no commit-reveal fix (see escrow_lemma.py). Its options cost:
  key-holding audit : the auditor re-signs a sampled fraction f, so +f signing ops per signature
                      amortized, and it must hold sk (escrow).
  ZK derivation     : +1 zero-knowledge proof per signature that y = ExpandMask(H(r_d||rho),kappa)
                      and c~ used w1 = HighBits(A y); a hash-relation proof -- qualitative here.

This module measures real signature sizes and prints the overhead as bytes and as a fraction.
"""
from __future__ import annotations

import sys
import time
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).parent))
from channels import FalconExfil, MLDSAExfil, SLHDSAExfil  # noqa: E402

OUT = Path(__file__).resolve().parents[2] / "results"
COMMIT = 32  # H output / r_d / rho sizes (bytes)


def sig_size_slh() -> tuple[int, int]:
    e = SLHDSAExfil("shake_128f")
    sig = e.sign_honest(b"size")
    return len(sig), e.n


def sig_size_falcon() -> int:
    e = FalconExfil(512)
    return len(e.sign_honest(b"size"))


def sig_size_mldsa(level: int) -> int:
    e = MLDSAExfil(level)
    sig, _ = e.sign_honest(b"size")
    return len(sig)


def mldsa_sign_time(level: int, n: int = 20) -> float:
    e = MLDSAExfil(level)
    t0 = time.perf_counter()
    for i in range(n):
        e.sign_honest(f"t{i}".encode())
    return (time.perf_counter() - t0) / n


def main() -> None:
    OUT.mkdir(exist_ok=True)
    slh_sz, slh_n = sig_size_slh()
    fal_sz = sig_size_falcon()
    cr_bytes = 3 * COMMIT  # commit + nonce + opening

    rows = []
    # commit-reveal schemes
    for name, sz, pinned in [("SLH-DSA-128f", slh_sz, slh_n), ("Falcon-512", fal_sz, 40)]:
        rows.append({"scheme": name, "mechanism": "commit-reveal",
                     "added_round_trips": 1, "device_hashes": 2, "host_hashes": 2,
                     "added_bytes": cr_bytes, "sig_bytes": sz,
                     "overhead_pct_of_sig": round(100 * cr_bytes / sz, 2),
                     "needs_escrow": False, "pinned_field_bytes": pinned})
    # ML-DSA options
    for level in (44, 65, 87):
        sz = sig_size_mldsa(level)
        t = mldsa_sign_time(level)
        for f in (0.1, 1.0):
            rows.append({"scheme": f"ML-DSA-{level}", "mechanism": f"key-holding audit f={f}",
                         "added_round_trips": 0, "device_hashes": 0,
                         "host_hashes": 0, "added_bytes": 0, "sig_bytes": sz,
                         "overhead_pct_of_sig": 0.0, "needs_escrow": True,
                         "auditor_resign_ms_per_sig": round(1e3 * f * t, 2)})
        rows.append({"scheme": f"ML-DSA-{level}", "mechanism": "ZK derivation proof",
                     "added_round_trips": 0, "device_hashes": 0, "host_hashes": 0,
                     "added_bytes": "1 ZK proof/sig (hash-relation; not instantiated)",
                     "sig_bytes": sz, "overhead_pct_of_sig": None, "needs_escrow": False})

    df = pd.DataFrame(rows)
    pd.set_option("display.width", 240)
    print("=== Anti-exfil protocol cost per signature ===")
    print(df.to_string(index=False))
    df.to_csv(OUT / "protocol_cost.csv", index=False)
    print(f"\nCommit-reveal adds 1 round trip + {cr_bytes} B (commit/nonce/opening) + a few SHAKE")
    print("hashes (microseconds). For SLH-DSA/Falcon the overhead is a small fraction of the")
    print("signature; the dominant cost is the extra round-trip latency, not compute.")


if __name__ == "__main__":
    main()
