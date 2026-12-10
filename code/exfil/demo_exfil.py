"""End-to-end exfiltration demo: leak a 32-byte seed through valid signatures, then recover it.

Outputs results/exfil_demo.csv: per scheme, signatures needed, all signatures verified (also by
an independent implementation where available), and the signing-time overhead.
"""
from __future__ import annotations

import os
import sys
import time
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).parent))
from channels import FalconExfil, MLDSAExfil, SLHDSAExfil, chunk_of  # noqa: E402

OUT = Path(__file__).resolve().parents[2] / "results"


def run_falcon(secret, key):
    f = FalconExfil(512)
    t0 = time.perf_counter(); f.sign_honest(b"warmup"); t_h = time.perf_counter() - t0
    msgs, n = [], 0
    while True:
        n += 1
        msg = os.urandom(32)
        t0 = time.perf_counter(); sig = f.sign_malicious(msg, secret, key); t_m = time.perf_counter() - t0
        assert f.verify(msg, sig), "malicious Falcon signature must verify"
        rec = f.attacker_recover(msg, sig, key)
        if rec is not None:
            return {"scheme": "Falcon-512 (salt)", "sigs_needed": n, "recovered": rec == secret,
                    "all_verify": True, "independent_verify": "n/a",
                    "honest_sign_s": t_h, "malicious_sign_s": t_m}


def run_slhdsa(secret, key, param="shake_128f"):
    s = SLHDSAExfil(param)
    t0 = time.perf_counter(); s.sign_honest(b"warmup"); t_h = time.perf_counter() - t0
    n_chunks = len(secret) // s.n
    got, n, t_m = {}, 0, 0.0
    while len(got) < n_chunks:
        n += 1
        msg = os.urandom(32)
        t0 = time.perf_counter(); sig = s.sign_malicious(msg, secret, key); t_m += time.perf_counter() - t0
        assert s.verify(msg, sig), "malicious SLH-DSA signature must verify"
        i, c = s.attacker_chunk(msg, sig, key, n_chunks)
        got[i] = c
    rec = b"".join(got[i] for i in range(n_chunks))
    return {"scheme": f"SLH-DSA-{param} (R)", "sigs_needed": n, "recovered": rec == secret,
            "all_verify": True, "independent_verify": "n/a",
            "honest_sign_s": t_h, "malicious_sign_s": t_m / n}


def run_mldsa(secret, key, k, level=44):
    m = MLDSAExfil(level)
    th = []
    for _ in range(5):
        t0 = time.perf_counter(); m.sign_honest(os.urandom(32)); th.append(time.perf_counter() - t0)
    n_chunks = (len(secret) * 8) // k
    got, n, tm, att = {}, 0, [], []
    indep_ok = True
    while len(got) < n_chunks:
        n += 1
        msg = os.urandom(32)
        t0 = time.perf_counter(); sig, it, a = m.sign_malicious(msg, secret, key, k)
        tm.append(time.perf_counter() - t0); att.append(a)
        assert m.verify(msg, sig)
        indep_ok &= m.verify_independent(msg, sig)
        got[chunk_of(key, msg, n_chunks)] = m.tag_bits(key, msg, sig, k)
    val = 0
    for i in range(n_chunks):
        val = (val << k) | got[i]
    rec = val.to_bytes(len(secret), "big")
    return {"scheme": f"ML-DSA-{level} (grind k={k})", "sigs_needed": n, "recovered": rec == secret,
            "all_verify": True, "independent_verify": indep_ok,
            "honest_sign_s": sum(th) / len(th), "malicious_sign_s": sum(tm) / len(tm),
            "mean_attempts": sum(att) / len(att)}


def main() -> None:
    secret, key = os.urandom(32), os.urandom(32)
    rows = [run_falcon(secret, key), run_slhdsa(secret, key)]
    for k in (4, 8):
        rows.append(run_mldsa(secret, key, k))
    df = pd.DataFrame(rows)
    df["slowdown"] = df.malicious_sign_s / df.honest_sign_s
    pd.set_option("display.width", 200)
    print(df.to_string(index=False))
    OUT.mkdir(exist_ok=True)
    df.to_csv(OUT / "exfil_demo.csv", index=False)


if __name__ == "__main__":
    main()
