"""Measure honest signing-loop iteration counts (what a host can infer from signing latency).

ML-DSA: rejection-sampling iterations per signature (FIPS 204 expects about 4.25 / 5.1 / 3.85
for ML-DSA-44 / 65 / 87). Falcon: preimage-sampling attempts per signature (norm/encoding
restarts, expected close to 1). SLH-DSA is deterministic given R: always 1.

Writes results/honest_iters.csv (one row per signature) and prints the empirical means.
"""
from __future__ import annotations

import os
import sys
import time
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).parent))
from channels import FalconExfil, MLDSAExfil  # noqa: E402

OUT = Path(__file__).resolve().parents[2] / "results"


def main(n: int = 1500) -> None:
    rows = []
    for level in (44, 65, 87):
        m = MLDSAExfil(level)
        for _ in range(n):
            t0 = time.perf_counter()
            _, it = m.sign_honest(os.urandom(32))
            rows.append({"scheme": f"ML-DSA-{level}", "iters": it, "secs": time.perf_counter() - t0})
        its = [r["iters"] for r in rows if r["scheme"] == f"ML-DSA-{level}"]
        print(f"ML-DSA-{level}: mean iters {sum(its) / len(its):.3f}", flush=True)
    f = FalconExfil(512)
    count = {"n": 0}
    target = "__sample_preimage__"
    meth = getattr(f.f, target)

    def counted(*a, **kw):
        count["n"] += 1
        return meth(*a, **kw)
    setattr(f.f, target, counted)
    for _ in range(n):
        count["n"] = 0
        t0 = time.perf_counter()
        f.sign_honest(os.urandom(32))
        rows.append({"scheme": "Falcon-512", "iters": count["n"], "secs": time.perf_counter() - t0})
    df = pd.DataFrame(rows)
    OUT.mkdir(exist_ok=True)
    df.to_csv(OUT / "honest_iters.csv", index=False)
    print(df.groupby("scheme").agg(n=("iters", "size"), mean_iters=("iters", "mean"),
                                   p_one=("iters", lambda x: (x == 1).mean()),
                                   mean_ms=("secs", lambda x: 1000 * x.mean()),
                                   cv_time=("secs", lambda x: x.std() / x.mean())))


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 1500)
