"""Residual selection channel in ML-DSA: leaked information vs detectability (exact, analytic).

Malicious device, k-bit chunks, parameter q in [0, 1]: at each VALID candidate, accept if its
keyed tag equals the target chunk, otherwise reject it anyway with probability q.

Host observes the loop-iteration count N of every signature (via latency):
    honest     N ~ Geom(p),        p = 1 / E[repetitions] (FIPS 204: 4.25 / 5.1 / 3.85)
    malicious  N ~ Geom(p_acc),    p_acc = p * (1 - q (1 - 2^-k))
Information per signature: the output tag equals the target with prob
    a = 2^-k / (2^-k + (1 - 2^-k)(1 - q)), otherwise uniform over the rest (symmetric channel)
    I(q) = k - h(a) - (1 - a) log2(2^k - 1)        [bits]
Detectability per signature: D(q) = KL(Geom(p_acc) || Geom(p))      [nats]

Over n signatures, Bretagnolle-Huber: every test has alpha + beta >= 0.5 exp(-n D). We call the
device delta-undetectable if n D <= delta. The undetectable leak is then n I <= delta * max_q I/D.
Both I and D are O(q^2) as q -> 0, so I/D stays bounded and the total leak is bounded by a
constant, independent of n. No square-root law: an exact iteration-count observer caps total
leakage. Real hosts see noisy time, not counts; see timing.py.
"""
from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd

E_REPS = {"ML-DSA-44": 4.25, "ML-DSA-65": 5.1, "ML-DSA-87": 3.85}
OUT = Path(__file__).resolve().parents[2] / "results"


def h2(x):
    x = np.clip(x, 1e-300, 1 - 1e-16)
    return -(x * np.log2(x) + (1 - x) * np.log2(1 - x))


def info_bits(k: int, q: np.ndarray) -> np.ndarray:
    u = 2.0 ** -k
    a = u / (u + (1 - u) * (1 - q))
    extra = (1 - a) * np.log2(2 ** k - 1) if k > 1 else 0.0
    return k - h2(a) - extra


def kl_geom(s: np.ndarray, t: float) -> np.ndarray:
    """KL(Geom(s) || Geom(t)) on {1,2,...} in nats."""
    return np.log(s / t) + (1 / s - 1) * np.log((1 - s) / (1 - t))


def main() -> None:
    q = np.logspace(-6, 0, 4000)[:-1]
    rows = []
    for name, er in E_REPS.items():
        p = 1 / er
        for k in (1, 2, 4, 8):
            I = info_bits(k, q)
            D = kl_geom(p * (1 - q * (1 - 2.0 ** -k)), p)
            ratio = I / D
            j = np.nanargmax(ratio)
            for delta in (0.01, 0.1, 1.0):
                rows.append({"scheme": name, "k": k, "delta_nats": delta,
                             "max_bits_per_nat": ratio[j], "argmax_q": q[j],
                             "undetectable_total_bits": delta * ratio[j],
                             "bh_error_floor": 0.5 * np.exp(-delta)})
            # naive full grinding (q = 1): bits per signature and KL per signature
            rows.append({"scheme": name, "k": k, "delta_nats": np.nan,
                         "max_bits_per_nat": float(info_bits(k, np.array([1.0]))[0]
                                                   / kl_geom(np.array([p * 2.0 ** -k]), p)[0]),
                         "argmax_q": 1.0, "undetectable_total_bits": np.nan,
                         "bh_error_floor": np.nan})
    df = pd.DataFrame(rows)
    pd.set_option("display.width", 200)
    print(df[df.delta_nats == 0.1].to_string(index=False))
    print("\nNaive grinding (q=1) bits per nat of detectability:")
    print(df[df.delta_nats.isna()][["scheme", "k", "max_bits_per_nat"]].to_string(index=False))
    OUT.mkdir(exist_ok=True)
    df.to_csv(OUT / "residual_capacity.csv", index=False)


if __name__ == "__main__":
    main()
