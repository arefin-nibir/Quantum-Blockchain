"""Figure: zero-footprint exfiltration capacity of ML-DSA vs the precomputation ratio r.

r = (honest loop-iteration time) / (online time per candidate with precomputed y, A*y).
Measured r ~ 1.9-2.1 in pure Python (results/precompute_attack.csv); real devices may differ,
so we sweep r. Output: results/capacity_vs_r.csv, paper/figures/capacity_vs_r.pdf
"""
from __future__ import annotations

import sys
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).parent))
from precompute import camouflaged_bits  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
P = {"ML-DSA-44": 1 / 4.25, "ML-DSA-65": 1 / 5.1, "ML-DSA-87": 1 / 3.85}
# ordinal-free categorical slots from the reference palette (blue, orange, aqua)
COL = {"ML-DSA-44": "#2a78d6", "ML-DSA-65": "#eb6834", "ML-DSA-87": "#1baf7a"}
MARK = {"ML-DSA-44": "o", "ML-DSA-65": "s", "ML-DSA-87": "D"}


def main() -> None:
    rs = np.round(np.r_[1.25, 1.5, 2.0, 2.5, 3, 4, 5, 6, 8], 2)
    rows = []
    for name, p in P.items():
        for r in rs:
            b = camouflaged_bits(r, p, sims=100_000)
            rows.append({"scheme": name, "r": r, **b})
    df = pd.DataFrame(rows)
    df.to_csv(ROOT / "results" / "capacity_vs_r.csv", index=False)
    print(df.pivot(index="r", columns="scheme", values="sigs_for_256_bits"))

    meas = pd.read_csv(ROOT / "results" / "precompute_attack.csv")
    plt.rcParams.update({"font.size": 8, "axes.spines.top": False, "axes.spines.right": False})
    fig, ax = plt.subplots(figsize=(3.4, 2.4))
    for name in P:
        d = df[df.scheme == name]
        ax.plot(d.r, d.sigs_for_256_bits, color=COL[name], marker=MARK[name], ms=3.5, lw=1.5, label=name)
        rm = meas.loc[meas.scheme == name, "r"].iloc[0]
        ax.axvline(rm, color=COL[name], lw=0.6, ls=":")
    ax.set_yscale("log")
    ax.set_xlabel("precomputation ratio r")
    ax.set_ylabel("signatures to leak 256 bits")
    ax.grid(axis="y", color="#ddd", lw=0.5)
    ax.legend(frameon=False, fontsize=7)
    ax.annotate("measured r", (meas.r.mean(), ax.get_ylim()[1]), xytext=(4, -10),
                textcoords="offset points", fontsize=7, color="#444")
    fig.tight_layout()
    out = ROOT / "paper" / "figures" / "capacity_vs_r.pdf"
    out.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out)
    fig.savefig(out.with_suffix(".png"), dpi=200)
    print("wrote", out)


if __name__ == "__main__":
    main()
