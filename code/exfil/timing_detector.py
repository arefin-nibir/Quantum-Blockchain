"""Detecting Falcon grinding from noisy signing latency (next-step 3).

Once the commit-reveal protocol pins Falcon's 40-byte salt (antiexfil.py), a malicious device
can still *select* among signatures -- grinding fresh (internal) randomness until a keyed tag
matches the next secret chunk. Falcon's honest signing is nearly constant time (measured:
Falcon-512, mean 25.8 ms, CV 6.1%, always 1 iteration; results/honest_iters.csv), and embedding
k bits needs about 2^k full signatures. So a carrier signature's latency is a SUM of ~Geom(2^-k)
honest-sign times -- a large, detectable bump. This module quantifies how detectable, from a
host that sees only noisy wall-clock latency.

We model single-sign latency by resampling the 200 real Falcon-512 timings (no parametric
assumption, memory-light). A grinding device grinds a fraction rho of its signatures at k bits;
each carrier latency = sum of N ~ Geom(2^-k) resampled single-sign times, the rest = one draw.

Three detectors:
  A. per-signature likelihood ratio  -> ROC / AUC (honest sig vs carrier sig)
  B. sequential threshold on latency  -> false-alarm rate (per sig) vs detection delay
                                         (expected signatures until the first carrier is flagged)
  C. logistic-regression window classifier -> AUC on held-out windows (the "ML" detector)
"""
from __future__ import annotations

import sys
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).parent))

OUT = Path(__file__).resolve().parents[2] / "results"
HON = OUT / "honest_iters.csv"


def load_pool() -> np.ndarray:
    """Real Falcon-512 single-sign latencies (seconds) to resample from."""
    d = pd.read_csv(HON)
    return d[d.scheme == "Falcon-512"]["secs"].to_numpy()


def sim_stream(pool: np.ndarray, n: int, rho: float, k: int, rng) -> tuple[np.ndarray, np.ndarray]:
    """Return (latencies, is_carrier) for n signatures of a device grinding fraction rho at k bits."""
    base = rng.choice(pool, size=n, replace=True)
    is_carrier = rng.random(n) < rho
    lat = base.copy()
    idx = np.flatnonzero(is_carrier)
    for j in idx:
        attempts = int(rng.geometric(2.0 ** -k))          # full signs until the tag matches
        lat[j] = rng.choice(pool, size=attempts, replace=True).sum()
    return lat, is_carrier


def roc_auc(pos: np.ndarray, neg: np.ndarray) -> float:
    """AUC = P(score(pos) > score(neg)); score = latency. Mann-Whitney form, exact."""
    allv = np.concatenate([pos, neg])
    order = allv.argsort(kind="mergesort")
    ranks = np.empty(len(allv)); ranks[order] = np.arange(1, len(allv) + 1)
    r_pos = ranks[:len(pos)].sum()
    return (r_pos - len(pos) * (len(pos) + 1) / 2) / (len(pos) * len(neg))


def detector_A(pool, k, rng, n=20000):
    lat, carrier = sim_stream(pool, n, rho=0.5, k=k, rng=rng)
    return roc_auc(lat[carrier], lat[~carrier])


def detector_B(pool, k, rho, rng, n=40000):
    """Threshold set from the honest latency quantile for a target per-sig false-alarm rate.

    Caveat: the honest pool is 200 real timings, so quantiles at 1e-3 and 1e-4 both land on the
    observed max (~37.7 ms); those rows coincide. A larger honest sample would separate them, but
    a carrier needing >=2 signs (~>=50 ms) sits far above any reasonable threshold regardless.
    """
    hon = rng.choice(pool, size=n, replace=True)
    rows = []
    for fa in (1e-2, 1e-3, 1e-4):
        tau = np.quantile(hon, 1 - fa)
        lat, carrier = sim_stream(pool, n, rho=rho, k=k, rng=rng)
        p_carrier_flag = float((lat[carrier] > tau).mean()) if carrier.any() else 0.0
        rate = rho * p_carrier_flag                       # P(a given sig is a flagged carrier)
        rows.append({"k": k, "grind_fraction_rho": rho, "target_false_alarm_per_sig": fa,
                     "threshold_ms": 1e3 * tau, "p_flag_a_carrier": p_carrier_flag,
                     "expected_sigs_to_detect": (1.0 / rate) if rate > 0 else np.inf})
    return rows


def detector_C(pool, k, rho, rng, window=20, n_windows=4000):
    """Logistic regression on per-window features: honest windows vs grinding windows."""
    from sklearn.linear_model import LogisticRegression
    from sklearn.model_selection import train_test_split

    def feats(n_win, grind):
        X = []
        for _ in range(n_win):
            lat, _ = sim_stream(pool, window, rho=(rho if grind else 0.0), k=k, rng=rng)
            m = lat.mean()
            X.append([m, lat.max(), lat.std(), (lat > 2 * np.median(pool)).mean()])
        return np.array(X)

    X = np.vstack([feats(n_windows, False), feats(n_windows, True)])
    y = np.r_[np.zeros(n_windows), np.ones(n_windows)]
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.3, random_state=0, stratify=y)
    clf = LogisticRegression(max_iter=1000).fit(Xtr, ytr)
    p = clf.predict_proba(Xte)[:, 1]
    return roc_auc(p[yte == 1], p[yte == 0])


def main() -> None:
    OUT.mkdir(exist_ok=True)
    pool = load_pool()
    rng = np.random.default_rng(0)
    print(f"Falcon-512 honest single-sign: mean={1e3*pool.mean():.1f} ms, CV={pool.std()/pool.mean():.3f}")

    print("\n=== Detector A: per-signature AUC (honest vs carrier) ===")
    aucA = [{"k": k, "auc_single_sig": round(detector_A(pool, k, rng), 4)} for k in (1, 2, 4)]
    print(pd.DataFrame(aucA).to_string(index=False))

    print("\n=== Detector B: false-alarm vs detection delay (rho=0.1 of sigs grind) ===")
    rowsB = []
    for k in (1, 2, 4):
        rowsB += detector_B(pool, k, rho=0.1, rng=rng)
    dfB = pd.DataFrame(rowsB)
    pd.set_option("display.width", 200)
    print(dfB.to_string(index=False))

    print("\n=== Detector C: logistic-regression window classifier (window=20) ===")
    aucC = [{"k": k, "grind_fraction_rho": 0.1, "auc_window": round(detector_C(pool, k, 0.1, rng), 4)}
            for k in (1, 2, 4)]
    print(pd.DataFrame(aucC).to_string(index=False))

    pd.DataFrame(aucA).to_csv(OUT / "timing_auc_single.csv", index=False)
    dfB.to_csv(OUT / "timing_detection_delay.csv", index=False)
    pd.DataFrame(aucC).to_csv(OUT / "timing_auc_window.csv", index=False)
    print("\nTakeaway: even k=1 grinding roughly doubles a carrier's latency, so a constant-time")
    print("scheme like Falcon exposes grinding -- a watchdog detects it within a few carrier sigs.")


if __name__ == "__main__":
    main()
