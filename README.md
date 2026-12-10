# PQC: Exfiltration-Resistant Post-Quantum Signatures

Can malicious signing firmware leak its keys through NIST post-quantum signatures (ML-DSA,
SLH-DSA, FN-DSA/Falcon), and which of them can be made exfiltration-proof? The proposal and
results are in [IDEA.md](IDEA.md).

## Layout

| Path | Purpose |
|---|---|
| `code/exfil/channels.py` | covert channels per scheme (salt, randomizer, grinding) |
| `code/exfil/demo_exfil.py` | end-to-end seed exfiltration and recovery |
| `code/exfil/antiexfil.py` | commit-reveal anti-exfiltration protocol and tests |
| `code/exfil/honest_iters.py` | honest signing-loop iteration and latency distributions |
| `code/exfil/residual.py` | ML-DSA leak vs detectability (analytic) |
| `code/exfil/precompute.py`, `fig_capacity.py` | precomputation-camouflage attack and capacity |
| `code/exfil/countermeasure.py` | ML-DSA: black-box audit (unsound) vs key-holding audit (sound) |
| `code/exfil/slhdsa_unique.py` | SLH-DSA uniqueness-given-R checks (proof in `paper/notes_slhdsa_uniqueness.md`) |
| `code/exfil/timing_detector.py` | Falcon grinding detector from noisy latency (LRT, sequential, ML) |
| `code/exfil/escrow_lemma.py` | ML-DSA escrow-equivalence: revealing the mask recovers the key |
| `code/exfil/cost_protocol.py` | anti-exfil protocol cost (round trips, hashes, bandwidth) |
| `third_party/` | pure-Python references (dilithium-py, falcon.py, slhdsa); fetched by `scripts/fetch_third_party.sh`, not committed |
| `results/`, `paper/` | outputs, figures, paper draft |
| `scripts/` | setup (`fetch_third_party.sh` / `.ps1`) |

## Setup

The pure-Python PQC references (dilithium-py, falcon.py, slhdsa) are not vendored here. Fetch
them (pinned commits) into `third_party/` first:

```bash
bash scripts/fetch_third_party.sh      # or: pwsh scripts/fetch_third_party.ps1 on Windows
```

## Reproduce

```bash
python -m venv .venv && .venv/Scripts/python -m pip install -r requirements.txt
.venv/Scripts/python code/exfil/antiexfil.py
.venv/Scripts/python code/exfil/demo_exfil.py
.venv/Scripts/python code/exfil/honest_iters.py 1500
.venv/Scripts/python code/exfil/residual.py
.venv/Scripts/python code/exfil/precompute.py --remeasure
.venv/Scripts/python code/exfil/fig_capacity.py
.venv/Scripts/python code/exfil/countermeasure.py
.venv/Scripts/python code/exfil/slhdsa_unique.py
.venv/Scripts/python code/exfil/timing_detector.py
.venv/Scripts/python code/exfil/escrow_lemma.py
.venv/Scripts/python code/exfil/cost_protocol.py
```

All of these are lightweight, with no large datasets.
