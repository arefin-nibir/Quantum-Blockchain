# Exfiltration-Resistant Post-Quantum Signatures

**Working title:** *PQ Dark Skippy: Key Exfiltration through NIST Post-Quantum Signatures,
and Which Ones Can Be Made Exfiltration-Proof*

**Type:** conference paper (applied cryptography / systems security), IEEE two-column.
**Scope:** PQC signature standards ML-DSA (FIPS 204), SLH-DSA (FIPS 205), FN-DSA/Falcon (FIPS 206
draft). No blockchain dependence (hardware wallets are one motivating deployment among HSMs,
secure elements, smart cards and code-signing devices). Independent of any earlier unpublished
work of ours.

---

## 1. Gap (checked 2026-12-08)

- **Dark Skippy (2024)** showed malicious signing firmware leaking a whole wallet seed through
  ECDSA/Schnorr nonces in 2–4 signatures. The countermeasure, **anti-exfil / anti-klepto**
  (host-contributed nonce randomness, sign-to-contract), exists **only for ECDSA/Schnorr**
  (secp256k1-zkp; BitBox02, Jade).
- PQC signing devices are arriving (e.g. Ironbond: ML-DSA-65 and SLH-DSA on an STM32U5;
  Blockstream's study of PQ signing on hardware wallets), and **no anti-exfiltration mechanism
  exists for any PQC signature**.
- Prior subversion work covers round-3 Dilithium/qTESLA (substitution attack detected with
  hardware performance counters, 2022), lattice Fiat-Shamir schemes BLISS/GLP (2022), and the
  general theory that unique signatures resist subversion (Ateniese, Magri, Venturi, CCS'15).
  None treats the **final standards**, their **public randomness fields**, **host-assisted
  protocols**, **precomputation**, or **timing-based detection**.

## 2. Results so far

**(a) PQ Dark Skippy: free channels** (`code/exfil/channels.py`, `demo_exfil.py`). Signatures
verify normally; ML-DSA was also checked with an independent C implementation (pyca/cryptography).

| Scheme | Channel | Seed (32 B) leaks after |
|---|---|---|
| Falcon-512 / FN-DSA | 40 B public salt, never checked | **1 signature** |
| SLH-DSA-128 | n = 16 B public randomizer R, never checked against PRF_msg | **2 chunks (~3 signatures)** |
| ML-DSA | no public random field; grinding on a keyed tag | 2^k signing attempts per k bits |

**(b) Commit-reveal anti-exfiltration** (`code/exfil/antiexfil.py`). The device commits to r_d,
the host sends rho, and the public randomness must equal H(r_d‖rho). Neither side controls
it (a malicious host cannot steer SLH-DSA's FORS/hypertree indices). Tested: honest devices
pass 5/5; free-channel devices are **rejected** for both SLH-DSA and Falcon.
- **SLH-DSA:** given R, a valid signature is computationally unique (two distinct ones yield a
  collision in the tweakable hash), and the same R gives byte-identical signatures in our
  tests. **Zero subliminal capacity apart from aborting.** The only NIST PQ signature that can
  be made exfiltration-proof this way.
- **Falcon:** the salt is pinned, but a selection channel remains (grinding k = 6 passed in
  about 250 attempts). The honest signing time is nearly constant (CV 6%, never restarted in
  200 runs), and sampling depends on the message target, so it cannot be precomputed. A
  latency watchdog therefore exposes any grinding.
- **ML-DSA:** host randomness folded into `rnd` cannot be checked, so the protocol does not
  apply.

**(c) ML-DSA residual channel** (`code/exfil/residual.py`, `precompute.py`):
- Against an exact **iteration-count watchdog**, leaked bits and KL divergence are both O(q²),
  so there is **no square-root law**: an undetectable device (n·KL ≤ 0.1 nats) leaks ≤ 0.26 bits
  **in total**. Iteration-count monitoring closes naive grinding.
- **New attack, precomputation camouflage:** the verifier cannot check how y was derived, so
  the device precomputes (y, A·y) while idle. Measured, about half of each loop iteration is
  precomputable, giving r ≈ 1.9–2.1 candidates per honest iteration slot. Running an honest
  candidate stream on every other test makes the timing **exactly honest (zero footprint)**,
  while the bonus candidates carry 0.056–0.098 bits per signature. A 256-bit seed leaks after
  **about 2,600–4,600 signatures** (information-theoretic, exact mutual information), with no
  timing or iteration-count signal. Precomputed-y signatures verify under the independent
  implementation. Sensitivity: r = 3 gives about 1,100 signatures and r = 6 about 400
  (`paper/figures/capacity_vs_r.pdf`).

**(d) Can the ML-DSA precomputation channel be policed?** (`code/exfil/countermeasure.py`).
We ask whether a host-side protocol — signer as a black box, signatures kept verifiable under
standard FIPS 204 — can close it. Two audits, demonstrated against real ML-DSA:
- **Black-box audit (host holds no key): insufficient.** Host-nonce hedging (`rnd = rho_host`,
  folded into `rho' = H(K‖rho_host‖mu)`, revealed only at signing time) plus reproducibility
  and nonce-sensitivity checks. A device that caches `(M, rho_host) -> sigma` and otherwise
  emits a fresh *precomputed* candidate passes both checks while its output stays independent
  of `rho_host`, so precomputation is untouched. The host cannot recompute `y`, so **no
  black-box check can bind `y` to `rho_host`** — flagged in our run as catching neither the
  caching adversary nor the honest device.
- **Key-holding audit: sound, at the cost of escrow.** Pin signing to deterministic mode
  (`rnd = 0`); an auditor holding a copy of `sk` recomputes the one true signature and compares
  byte-for-byte. Any selected/precomputed candidate mismatches (caching cannot help — the check
  is against ground truth, not device self-consistency). Sampling fraction `f` gives
  `P(evade 256-bit secret) = (1-f)^(256/k)` (e.g. `f = 0.1, k = 1`: `~2e-12`); `f = 1` drives
  the selection channel to zero, leaving only a noisy abort/refuse channel. **Requires the
  auditor to hold `sk`** — acceptable under dual-control / HSM escrow, not for a hardware
  wallet whose key never leaves.
- **Escrow-equivalence lemma** (`code/exfil/escrow_lemma.py`): escrow is not incidental — it is
  *necessary* for any reveal-based check. The only way to catch (1) is to verify how `y` was
  derived, which needs the device to reveal `y`; but `z = y + c·s1`, so `s1 = (z − y)·c⁻¹` in
  `R_q` (`c = SampleInBall(c̃)`, public). We recover `s1` **exactly** from 3 signatures against
  real ML-DSA-44. So "reveal the mask to verify derivation" ≡ "hand the verifier the key".

**Trichotomy for ML-DSA:** (1) black-box host protocols cannot police it; (2) any
derivation-verifying / reveal-based check is escrow-equivalent (proven); (3) the only escrow-free
closure is a zero-knowledge proof that `y = ExpandMask(H(r_d‖ρ), κ)` and `c̃` used
`w1 = HighBits(A·y)` — adds a hash-relation ZK proof per signature; efficient instantiation open.

**Message:** among NIST PQ signatures, **SLH-DSA is the only one that can be made
exfiltration-proof** (computational uniqueness) and **Falcon can be policed by timing** — both
*without* key escrow. **ML-DSA**, the default choice, is the **only standard no black-box host
protocol can police**: its rejection sampling and unverifiable masking randomness hide a
precomputation channel that defeats timing watchdogs. Closing it is a trichotomy — impossible
black-box, escrow-equivalent if the mask is revealed (proven), or a per-signature ZK derivation
proof.

## 3. Next steps

1. ~~Countermeasures for ML-DSA: deterministic-mode re-sign audits against a caching device.~~
   **Done (result (d)):** black-box audits are provably insufficient (caching adversary escapes);
   soundness needs a key-holding auditor (escrow). Remaining: a scheme-level alternative that
   makes `y`'s derivation verifiable *without* escrow (e.g. a succinct derivation proof), with cost.
2. ~~Uniqueness theorem for SLH-DSA with a full proof and an abort-channel bound.~~ **Done:**
   theorem + proof in `paper/notes_slhdsa_uniqueness.md` (two distinct valid sigs for a fixed
   `(PK,M,R)` ⟹ a tweakable-hash collision/second-preimage); abort channel ≤ log2(t+1) bits per
   accepted sig and observable. Empirical support in `code/exfil/slhdsa_unique.py` (deterministic
   given R; 0/64 perturbations re-verify).
3. ~~Timing realism: a noisy-latency detector against naive grinding.~~ **Done:**
   `code/exfil/timing_detector.py`, resampling the 200 real Falcon-512 timings. Per-signature
   AUC 0.75 / 0.87 / 0.97 for k = 1 / 2 / 4; a threshold watchdog detects grinding within ~10–20
   signatures even at 1e-4 false alarm/sig; an ML (logistic-regression) window classifier gives
   AUC 0.82–0.93. Confirms Falcon grinding is policeable by timing. (Precomputation camouflage
   on ML-DSA needs no such detector — its footprint is exactly zero — which is the whole point.)
4. ~~FN-DSA draft specifics and the hedged/deterministic options.~~ **Done:** FIPS 206 had **no
   public draft** as of late 2026 (NIST submitted FN-DSA for approval 28 Aug 2025), so the paper
   cites the **Falcon specification** it is based on, not a draft; the analysis needs only that the
   salt stay a public, verifier-unconstrained 40-byte field (spec-mandated). Deterministic Falcon
   is not black-box verifiable but stays timing-policeable. Re-check the salt/nonce against the IPD
   when released.
5. ~~Cost of the protocol on a hardware-wallet-class device.~~ **Done** (`code/exfil/cost_protocol.py`):
   commit-reveal = +1 round trip, +96 B (commit/nonce/opening), a few SHAKE hashes (µs). Overhead
   0.56% of an SLH-DSA-128f sig, 14.4% of a Falcon-512 sig. ML-DSA escrow audit: +4–9 ms/sig at
   f=0.1 (full re-sign at f=1) and holds sk; ZK option: +1 hash-relation proof/sig.
6. ~~Related work.~~ **Done:** written in `paper/main.tex` §Related Work with resolved
   citations — Dark Skippy (Farrow, Fournier, Linus); ASA (Bellare–Paterson–Rogaway); uniqueness
   (Ateniese et al.); reverse firewalls (Mironov–Stephens-Davidowitz); kleptography (Young–Yung);
   PQ ASA on Fiat–Shamir lattices (Liu & Yu, WUJNS 2022) and HPC/ML detection
   (Chowdhury et al., IEEE TCAD 2022, arXiv:2203.06782). `refs.bib` complete; a few entries still
   carry `VERIFY` notes for author given names / pages.

**Paper status:** full IEEE draft in `paper/main.tex` (abstract, 4 results, trichotomy, ranking,
cost, related work, Appendix A/B proofs). Consistency-checked: all \cite/\ref resolve, envs
balance. No local pdflatex — compile via `paper/overleaf_bundle.zip` on Overleaf (see
`paper/BUILD.md`). Remaining before submission: confirm the `VERIFY` citation details.

## 4. Venues (verify deadlines)

ACNS, ESORICS, AsiaCCS, ACSAC, CT-RSA, PQCrypto, CHES (if hardware experiments are added).

## 5. Risks

- *Someone posts PQ anti-exfil first* (active topic): move fast; the precomputation result and
  the scheme ranking are the distinctive parts.
- *Pure-Python timing ratios differ from real devices:* report r-sensitivity (done); optionally
  validate with C (PQClean / pqm4 cycle counts).
