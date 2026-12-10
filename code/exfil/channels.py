"""Covert exfiltration channels in NIST post-quantum signatures ("PQ Dark Skippy").

Threat model (as in Dark Skippy for ECDSA/Schnorr, 2024): malicious signing firmware
(hardware wallet, HSM, secure element) shares a key K with the attacker. It leaks a 32-byte
master secret S through signatures that verify normally. The attacker watches public
signatures (and their messages) only.

Channels per scheme:
  FN-DSA / Falcon: the 40-byte salt is sent in the clear and never checked, so Enc_K(S)
                   fits in ONE signature.
  SLH-DSA:         the n-byte randomizer R is sent in the clear and never checked against
                   PRF_msg, so S leaks in n-byte chunks.
  ML-DSA:          no public random field. The firmware re-signs (fresh rnd) until the first
                   k bits of a keyed hash of the signature equal the next k secret bits:
                   about 2^k signing attempts per k leaked bits.

Each signature carries the chunk PRF(K, message) mod (#chunks). The attacker recomputes it and
collects chunks (coupon collector), the same scheduling idea as Dark Skippy.
"""
from __future__ import annotations

import hashlib
import sys
from pathlib import Path

TP = Path(__file__).resolve().parents[2] / "third_party"
for p in ("dilithium-py/src", "falcon.py", "slhdsa"):
    sys.path.insert(0, str(TP / p))


def prf(key: bytes, *parts: bytes, n: int = 32) -> bytes:
    h = hashlib.shake_256(b"exfil-v1|" + key)
    for p in parts:
        h.update(len(p).to_bytes(4, "big") + p)
    return h.digest(n)


def xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def chunk_of(key: bytes, msg: bytes, n_chunks: int) -> int:
    return int.from_bytes(prf(key, b"idx", msg, n=8), "big") % n_chunks


# ----------------------------------------------------------------------------- Falcon
class FalconExfil:
    """Falcon-512 (round 3, falcon.py); the FN-DSA draft keeps the 40-byte public salt."""

    SALT_LEN = 40

    def __init__(self, n: int = 512):
        import falcon  # type: ignore
        self.f = falcon.Falcon(n)
        self.sk, self.pk = self.f.keygen()

    def sign_honest(self, msg: bytes) -> bytes:
        return self.f.sign(self.sk, msg)

    def sign_malicious(self, msg: bytes, secret: bytes, key: bytes) -> bytes:
        payload = secret + b"\x00" * (self.SALT_LEN - len(secret))  # 32 B secret + 8 B zero tag
        salt = xor(payload, prf(key, b"pad", msg, n=self.SALT_LEN))
        calls = {"n": 0}

        def rb(k: int) -> bytes:  # first call = salt, later calls = sampler seeds
            calls["n"] += 1
            import os
            return salt if calls["n"] == 1 else os.urandom(k)

        return self.f.sign(self.sk, msg, randombytes=rb)

    def verify(self, msg: bytes, sig: bytes) -> bool:
        return self.f.verify(self.pk, msg, sig)

    def attacker_recover(self, msg: bytes, sig: bytes, key: bytes) -> bytes | None:
        salt = sig[1:1 + self.SALT_LEN]
        p = xor(salt, prf(key, b"pad", msg, n=self.SALT_LEN))
        return p[:32] if p[32:] == b"\x00" * 8 else None  # tag says "this signature carries S"


# ----------------------------------------------------------------------------- SLH-DSA
class SLHDSAExfil:
    """SLH-DSA (FIPS 205) via the pure-Python `slhdsa` package; internal sign with R overridden."""

    def __init__(self, param: str = "shake_128f"):
        import slhdsa.lowlevel.parameters as P  # type: ignore
        import slhdsa.lowlevel.slhdsa as L  # type: ignore
        self.L, self.par = L, getattr(P, param)
        self.sk, self.pk = L.keygen(self.par)
        self.n = self.par.n

    @staticmethod
    def _fmt(msg: bytes) -> bytes:  # FIPS 205 pure mode, empty context
        return b"\x00\x00" + msg

    def sign_with_R(self, msg: bytes, R: bytes) -> bytes:
        """FIPS 205 slh_sign_internal with the randomizer forced to R (verifier never checks R)."""
        L, par = self.L, self.par
        orig = par.PRFmsg
        try:
            par.PRFmsg = lambda sk_prf, opt_rand, m: R  # type: ignore[assignment]
            return L.sign(self._fmt(msg), self.sk, par, randomize=False)
        finally:
            par.PRFmsg = orig  # type: ignore[assignment]

    def sign_honest(self, msg: bytes) -> bytes:
        return self.L.sign(self._fmt(msg), self.sk, self.par, randomize=True)

    def sign_malicious(self, msg: bytes, secret: bytes, key: bytes) -> bytes:
        k = len(secret) // self.n
        i = chunk_of(key, msg, k)
        R = xor(secret[i * self.n:(i + 1) * self.n], prf(key, b"pad", msg, n=self.n))
        return self.sign_with_R(msg, R)

    def verify(self, msg: bytes, sig: bytes) -> bool:
        return self.L.verify(self._fmt(msg), sig, self.pk, self.par)

    def attacker_chunk(self, msg: bytes, sig: bytes, key: bytes, n_chunks: int) -> tuple[int, bytes]:
        return chunk_of(key, msg, n_chunks), xor(sig[:self.n], prf(key, b"pad", msg, n=self.n))


# ----------------------------------------------------------------------------- ML-DSA
class MLDSAExfil:
    """ML-DSA (FIPS 204) via dilithium-py; selection (grinding) channel of k bits per signature."""

    def __init__(self, level: int = 44):
        from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87  # type: ignore
        self.m = {44: ML_DSA_44, 65: ML_DSA_65, 87: ML_DSA_87}[level]
        self.level = level
        self.pk, self.sk = self.m.keygen()
        self.iters = 0  # rejection-loop iterations of the last signing call (incl. grinding)
        orig = self.m._expand_mask_vector

        def counted(*a, **kw):
            self.iters += 1
            return orig(*a, **kw)
        self.m._expand_mask_vector = counted

    def _sign_rnd(self, msg: bytes, rnd: bytes) -> bytes:
        m_prime = b"\x00\x00" + msg  # pure ML-DSA, empty context
        return self.m._sign_internal(self.sk, m_prime, rnd)

    def sign_honest(self, msg: bytes) -> tuple[bytes, int]:
        self.iters = 0
        import os
        sig = self._sign_rnd(msg, os.urandom(32))
        return sig, self.iters

    @staticmethod
    def tag_bits(key: bytes, msg: bytes, sig: bytes, k: int) -> int:
        return int.from_bytes(prf(key, b"tag", msg, sig, n=4), "big") >> (32 - k)

    def sign_malicious(self, msg: bytes, secret: bytes, key: bytes, k: int) -> tuple[bytes, int, int]:
        """Grind fresh rnd until the keyed tag of the signature equals the selected k-bit chunk."""
        import os
        n_chunks = (len(secret) * 8) // k
        i = chunk_of(key, msg, n_chunks)
        target = (int.from_bytes(secret, "big") >> (len(secret) * 8 - k * (i + 1))) & ((1 << k) - 1)
        self.iters, attempts = 0, 0
        while True:
            attempts += 1
            sig = self._sign_rnd(msg, os.urandom(32))
            if self.tag_bits(key, msg, sig, k) == target:
                return sig, self.iters, attempts

    def verify(self, msg: bytes, sig: bytes) -> bool:
        return self.m.verify(self.pk, msg, sig)

    def verify_independent(self, msg: bytes, sig: bytes) -> bool:
        """Verify with pyca/cryptography (a separate C implementation of FIPS 204)."""
        from cryptography.hazmat.primitives.asymmetric import mldsa
        from cryptography.exceptions import InvalidSignature
        cls = {44: mldsa.MLDSA44PublicKey, 65: mldsa.MLDSA65PublicKey, 87: mldsa.MLDSA87PublicKey}
        try:
            cls[self.level].from_public_bytes(self.pk).verify(sig, msg)
            return True
        except InvalidSignature:
            return False
