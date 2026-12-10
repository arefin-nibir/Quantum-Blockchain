"""Commit-reveal anti-exfiltration for post-quantum signatures.

Protocol (per signature; host = wallet software / HSM client, device = signer):
  1. host  -> device : message M
  2. device -> host  : c = H("com" || r_d)                 (r_d fresh, committed BEFORE seeing rho)
  3. host  -> device : rho (fresh uniform)
  4. device -> host  : signature sigma, opening r_d
  5. host checks     : H("com"||r_d) == c,  public randomness in sigma == H("R"||r_d||rho),
                       Verify(pk, M, sigma)
The public randomness is the SLH-DSA randomizer R or the Falcon/FN-DSA salt.

Neither side controls it: the device committed to r_d before rho, and the host never sees r_d
before the signature exists. Against a malicious device:
  SLH-DSA  -> given R, a valid signature is computationally unique (two would give a hash
              collision), so the only channel left is aborting.
  Falcon   -> the salt is fixed, but many short preimages verify, so a selection channel remains.
ML-DSA has no public randomness field. Host randomness folded into `rnd` cannot be checked, so
the protocol does not apply and a selection channel remains (see residual.py).
"""
from __future__ import annotations

import hashlib
import os
import sys
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from channels import FalconExfil, SLHDSAExfil, prf, xor  # noqa: E402


def H(tag: bytes, *parts: bytes, n: int) -> bytes:
    h = hashlib.shake_256(b"antiexfil-v1|" + tag)
    for p in parts:
        h.update(len(p).to_bytes(4, "big") + p)
    return h.digest(n)


@dataclass
class Transcript:
    commitment: bytes
    rho: bytes
    signature: bytes
    opening: bytes


class Host:
    def __init__(self, scheme: str, n: int):
        self.scheme, self.n = scheme, n

    def challenge(self) -> bytes:
        return os.urandom(32)

    def check(self, signer, msg: bytes, t: Transcript) -> tuple[bool, str]:
        if H(b"com", t.opening, n=32) != t.commitment:
            return False, "bad opening"
        expect = H(b"R", t.opening, t.rho, n=self.n)
        public = t.signature[:self.n] if self.scheme == "slh" else t.signature[1:1 + self.n]
        if public != expect:
            return False, "randomness not derived from commitment and rho"
        if not signer.verify(msg, t.signature):
            return False, "invalid signature"
        return True, "ok"


# ---------------------------------------------------------------- devices
class HonestSLH:
    def __init__(self, s: SLHDSAExfil):
        self.s = s

    def commit(self, msg):
        self.r_d = os.urandom(32)
        return H(b"com", self.r_d, n=32)

    def respond(self, msg, rho):
        R = H(b"R", self.r_d, rho, n=self.s.n)
        return self.s.sign_with_R(msg, R), self.r_d


class MaliciousSLH(HonestSLH):
    """Tries the free channel: puts Enc_K(secret chunk) into R regardless of rho."""

    def __init__(self, s, secret, key):
        super().__init__(s)
        self.secret, self.key = secret, key

    def respond(self, msg, rho):
        return self.s.sign_malicious(msg, self.secret, self.key), self.r_d


class HonestFalcon:
    def __init__(self, f: FalconExfil):
        self.f = f

    def commit(self, msg):
        self.r_d = os.urandom(32)
        return H(b"com", self.r_d, n=32)

    def respond(self, msg, rho):
        salt = H(b"R", self.r_d, rho, n=self.f.SALT_LEN)
        calls = {"n": 0}

        def rb(k):
            calls["n"] += 1
            return salt if calls["n"] == 1 else os.urandom(k)
        return self.f.f.sign(self.f.sk, msg, randombytes=rb), self.r_d


class MaliciousFalcon(HonestFalcon):
    def __init__(self, f, secret, key):
        super().__init__(f)
        self.secret, self.key = secret, key

    def respond(self, msg, rho):
        return self.f.sign_malicious(msg, self.secret, self.key), self.r_d


class GrindingFalcon(HonestFalcon):
    """Obeys the protocol (correct salt) but grinds the sampler: the residual selection channel."""

    def __init__(self, f, secret, key, k):
        super().__init__(f)
        self.secret, self.key, self.k = secret, key, k

    def respond(self, msg, rho):
        target = int.from_bytes(prf(self.key, b"bits", msg, n=4), "big") >> (32 - self.k)  # demo target
        self.attempts = 0
        while True:
            self.attempts += 1
            sig, r_d = super().respond(msg, rho)
            tag = int.from_bytes(prf(self.key, b"tag", msg, sig, n=4), "big") >> (32 - self.k)
            if tag == target:
                return sig, r_d


def run(host: Host, dev, signer, msg: bytes) -> tuple[bool, str]:
    c = dev.commit(msg)
    rho = host.challenge()
    sig, opening = dev.respond(msg, rho)
    return host.check(signer, msg, Transcript(c, rho, sig, opening))


def main() -> None:
    secret, key = os.urandom(32), os.urandom(32)
    s = SLHDSAExfil("shake_128f")
    f = FalconExfil(512)
    hs, hf = Host("slh", s.n), Host("falcon", f.SALT_LEN)
    trials = 5
    print("SLH-DSA honest  :", [run(hs, HonestSLH(s), s, os.urandom(32))[0] for _ in range(trials)])
    print("SLH-DSA free-ch :", [run(hs, MaliciousSLH(s, secret, key), s, os.urandom(32)) for _ in range(2)])
    print("Falcon honest   :", [run(hf, HonestFalcon(f), f, os.urandom(32))[0] for _ in range(trials)])
    print("Falcon free-ch  :", [run(hf, MaliciousFalcon(f, secret, key), f, os.urandom(32)) for _ in range(2)])
    g = GrindingFalcon(f, secret, key, k=6)
    res = [run(hf, g, f, os.urandom(32))[0] for _ in range(3)]
    print(f"Falcon grinding (k=6, residual channel) accepted: {res}; last attempts={g.attempts}")
    # SLH-DSA uniqueness sanity check: same R -> identical signature
    R = os.urandom(s.n)
    m = os.urandom(32)
    print("SLH-DSA same-R signatures identical:", s.sign_with_R(m, R) == s.sign_with_R(m, R))


if __name__ == "__main__":
    main()
