"""Cross-implementation test vectors for ML-KEM (FIPS 203), produced with kyber-py (an independent implementation).

Each vector holds the inputs and outputs of the deterministic internal interfaces (FIPS 203 Section 6):
  d, z      -> ML-KEM.KeyGen_internal -> ek, dk
  ek, m     -> ML-KEM.Encaps_internal -> k, c
  dk, c     -> ML-KEM.Decaps          -> k
and two implicit-rejection cases, each a ciphertext with one flipped bit and the key K-bar = J(z || c') it must yield:
  cBad / kBad    tampered inside the u region (c1, the first 32*du*k bytes)
  cBadV / kBadV  tampered inside the v region (c2, the last 32*dv bytes)

Usage:
  pip install kyber-py
  python3 generate_vectors.py            # fresh vectors (random d, z, m)
  python3 generate_vectors.py --extend   # add any missing fields to the existing file, keeping its vectors
"""
import json
import os
import sys

from kyber_py.ml_kem import ML_KEM_512, ML_KEM_768, ML_KEM_1024

SETS = [("MLKem512", ML_KEM_512, 2, 10), ("MLKem768", ML_KEM_768, 3, 10), ("MLKem1024", ML_KEM_1024, 4, 11)]
PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "mlkem-vectors.json")


def flip(c: bytes, position: int) -> bytes:
    tampered = bytearray(c)
    tampered[position] ^= 1
    return bytes(tampered)


def rejection_cases(kem, k: int, du: int, dk: bytes, c: bytes, i: int) -> dict:
    u_length = 32 * du * k
    v_length = len(c) - u_length
    bad_u = flip(c, i % u_length)
    bad_v = flip(c, u_length + (37 * i + v_length - 1) % v_length)  # spread over c2, includes its last byte
    return dict(cBad=bad_u.hex(), kBad=kem.decaps(dk, bad_u).hex(), cBadV=bad_v.hex(), kBadV=kem.decaps(dk, bad_v).hex())


def fresh() -> dict:
    out = {}
    for name, kem, k, du in SETS:
        vectors = []
        for i in range(10):
            d, z, m = os.urandom(32), os.urandom(32), os.urandom(32)
            ek, dk = kem._keygen_internal(d, z)
            shared, c = kem._encaps_internal(ek, m)
            assert kem.decaps(dk, c) == shared
            vectors.append(dict(d=d.hex(), z=z.hex(), m=m.hex(), ek=ek.hex(), dk=dk.hex(), c=c.hex(), k=shared.hex(),
                                **rejection_cases(kem, k, du, dk, c, i)))
        out[name] = vectors
    return out


def extend() -> dict:
    with open(PATH, encoding="utf-8") as f:
        out = json.load(f)
    for name, kem, k, du in SETS:
        for i, v in enumerate(out[name]):
            dk, c = bytes.fromhex(v["dk"]), bytes.fromhex(v["c"])
            cases = rejection_cases(kem, k, du, dk, c, i)
            for key in ("cBadV", "kBadV"):
                v.setdefault(key, cases[key])
            assert kem.decaps(dk, bytes.fromhex(v["cBad"])).hex() == v["kBad"]
    return out


if __name__ == "__main__":
    data = extend() if "--extend" in sys.argv else fresh()
    with open(PATH, "w", encoding="utf-8") as f:
        json.dump(data, f)
        f.write("\n")
    print("ok")
