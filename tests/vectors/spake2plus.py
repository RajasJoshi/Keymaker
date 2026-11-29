"""SPAKE2+ (RFC 9383), suite P256-SHA256-HKDF-HMAC-SHA256, in plain Python.

An independent reference for the C++ core: pure-Python P-256 arithmetic, no
shared code with OpenSSL. NOT constant time and not for production; it only
produces and checks test vectors.

    python3 spake2plus.py      # runs the RFC 9383 test vector (self_test)
"""

from __future__ import annotations

import hashlib
import hmac

# ---------------------------------------------------------------- P-256
P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A = P - 3
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551  # group order ("p" in RFC 9383)
G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
     0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)
INF = None  # point at infinity

Point = "tuple[int, int] | None"


def on_curve(pt) -> bool:
    if pt is INF:
        return False
    x, y = pt
    return 0 <= x < P and 0 <= y < P and (y * y - (x * x * x + A * x + B)) % P == 0


def add(p1, p2):
    if p1 is INF:
        return p2
    if p2 is INF:
        return p1
    (x1, y1), (x2, y2) = p1, p2
    if x1 == x2 and (y1 + y2) % P == 0:
        return INF
    if p1 == p2:
        lam = (3 * x1 * x1 + A) * pow(2 * y1, -1, P) % P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x3 = (lam * lam - x1 - x2) % P
    return (x3, (lam * (x1 - x3) - y1) % P)


def neg(pt):
    return INF if pt is INF else (pt[0], (-pt[1]) % P)


def mul(k: int, pt):
    k %= N
    out, addend = INF, pt
    while k:
        if k & 1:
            out = add(out, addend)
        addend = add(addend, addend)
        k >>= 1
    return out


def encode(pt) -> bytes:
    """SEC1 uncompressed: 04 || x || y."""
    assert pt is not INF
    return b"\x04" + pt[0].to_bytes(32, "big") + pt[1].to_bytes(32, "big")


def decode(data: bytes):
    if len(data) != 65 or data[0] != 4:
        raise ValueError("not an uncompressed P-256 point")
    pt = (int.from_bytes(data[1:33], "big"), int.from_bytes(data[33:], "big"))
    if not on_curve(pt):
        raise ValueError("point not on P-256")
    return pt


# RFC 9383 section 4, P-256 (uncompressed form of the published compressed points).
M = decode(bytes.fromhex(
    "04886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f"
    "5ff355163e43ce224e0b0e65ff02ac8e5c7be09419c785e0ca547d55a12e2d20"))
NP = decode(bytes.fromhex(
    "04d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49"
    "07d60aa6bfade45008a636337f5168c64d9bd36034808cd564490b1e656edbe7"))  # "N" in the RFC


# ---------------------------------------------------------------- helpers
def le8(n: int) -> bytes:
    return n.to_bytes(8, "little")


def lp(b: bytes) -> bytes:
    """RFC 9383 len(S) || S with an 8-byte little-endian length."""
    return le8(len(b)) + b


def hkdf(ikm: bytes, info: bytes, length: int, salt: bytes = b"") -> bytes:
    prk = hmac.new(salt or b"\x00" * 32, ikm, hashlib.sha256).digest()
    out, block, i = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([i]), hashlib.sha256).digest()
        out += block
        i += 1
    return out[:length]


# ---------------------------------------------------------------- SPAKE2+
def scrypt(pw: bytes, salt: bytes, n: int, r: int, p: int, length: int) -> bytes:
    """scrypt (RFC 7914) via hashlib, with the memory limit set to exactly what
    the parameters need (B: p*128r bytes, V: 128r*(N+2) bytes), as the C++ core does."""
    return hashlib.scrypt(pw, salt=salt, n=n, r=r, p=p, maxmem=128 * r * (n + 2 + p), dklen=length)


def derive_w(pw: bytes, id_prover: bytes, id_verifier: bytes, salt: bytes,
             n: int, r: int, p: int) -> tuple[int, int]:
    """RFC 9383 3.2 with scrypt, 80 bytes (40 per half: 256 + 64 bits)."""
    data = lp(pw) + lp(id_prover) + lp(id_verifier)
    ws = scrypt(data, salt, n, r, p, 80)
    return int.from_bytes(ws[:40], "big") % N, int.from_bytes(ws[40:], "big") % N


def share_p(x: int, w0: int):
    return add(mul(x, G), mul(w0, M))


def share_v(y: int, w0: int):
    return add(mul(y, G), mul(w0, NP))


def prover_zv(x: int, w0: int, w1: int, Y):
    t = add(Y, neg(mul(w0, NP)))
    return mul(x, t), mul(w1, t)  # cofactor h = 1 for P-256


def verifier_zv(y: int, w0: int, L, X):
    return mul(y, add(X, neg(mul(w0, M)))), mul(y, L)


def transcript(context: bytes, id_p: bytes, id_v: bytes, X, Y, Z, V, w0: int) -> bytes:
    return (lp(context) + lp(id_p) + lp(id_v) + lp(encode(M)) + lp(encode(NP)) + lp(encode(X)) + lp(encode(Y))
            + lp(encode(Z)) + lp(encode(V)) + lp(w0.to_bytes(32, "big")))


def key_schedule(tt: bytes, X, Y) -> dict:
    k_main = hashlib.sha256(tt).digest()
    ck = hkdf(k_main, b"ConfirmationKeys", 64)
    k_cp, k_cv = ck[:32], ck[32:]
    return {
        "k_main": k_main,
        "k_confirm_p": k_cp,
        "k_confirm_v": k_cv,
        "confirm_p": hmac.new(k_cp, encode(Y), hashlib.sha256).digest(),
        "confirm_v": hmac.new(k_cv, encode(X), hashlib.sha256).digest(),
        "k_shared": hkdf(k_main, b"SharedKey", 32),
    }


def self_test() -> None:
    """RFC 9383 Appendix C, P256-SHA256-HKDF-HMAC-SHA256 (values copied from the
    published test vectors; w0/w1 are given directly there), and the RFC 7914
    §12 scrypt vector for the password hashing step."""
    h = bytes.fromhex
    assert scrypt(b"pleaseletmein", b"SodiumChloride", 16384, 8, 1, 64) == h(
        "7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2"
        "d5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887")
    w0 = 0xbb8e1bbcf3c48f62c08db243652ae55d3e5586053fca77102994f23ad95491b3
    w1 = 0x7e945f34d78785b8a3ef44d0df5a1a97d6b3b460409a345ca7830387a74b1dba
    x = 0xd1232c8e8693d02368976c174e2088851b8365d0d79a9eee709c6a05a2fad539
    y = 0x717a72348a182085109c8d3917d6c43d59b224dc6a7fc4f0483232fa6516d8b3
    L = mul(w1, G)
    assert encode(L) == h("04eb7c9db3d9a9eb1f8adab81b5794c1f13ae3e225efbe91ea487425854c7fc00f"
                          "00bfedcbd09b2400142d40a14f2064ef31dfaa903b91d1faea7093d835966efd")
    X, Y = share_p(x, w0), share_v(y, w0)
    assert encode(X) == h("04ef3bd051bf78a2234ec0df197f7828060fe9856503579bb1733009042c15c0c1"
                          "de127727f418b5966afadfdd95a6e4591d171056b333dab97a79c7193e341727")
    assert encode(Y) == h("04c0f65da0d11927bdf5d560c69e1d7d939a05b0e88291887d679fcadea75810fb"
                          "5cc1ca7494db39e82ff2f50665255d76173e09986ab46742c798a9a68437b048")
    Zp, Vp = prover_zv(x, w0, w1, Y)
    Zv, Vv = verifier_zv(y, w0, L, X)
    assert Zp == Zv and Vp == Vv
    assert encode(Zp) == h("04bbfce7dd7f277819c8da21544afb7964705569bdf12fb92aa388059408d50091"
                           "a0c5f1d3127f56813b5337f9e4e67e2ca633117a4fbd559946ab474356c41839")
    assert encode(Vp) == h("0458bf27c6bca011c9ce1930e8984a797a3419797b936629a5a937cf2f11c8b951"
                           "4b82b993da8a46e664f23db7c01edc87faa530db01c2ee405230b18997f16b68")
    tt = transcript(b"SPAKE2+-P256-SHA256-HKDF-SHA256-HMAC-SHA256 Test Vectors", b"client", b"server",
                    X, Y, Zp, Vp, w0)
    ks = key_schedule(tt, X, Y)
    assert ks["k_main"] == h("4c59e1ccf2cfb961aa31bd9434478a1089b56cd11542f53d3576fb6c2a438a29")
    assert ks["k_confirm_p"] == h("871ae3f7b78445e34438fb284504240239031c39d80ac23eb5ab9be5ad6db58a")
    assert ks["k_confirm_v"] == h("ccd53c7c1fa37b64a462b40db8be101cedcf838950162902054e644b400f1680")
    assert ks["confirm_p"] == h("926cc713504b9b4d76c9162ded04b5493e89109f6d89462cd33adc46fda27527")
    assert ks["confirm_v"] == h("9747bcc4f8fe9f63defee53ac9b07876d907d55047e6ff2def2e7529089d3e68")
    assert ks["k_shared"] == h("0c5f8ccd1413423a54f6c1fb26ff01534a87f893779c6e68666d772bfd91f3e7")


if __name__ == "__main__":
    self_test()
    print("RFC 9383 P-256 test vector: ok")
