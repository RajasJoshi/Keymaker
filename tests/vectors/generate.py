#!/usr/bin/env python3
"""Reference test-vector generator for docs/PROTOCOL.md (v1).

An *independent* implementation of every deterministic step of the protocol:
Python `cryptography` for ECDSA / AES-GCM / PBKDF2, hashlib for scrypt, and the
pure-Python SPAKE2+ in spake2plus.py (checked against the RFC 9383 and RFC 7914
test vectors on every run). The C++ core must reproduce these values byte for
byte.

    python3 generate.py            # (re)write handshake_v1.json
    python3 generate.py --check    # fail if handshake_v1.json would change (CI)
    python3 generate.py --resign   # create new fixed signatures in inputs.json

ECDSA signatures are randomized, so they are created once (--resign, or when
missing), stored in inputs.json, and only *verified* afterwards.

Dev/test tool only; not shipped. Needs python3-cryptography (Ubuntu 24.04 apt
package is fine).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import spake2plus as sp2  # noqa: E402  (local module, after the path tweak)

ROOT = HERE.parent.parent
LABEL = b"TETON-PROV-v1"

# SPAKE2+ profile (PROTOCOL §4)
SPAKE_CONTEXT = LABEL + b"|spake2plus"
SPAKE_ID_PROVER = b""  # configurators are anonymous
SPAKE_SCRYPT_N, SPAKE_SCRYPT_R, SPAKE_SCRYPT_P = 1 << 17, 8, 1  # 128 MiB per derivation
SETUP_CODE_DIGITS = 10


def spake_id_verifier(device_id: str) -> bytes:
    return b"Teton-" + device_id.encode()


def spake_salt(device_id: str) -> bytes:
    return hashlib.sha256(LABEL + b"|spake2plus-salt|" + device_id.encode()).digest()


def parse_setup_code(text: str) -> str:
    """PROTOCOL §6: 10 digits; dashes and spaces are ignored."""
    code = text.replace("-", "").replace(" ", "")
    if len(code) != SETUP_CODE_DIGITS or not code.isascii() or not code.isdigit():
        raise ValueError("setup code must be 10 digits, like 12345-67890")
    return code


def spake_w(code: str, device_id: str) -> tuple[int, int]:
    """(w0, w1) for a setup code and device ID: the registration of PROTOCOL §4.1."""
    return sp2.derive_w(code.encode(), SPAKE_ID_PROVER, spake_id_verifier(device_id), spake_salt(device_id),
                        SPAKE_SCRYPT_N, SPAKE_SCRYPT_R, SPAKE_SCRYPT_P)


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def compact(obj: dict) -> bytes:
    # Fixed key order chosen by us; receivers never re-serialize (PROTOCOL §3).
    return json.dumps(obj, separators=(",", ":")).encode()


def th(ctx: bytes, *msgs: bytes) -> bytes:
    h = hashlib.sha256(LABEL + b"|" + ctx)
    for m in msgs:
        h.update(len(m).to_bytes(4, "big"))
        h.update(m)
    return h.digest()


def chunks(msg: bytes, mtu: int) -> list[bytes]:
    size = min(mtu - 3 - 1, 511)  # a chunk is at most 512 bytes (PROTOCOL §2.4)
    parts = [msg[i:i + size] for i in range(0, len(msg), size)] or [b""]
    out = []
    for i, p in enumerate(parts):
        hdr = (0x40 if i == 0 else 0) | (0x80 if i == len(parts) - 1 else 0)
        out.append(bytes([hdr]) + p)
    return out


def record_aad(direction: bytes, counter: int, th_: bytes) -> bytes:
    return LABEL + b"|record|" + direction + counter.to_bytes(8, "big") + th_


RECORD_PAD_BLOCK = 256


def pad(m: bytes) -> bytes:
    """pt = u16be(len(m)) || m || zeros, to the smallest multiple of 256 (PROTOCOL §5)."""
    assert len(m) <= 0xFFFF
    used = 2 + len(m)
    total = -(-used // RECORD_PAD_BLOCK) * RECORD_PAD_BLOCK
    return len(m).to_bytes(2, "big") + m + bytes(total - used)


def seal(key: bytes, direction: bytes, counter: int, th_: bytes, iv: bytes, m: bytes) -> bytes:
    # In production the 96-bit IV comes from OpenSSL's random generator and
    # travels in the record; here it is fixed for reproducibility.
    assert len(iv) == 12
    return AESGCM(key).encrypt(iv, pad(m), record_aad(direction, counter, th_))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--resign", action="store_true")
    args = ap.parse_args()

    inputs_path = HERE / "inputs.json"
    inp = json.loads(inputs_path.read_text())

    ca_cert = x509.load_pem_x509_certificate((ROOT / inp["ca_cert"]).read_bytes())
    dev_cert = x509.load_pem_x509_certificate((ROOT / inp["device_cert"]).read_bytes())
    dev_key = serialization.load_pem_private_key((ROOT / inp["device_key"]).read_bytes(), None)
    dev_pub = dev_cert.public_key()
    # Certificate is signed by the CA (sanity check of the fixture itself).
    ca_cert.public_key().verify(dev_cert.signature, dev_cert.tbs_certificate_bytes,
                                ec.ECDSA(dev_cert.signature_hash_algorithm))
    cert_der = dev_cert.public_bytes(serialization.Encoding.DER)

    device_id = inp["device_id"]
    code = parse_setup_code(inp["setup_code"])

    # --- registration (factory): the compute stores only (w0, L), never the code
    sp2.self_test()
    id_v = spake_id_verifier(device_id)
    salt_w = spake_salt(device_id)
    w0, w1 = spake_w(code, device_id)
    L = sp2.mul(w1, sp2.G)

    # --- handshake
    x, y = int(inp["spake_x"], 16), int(inp["spake_y"], 16)
    X, Y = sp2.share_p(x, w0), sp2.share_v(y, w0)
    m1 = compact({"t": "hello", "v": 1, "share": b64(sp2.encode(X))})
    m2 = compact({"t": "hello", "v": 1, "device_id": device_id, "share": b64(sp2.encode(Y)), "cert": b64(cert_der)})
    th2 = th(b"device-auth", m1, m2)
    if args.resign or "device_auth_sig" not in inp:
        inp["device_auth_sig"] = b64(dev_key.sign(th2, ec.ECDSA(hashes.SHA256())))
    sig = base64.b64decode(inp["device_auth_sig"])
    dev_pub.verify(sig, th2, ec.ECDSA(hashes.SHA256()))  # raises if wrong

    Zp, Vp = sp2.prover_zv(x, w0, w1, Y)
    Zv, Vv = sp2.verifier_zv(y, w0, L, X)
    assert (Zp, Vp) == (Zv, Vv)
    tt = sp2.transcript(SPAKE_CONTEXT, SPAKE_ID_PROVER, id_v, X, Y, Zp, Vp, w0)
    ks = sp2.key_schedule(tt, X, Y)
    m3 = compact({"t": "device_auth", "sig": inp["device_auth_sig"], "confirm": b64(ks["confirm_v"])})
    m4 = compact({"t": "confirm", "confirm": b64(ks["confirm_p"])})
    th_ = th(b"session", m1, m2, m3, m4)
    okm = HKDF(hashes.SHA256(), 64, salt=None, info=LABEL + b"|keys|" + th_).derive(ks["k_shared"])
    k_c2d, k_d2c = okm[:32], okm[32:]

    # A wrong code changes w0/w1, so the confirmation values no longer match.
    w0_bad, w1_bad = spake_w("0" * SETUP_CODE_DIGITS, device_id)
    X_bad = sp2.share_p(x, w0_bad)
    Zb, Vb = sp2.verifier_zv(y, w0, L, X_bad)  # what the real compute calculates
    ks_bad_v = sp2.key_schedule(sp2.transcript(SPAKE_CONTEXT, SPAKE_ID_PROVER, id_v, X_bad, Y, Zb, Vb, w0), X_bad, Y)
    Zbp, Vbp = sp2.prover_zv(x, w0_bad, w1_bad, Y)  # what the wrong-code configurator computes
    ks_bad_p = sp2.key_schedule(sp2.transcript(SPAKE_CONTEXT, SPAKE_ID_PROVER, id_v, X_bad, Y, Zbp, Vbp, w0_bad),
                                X_bad, Y)
    assert ks_bad_v["confirm_v"] != ks_bad_p["confirm_v"]

    auth_ok_pt = compact({"t": "auth_ok"})
    set_wifi_pt = compact(inp["set_wifi"])
    ivs = {k: bytes.fromhex(v) for k, v in inp["record_ivs"].items()}
    rec_d1 = seal(k_d2c, b"D2C\x00", 1, th_, ivs["d2c_1"], auth_ok_pt)
    rec_c1 = seal(k_c2d, b"C2D\x00", 1, th_, ivs["c2d_1"], set_wifi_pt)

    body = compact(inp["result_body"])
    result_digest = hashlib.sha256(LABEL + b"|result|" + th_ + body).digest()
    if args.resign or "result_sig" not in inp:
        inp["result_sig"] = b64(dev_key.sign(result_digest, ec.ECDSA(hashes.SHA256())))
    dev_pub.verify(base64.b64decode(inp["result_sig"]), result_digest, ec.ECDSA(hashes.SHA256()))

    sp = inp["site_profile"]
    salt, sp_nonce = bytes.fromhex(sp["salt"]), bytes.fromhex(sp["nonce"])
    sp_key = PBKDF2HMAC(hashes.SHA256(), 32, salt, sp["iterations"]).derive(sp["passphrase"].encode())
    sp_plain = compact(sp["profile"])
    sp_ct = AESGCM(sp_key).encrypt(sp_nonce, sp_plain, b"TETON-PROFILE-v1")
    envelope = "TETONPROFILE1:" + b64(salt + sp_nonce + sp_ct)

    out = {
        "_comment": "Generated by tests/vectors/generate.py from inputs.json - do not edit by hand.",
        "spec": "docs/PROTOCOL.md v1",
        "device_id": device_id,
        "setup_code": inp["setup_code"],
        "ca_cert_der_b64": b64(ca_cert.public_bytes(serialization.Encoding.DER)),
        "device_cert_der_b64": b64(cert_der),
        "spake_context": SPAKE_CONTEXT.decode(),
        "spake_id_prover": SPAKE_ID_PROVER.decode(),
        "spake_id_verifier": id_v.decode(),
        "spake_scrypt_n": SPAKE_SCRYPT_N,
        "spake_scrypt_r": SPAKE_SCRYPT_R,
        "spake_scrypt_p": SPAKE_SCRYPT_P,
        "spake_salt_hex": salt_w.hex(),
        "w0_hex": w0.to_bytes(32, "big").hex(),
        "w1_hex": w1.to_bytes(32, "big").hex(),
        "L_hex": sp2.encode(L).hex(),
        "x_hex": inp["spake_x"],
        "y_hex": inp["spake_y"],
        "share_p_hex": sp2.encode(X).hex(),
        "share_v_hex": sp2.encode(Y).hex(),
        "Z_hex": sp2.encode(Zp).hex(),
        "V_hex": sp2.encode(Vp).hex(),
        "tt_hex": tt.hex(),
        "k_main_hex": ks["k_main"].hex(),
        "k_confirm_p_hex": ks["k_confirm_p"].hex(),
        "k_confirm_v_hex": ks["k_confirm_v"].hex(),
        "confirm_p_hex": ks["confirm_p"].hex(),
        "confirm_v_hex": ks["confirm_v"].hex(),
        "k_shared_hex": ks["k_shared"].hex(),
        "wrong_code_0000000000_share_p_hex": sp2.encode(X_bad).hex(),
        "m1_b64": b64(m1),
        "m2_b64": b64(m2),
        "m3_b64": b64(m3),
        "m4_b64": b64(m4),
        "th2_hex": th2.hex(),
        "th_hex": th_.hex(),
        "k_c2d_hex": k_c2d.hex(),
        "k_d2c_hex": k_d2c.hex(),
        "auth_ok_plaintext_b64": b64(auth_ok_pt),
        "record_d2c_1_iv_hex": ivs["d2c_1"].hex(),
        "record_d2c_1_ct_b64": b64(rec_d1),
        "set_wifi_plaintext_b64": b64(set_wifi_pt),
        "set_wifi_padded_b64": b64(pad(set_wifi_pt)),
        "record_pad_block": RECORD_PAD_BLOCK,
        "record_c2d_1_iv_hex": ivs["c2d_1"].hex(),
        "record_c2d_1_ct_b64": b64(rec_c1),
        "result_body_b64": b64(body),
        "result_digest_hex": result_digest.hex(),
        "result_sig_b64": inp["result_sig"],
        "chunks_m2_mtu23_b64": [b64(c) for c in chunks(m2, 23)],
        "chunks_m2_mtu185_b64": [b64(c) for c in chunks(m2, 185)],
        "chunks_m1_mtu517_b64": [b64(c) for c in chunks(m1, 517)],
        "chunks_m2_mtu517_b64": [b64(c) for c in chunks(m2, 517)],
        "site_profile_passphrase": sp["passphrase"],
        "site_profile_iterations": sp["iterations"],
        "site_profile_key_hex": sp_key.hex(),
        "site_profile_plaintext_b64": b64(sp_plain),
        "site_profile_envelope": envelope,
        "label_qr": f"TETON:1;ID={device_id};CODE={inp['setup_code']};",
    }

    target = HERE / "handshake_v1.json"
    text = json.dumps(out, indent=2) + "\n"
    if args.check:
        if not target.exists() or target.read_text() != text:
            print("handshake_v1.json is out of date: run tests/vectors/generate.py", file=sys.stderr)
            return 1
        print("vectors up to date")
        return 0
    inputs_path.write_text(json.dumps(inp, indent=2) + "\n")
    target.write_text(text)
    print(f"wrote {target.relative_to(ROOT)} ({len(out)} values)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
