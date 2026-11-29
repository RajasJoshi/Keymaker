# Protocol test vectors (v1)

`handshake_v1.json` pins every deterministic value in `docs/PROTOCOL.md`:
the SPAKE2+ registration record and exchange (shares, Z, V, transcript,
confirmations, K_shared), transcript hashes, record keys, encrypted records,
chunking, the signed-result digest, the site-profile envelope and the label QR.

* `spake2plus.py` is a **pure-Python SPAKE2+** (RFC 9383, P-256 arithmetic written
  out, no OpenSSL). It checks itself against the RFC 9383 test vector on every run.
  The one exception is the password hashing step: scrypt comes from Python's
  `hashlib` (which uses OpenSSL), because a pure-Python scrypt at 128 MiB would
  take minutes. It is checked against the RFC 7914 vector on every run, and the
  composition around it (input encoding, salt, splitting into w0 and w1) is
  written independently of the C++ core.
* `generate.py` is an **independent reference implementation** of the whole
  protocol: `spake2plus.py` plus Python `cryptography` for ECDSA, AES-GCM and
  PBKDF2 (site profiles). The C++ core (`core/`, built on OpenSSL) must reproduce the same bytes
  (`tests/unit/test_vectors.cpp`); two independent implementations agreeing is
  what makes the spec trustworthy.
* `inputs.json` holds the fixed inputs (SPAKE2+ scalars x and y, setup code, record IVs, …).
* `vector-device.key` / `vector-device.crt` is a fixed demo device (`Teton-3F9A2C`)
  issued by the demo CA in `demo/pki/`. Test-only, public on purpose.

ECDSA signatures are randomized, so the two signatures (device auth, result) are
created once, stored in `inputs.json`, and only verified afterwards.

```bash
python3 tests/vectors/generate.py --check   # CI: fails if anything would change
python3 tests/vectors/generate.py           # rewrite after an intentional spec change
python3 tests/vectors/generate.py --resign  # create new fixed signatures
```

Requires `python3-cryptography` (`sudo apt install python3-cryptography` on Ubuntu 24.04).

The fuzz targets (`fuzz/`) also start from these vectors: `fuzz/make_seeds.py`
turns them into seed corpora, and two harnesses replay the reference handshake to
get past the encryption.
