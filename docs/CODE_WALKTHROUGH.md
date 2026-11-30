# Keymaker code walkthrough (Stages 2–3)

This document explains the code in depth (the Stage 2 core, and the Stage 3
compute agent in §20): what each part does, how it
does it, and *why* it is built that way. It is meant to be read alongside the
source. `docs/PROTOCOL.md` says what must happen on the wire;
`docs/CODE_FLOW.md` has the diagrams; this file explains the code in between.

Code snippets are copied from the source and shortened where marked `…`.

## Contents

1. [The shape of the code](#1-the-shape-of-the-code)
2. [Foundations: bytes, secrets, errors](#2-foundations-bytes-secrets-errors)
3. [Encoding and framing: base64, JSON, chunks](#3-encoding-and-framing-base64-json-chunks)
4. [OpenSSL glue and crypto primitives](#4-openssl-glue-and-crypto-primitives)
5. [SPAKE2+ in depth](#5-spake2-in-depth)
6. [Device certificates](#6-device-certificates)
7. [Wire messages, credentials, labels](#7-wire-messages-credentials-labels)
8. [The compute session](#8-the-compute-session)
9. [The configurator session](#9-the-configurator-session)
10. [The encrypted channel](#10-the-encrypted-channel)
11. [Site profiles](#11-site-profiles)
12. [The link layer and the simulated BLE radio](#12-the-link-layer-and-the-simulated-ble-radio)
13. [The life of a Wi-Fi password](#13-the-life-of-a-wi-fi-password)
14. [Tests](#14-tests)
15. [Fuzzing](#15-fuzzing)
16. [Build, warnings, hardening, static analysis, CI](#16-build-warnings-hardening-static-analysis-ci)
17. [One session, step by step](#17-one-session-step-by-step)
18. [How to change things safely](#18-how-to-change-things-safely)
19. [Known limits](#19-known-limits)
20. [The compute agent (Stage 3)](#20-the-compute-agent-stage-3)
21. [The configurator (Stage 4)](#21-the-configurator-stage-4)
22. [Batches and receipt audit (Stage 5)](#22-batches-and-receipt-audit-stage-5)
23. [GUI, packaging and releases (Stage 6)](#23-gui-packaging-and-releases-stage-6)
24. [Risk-register fixes (2026-11-30)](#24-risk-register-fixes-2026-11-30)
25. [Stage 7: evidence](#25-stage-7-evidence)
26. [The configurator in detail](#26-the-configurator-in-detail)
27. [The compute daemon in detail](#27-the-compute-daemon-in-detail)
28. [Packaging, CI and releases in detail](#28-packaging-ci-and-releases-in-detail)
29. [Security model, evidence and compliance in brief](#29-security-model-evidence-and-compliance-in-brief)
30. [Decisions and their reasons](#30-decisions-and-their-reasons)
31. [History: what changed and why](#31-history-what-changed-and-why)
32. [What the hardware tests found](#32-what-the-hardware-tests-found)
33. [Explaining it: likely questions](#33-explaining-it-likely-questions)
34. [Alternatives, zero trust and brute force](#34-alternatives-zero-trust-and-brute-force)

---

## 1. The shape of the code

```
core/   keymaker_core   protocol + security logic. No radio, no files, no sockets, no clock.
link/   keymaker_link   moves bytes: transport interface + simulated BLE over localhost TCP
compute/ keymaker_compute + keymaker-compute: the compute agent (Stage 3, section 20)
cli/    keymaker_cli + keymaker: the configurator (Stage 4, section 21)
gui/    keymaker-gui: GTK 4 technician GUI over keymaker --json (Python, section 23)
tests/  GoogleTest suite (122 tests + 2 on D-Bus) + Python harnesses + independent reference (tests/vectors/)
fuzz/   9 libFuzzer targets + seed generator + smoke runner
cmake/  warnings, hardening, sanitizers, clang-tidy wiring
```

About 18,600 lines in total (2026-11-30): 4,900 in `core/`, 650 in `link/`,
3,800 in `compute/`, 2,900 in `cli/`, 560 in `gui/`, 5,100 in tests, 720 in
fuzz harnesses.

### Sans-IO: the one design decision everything follows from

`keymaker_core` never performs I/O. A session is a value you feed:

```cpp
// compute side
std::vector<DeviceEvent> DeviceSession::handle(ByteView raw, AttemptStore& store, std::uint64_t now_unix);
// configurator side
Result<ConfigEvent> ConfiguratorSession::handle(ByteView raw);
```

You pass in a complete message, somewhere to persist the lockout counter, and
the current time. You get back *what to do*: bytes to send, a request to act
on, or "close". The caller owns the loop and the radio.

Why this matters:

* **Testable without hardware.** The 30 session tests pass messages between two
  sessions in memory. The two end-to-end tests do the same over sockets.
* **Deterministic.** Time is a parameter, so lockout timing (including a clock
  that jumps backwards) is tested exactly, not with `sleep()`.
* **One implementation of the rules.** Stage 3 (BlueZ compute) and Stage 4
  (CLI configurator) add no protocol logic. They only pump bytes. A security
  bug can only live in one place.

### Dependency direction

```
link  ──▶ core::chunk
core: device, configurator ──▶ spake2plus, cert, msg, wifi, label, crypto
      spake2plus, cert, profile ──▶ crypto ──▶ aead, ossl (private)
      msg, wifi, profile ──▶ json (private) ──▶ nlohmann/json
everything ──▶ bytes, error, constants
```

`core/src/*.hpp` (`ossl.hpp`, `aead.hpp`, `json.hpp`) are **private** headers.
Nothing outside `core/` sees OpenSSL or nlohmann types, so a future change of
crypto or JSON library would not touch the public API.

---

## 2. Foundations: bytes, secrets, errors

### 2.1 `bytes.hpp`

```cpp
using Bytes = std::vector<std::uint8_t>;
using ByteView = std::span<const std::uint8_t>;
```

`ByteView` is used for every input parameter. It accepts a `Bytes`, a
`std::array`, a `SecureBytes`, or a sub-range of any of them, without copying
and without a raw pointer/length pair.

#### Secret-holding types

The rule in this codebase: **a secret never lives in a type that does not wipe
itself.**

| Type | Holds | How it wipes |
|---|---|---|
| `SecureBytes` | keys material, decrypted plaintext, SPAKE2+ transcripts | `std::vector` with `SecureAllocator`: memory is wiped in `deallocate`, so it is wiped on destruction **and every time the vector grows and moves** |
| `SecretArray<N>` | fixed-size keys and scalars (`crypto::Key`, `spake2plus::Scalar`) | wipes in its destructor; the *moved-from* side is wiped too |
| `Secret` | Wi-Fi password, setup code | wraps a `SecureBytes` |

```cpp
template <class T> struct SecureAllocator {
    …
    void deallocate(T* ptr, std::size_t n) noexcept {
        secure_wipe(ptr, n * sizeof(T));          // OPENSSL_cleanse: cannot be optimised away
        std::allocator<T>{}.deallocate(ptr, n);
    }
};
```

Why not `std::string`? Short strings (up to 15 characters in libstdc++) live
*inside* the string object (the small-string optimisation) and never touch the
allocator, so a wiping allocator would not see them. `Secret` stores its bytes
in a `SecureBytes`, which always goes through the allocator.

Why wipe the moved-from `SecretArray`? A `std::array` "move" is a copy. Without
the explicit wipe, every move would leave a second copy of the key behind.

#### The C-interop fence

```cpp
#pragma clang unsafe_buffer_usage begin
inline ByteView as_bytes(std::string_view s) noexcept {
    return {reinterpret_cast<const std::uint8_t*>(s.data()), s.size()};
}
…
#pragma clang unsafe_buffer_usage end
```

The whole project compiles with Clang's **Safe Buffers** warning
(`-Wunsafe-buffer-usage`) as an error. It forbids raw pointer arithmetic and
building spans from a pointer plus a length. The only exceptions are fenced
with this pragma, and there are very few: here, the DER copy in `device.cpp`,
the CN copy in `cert.cpp`, and the fuzzer entry point. Each fence is a place
where the length provably comes from the same object as the pointer.

### 2.2 `error.hpp`

```cpp
template <class T> using Result = std::expected<T, Error>;
using Status = std::expected<void, Error>;
inline std::unexpected<Error> fail(ErrorKind kind, std::string message);
```

Every fallible function returns `Result<T>`. `std::expected` is
`[[nodiscard]]`, and the build treats warnings as errors, so **an ignored error
does not compile**.

The error policy has three tiers:

| Situation | What happens | Example |
|---|---|---|
| Bad input from the peer or the user | `Result` error, session closes | malformed JSON, wrong code, bad certificate |
| A Keymaker programming bug | aborts (via `_GLIBCXX_ASSERTIONS`, sanitizers, or `std::expected::value()` on an error) | out-of-range index |
| OpenSSL fails on input that cannot be invalid | `ossl::fatal()` prints the reason and aborts | `EVP_EncryptInit` failing with a valid 32-byte key (out of memory, broken library) |

The third tier is deliberate. If OpenSSL cannot encrypt with a valid key,
continuing could mean sending something unencrypted or unauthenticated.
Stopping is the only safe answer. **No peer input can reach `fatal()`**; the
fuzzers verify this by never crashing.

`ErrorKind` lets callers react without parsing strings: the CLI (Stage 4) will
map `WrongCode` to "the setup code does not match this compute", `WrongDevice`
to "this is a different compute than the label", and so on.

### 2.3 `constants.hpp`

Protocol label and version, size limits, lockout numbers, the GATT UUIDs, and
`is_valid_device_id()` (exactly six of `0-9A-F`). Every limit in the protocol is
a named constant here, so tests and code cannot drift apart.

---

## 3. Encoding and framing: base64, JSON, chunks

### 3.1 Strict base64 (`base64.cpp`)

Decoding rejects:

* lengths that are not a multiple of 4,
* any character outside the RFC 4648 alphabet (including whitespace and newlines),
* `=` anywhere except trailing padding,
* non-zero padding bits (for example `QR==` instead of `QQ==` for byte `0x41`).

That last rule makes the encoding **canonical**: every byte string has exactly
one valid base64 text. This matters because transcript hashes cover the raw
message bytes. If two base64 spellings decoded to the same bytes, an attacker
could change a message's bytes without changing its meaning, which is the kind
of ambiguity that has broken real protocols. `fuzz_text` checks the property:
anything accepted must re-encode to exactly the same text.

### 3.2 Hardened JSON (`json.hpp`, `json.cpp`)

nlohmann/json is used behind a private wrapper with two passes.

**Pass 1: structure check, before any parsing into objects.** A streaming (SAX)
handler, `StrictValidator`, sees every token:

```cpp
bool key(string_t& k) {
    …
    return frames_.back().keys.insert(k).second; // false => duplicate key
}
bool push(bool is_object) {
    if (frames_.size() >= kMaxDepth) {           // kMaxDepth = 8
        return false;
    }
    …
}
```

* **Duplicate keys are rejected.** `{"v":1,"v":2}` is legal JSON, but parsers
  disagree on which value wins. If the configurator's parser and a future
  compute's parser disagreed, they could see different messages under the same
  transcript hash.
* **Nesting deeper than 8 is rejected**, so a hostile message cannot exhaust the
  stack with `[[[[[[…`.
* Binary types are refused.

**Pass 2: parse with exceptions off** (`Value::parse(…, nullptr, false)`),
require an object, then read fields through `json::Object`:

```cpp
Result<std::string> Object::string(std::string_view key) const;
Result<std::uint64_t> Object::uint(std::string_view key) const;
Result<std::optional<std::string>> Object::opt_string(std::string_view key) const;
…
```

Each accessor checks the type, and its error says **which field**, never what
was in it:

```cpp
Error Object::bad(std::string_view key) const {
    return {ErrorKind::Protocol, fmt_error(what_, "field '" + std::string(key) + "'")};
}
```

So `{"t":"set_wifi","psk":12345}` fails with `malformed set_wifi (field 'psk')`.
The password value can never end up in a log through an error message. A test
(`ParseErrorsNeverEchoMessageContent`) sends a fake password in every field
position and checks no error contains it.

**Wiping.** `wipe_string(j, "psk")` overwrites a string inside a parsed JSON
object before the object is freed. `dump_secure()` serialises into a
`SecureBytes` and wipes the temporary `std::string` and the secret fields of
the source object.

### 3.3 Chunking (`chunk.hpp`, `chunk.cpp`)

BLE moves data in ATT packets. With the smallest ATT MTU (23 bytes), 3 bytes
are the ATT header, leaving 20 for us; one of those is our chunk header, so
**19 bytes of message per chunk**:

```
kOverhead = 4   // ATT header (3) + our header (1)
kMaxChunk = 512 // largest ATT attribute value
payload per chunk = min(mtu - 4, 511)
```

The cap matters only above MTU 516: at the common 517 the MTU alone would
allow a 514-byte chunk, but an attribute value is at most 512 bytes, and
BlueZ cuts a longer notification to 512 without an error. The Stage 3
hardware test lost the last 2 bytes of M2's first chunk that way.

Header byte:

| Bit | Value | Meaning |
|---|---|---|
| 7 | `0x80` `kFinal` | last chunk of the message |
| 6 | `0x40` `kStart` | first chunk of the message |
| 0–5 | `0x3F` `kReservedBits` | must be zero |

A one-chunk message has header `0xC0`. A `static_assert` proves the three groups
cover the byte exactly, so a future edit cannot leave a bit unaccounted for.

Here is M1 at MTU 23, from a real air capture:

```
C->D    0.173   20 0x40 {"t":"hello","v":1,       ← START, 19 message bytes
C->D    0.173   20 0x00 "share":"BP0vTYaUsV       ← middle
…                                                  ← … ends with an 0x80 chunk
```

`Reassembler::push()` enforces, per direction:

* empty chunk → error;
* reserved bits set → error, and the partial message is dropped;
* a continuation without a START → error;
* a START mid-message → discards the partial message and starts again;
* total over 8192 bytes → error, buffer dropped.

Errors reset the buffer so a malformed chunk cannot leave stale bytes to be
glued onto the next message.

---

## 4. OpenSSL glue and crypto primitives

### 4.1 `ossl.hpp`: ownership for every OpenSSL object

```cpp
template <auto Free> struct Deleter {
    template <class T> void operator()(T* p) const noexcept { Free(p); }
};
using PkeyPtr    = std::unique_ptr<EVP_PKEY, Deleter<EVP_PKEY_free>>;
using EcPointPtr = std::unique_ptr<EC_POINT, Deleter<EC_POINT_clear_free>>;
using SecretBnPtr = std::unique_ptr<BIGNUM, Deleter<BN_clear_free>>;
…
```

Every OpenSSL allocation is owned by a smart pointer from the line it is
created. Early returns and error paths cannot leak. Types that can hold secrets
use the clearing free functions (`EC_POINT_clear_free`, `BN_clear_free`).

`fetch_cipher("AES-256-GCM")`, `fetch_md("SHA2-256")`, `fetch_kdf("HKDF")` …
look algorithms up by name instead of using legacy shortcuts like
`EVP_aes_256_gcm()`, so the system's OpenSSL configuration decides which
provider serves them.

`ossl::to_int()` converts sizes for OpenSSL's `int` parameters and aborts if a
size would not fit, instead of silently truncating.

### 4.2 Keys: `EcKey`

`EcKey` wraps an `EVP_PKEY` holding a P-256 key.

* `from_pkcs8_pem()` loads the device's private key. It passes a passphrase
  callback that always fails, so an encrypted key file is refused instead of
  OpenSSL prompting on a terminal (which would hang a headless compute).
* `from_public_point()` validates the point fully (`EVP_PKEY_public_check`).
* `from_native()` refuses anything that is not P-256 (`is_p256()` asks OpenSSL
  for the group name).
* `from_private_scalar()` is for test vectors: it rejects 0 and anything ≥ the
  group order.

### 4.3 Hashing and the transcript

```cpp
Hash transcript_hash(std::string_view ctx, std::initializer_list<ByteView> msgs) {
    Sha256 h;
    h.update(kLabel);          // "TETON-PROV-v1"
    h.update("|");
    h.update(ctx);             // "device-auth" or "session"
    for (const ByteView m : msgs) {
        … u32 big-endian length of m …
        h.update(be);
        h.update(m);
    }
    return h.finish();
}
```

The transcript hash is the session's fingerprint. Two details make it sound:

* **Length prefixes.** Without them, messages `"ab" + "c"` and `"a" + "bc"`
  would hash the same. With them, message boundaries are part of the hash.
* **Context strings.** `TH2` (what the compute signs) and `TH` (what keys and
  records are bound to) use different contexts, so a value computed for one
  purpose can never be reused for the other (domain separation).

Receivers hash the **exact bytes received**, never a re-serialisation. Any
change to any handshake message (one flipped bit, reordered keys) changes TH,
which breaks the signature, the confirmation values and every record key.

### 4.4 Signatures

`sign()` / `verify()` use `EVP_DigestSign` with SHA-256: ECDSA-P256-SHA256 with
DER-encoded signatures. `verify()` returns a plain `bool`: a bad signature from
a peer is an expected outcome, not an exceptional one, so callers turn it into
`ErrorKind::BadSignature` themselves.

`result_digest(th, body) = SHA-256("TETON-PROV-v1" | "|result|" | TH | body)`.
The compute signs this for the provisioning result. Including TH binds the
result to *this* session, so an old "ok" result cannot be replayed into a new
session.

### 4.5 KDF, MAC, comparison

* `hkdf_sha256(ikm, salt, info, length)`: RFC 5869 HKDF. An empty salt means
  the RFC default (zeros); the salt parameter is simply omitted.
* `hmac_sha256(key, data)`.
* `scrypt(password, salt, {n, r, p}, out)`: RFC 7914 through OpenSSL's `SCRYPT`
  KDF, with the memory limit set to exactly what the parameters need. Used
  only for the SPAKE2+ registration (§5.2).
* `equal_ct(a, b)`: `CRYPTO_memcmp`. **Every comparison of secret-derived
  values uses it** (the SPAKE2+ confirmations). A normal `==` stops at the first
  differing byte, so its timing reveals how many leading bytes matched.

### 4.6 AES-256-GCM (`aead.hpp`, `aead.cpp`)

The only file that calls OpenSSL's cipher API. Records and site profiles both
use it.

```cpp
Sealed seal(ByteView key, ByteView aad, ByteView plaintext);       // OpenSSL makes the IV
Bytes seal_with_iv(ByteView key, const Iv& iv, ByteView aad, ByteView plaintext); // vectors/fuzz only
Result<SecureBytes> open(ByteView key, ByteView iv, ByteView aad, ByteView ct_and_tag);
```

**Why `seal()` takes no IV.** GCM's one catastrophic failure mode is
encrypting two messages with the same key and IV: it leaks the XOR of the
plaintexts and lets an attacker forge messages. `seal()` initialises the cipher
with a key only, so OpenSSL generates a fresh random 96-bit IV and hands it
back (`OSSL_CIPHER_PARAM_UPDATED_IV`). No bug in Keymaker's counters can ever
cause IV reuse.

**`open()` never returns unauthenticated plaintext.** Decryption writes into a
`SecureBytes`; if the tag check in `EVP_DecryptFinal_ex` fails, the function
returns an error and that buffer is wiped as it goes out of scope. Every failure
(wrong key, IV, AAD, or tampered bytes) gives the same error, so an attacker
learns nothing about *why* it failed.

---

## 5. SPAKE2+ in depth

`spake2plus.hpp` / `spake2plus.cpp` implement RFC 9383, ciphersuite
P256-SHA256-HKDF-HMAC-SHA256.

### 5.1 What problem it solves

The setup code has only 10^8 possible values. Any value that lets someone check
a guess offline makes the code worthless: a laptop tries all 10^8 in seconds.
A PAKE (password-authenticated key exchange) lets two parties who share a weak
secret agree on a strong key such that:

* an eavesdropper learns nothing that can be checked against a guess;
* an active attacker gets **exactly one guess per connection**;
* both sides prove they know the secret, at the same time.

SPAKE2+ is the *augmented* variant: the compute (Verifier) stores a value
derived from the code, not the code itself.

### 5.2 Registration: from code to stored record

```cpp
ProverSecrets derive_secrets(ByteView password, const Params& params, ByteView salt, const crypto::ScryptParams& cost);
```

1. Build the scrypt input: `len(code)‖code ‖ len(idProver)‖idProver ‖ len(idVerifier)‖idVerifier`,
   with 8-byte little-endian lengths (RFC 9383's `len()`).
2. `scrypt(input, salt, N = 2^17, r = 8, p = 1, 80 bytes)` through
   `crypto::scrypt()`, which calls OpenSSL's `SCRYPT` KDF. It hands OpenSSL a
   memory limit of exactly `128·r·(N + 2 + p)` bytes, what these parameters
   need, so a wrong parameter fails instead of quietly allocating more.
   `ScryptMatchesRfc7914` pins the primitive to the RFC's published vector.
3. Split into two 40-byte halves; reduce each modulo the group order n.
   40 bytes = 320 bits, 64 bits more than n, so the reduction is almost
   perfectly uniform (RFC 9383 §3.2).

Keymaker's profile:

* `password` = the 10 digits, separators removed;
* `idProver` = `""` (configurators are anonymous);
* `idVerifier` = `"Teton-3F9A2C"`;
* `salt` = `SHA-256("TETON-PROV-v1|spake2plus-salt|3F9A2C")`.

Binding the device ID into both the salt and the identities means **the same
code on two computes gives unrelated records** (tested by
`TheRecordIsBoundToTheDeviceId`), and brute-forcing one compute's record does
nothing for another.

`make_record()` computes `L = w1·P` (P is the curve's base point). The compute
stores `(w0, L)`. The configurator recomputes `(w0, w1)` from the label every
session.

**Why scrypt, and why it costs the compute nothing.** Only two parties ever
run the derivation: the factory, once per device, and the configurator, once
per session. The compute only uses `(w0, L)`. So the derivation can be heavy
(128 MiB, about 0.3 s on a laptop) without slowing any compute down, and that
weight is exactly what someone who steals a record has to pay per guess.
scrypt is memory-hard: every guess needs its own 128 MiB, which limits how
many guesses a GPU can run at once, where PBKDF2 needed almost no memory.
Argon2id would be the first choice, but OpenSSL only has it from 3.2 and
Ubuntu 24.04 ships 3.0 (PROTOCOL §4.1).

### 5.3 The exchange, with the maths in plain terms

M and N are two fixed points published in the RFC, chosen so that nobody knows
their discrete logarithm relative to P (nobody knows an `m` with `M = m·P`).

```
Configurator (knows w0, w1)              Compute (knows w0, L = w1·P)
x random                                 y random
X = x·P + w0·M      ── shareP ──▶
                    ◀── shareV ──        Y = y·P + w0·N
Z = x·(Y − w0·N)                         Z = y·(X − w0·M)
V = w1·(Y − w0·N)                        V = y·L
```

**Why both sides get the same Z and V.** Subtracting `w0·N` from Y removes the
blinding and leaves `y·P`; then `Z = x·y·P`. The compute does the mirror image:
`X − w0·M = x·P`, so `Z = y·x·P`. Similarly `V = w1·y·P` on both sides.

**Why a wrong code gives nothing to test offline.** An attacker without w0
picks some guess `w0'` and sends `X = x·P + w0'·M`. The compute calculates
`X − w0·M = x·P + (w0' − w0)·M`. To compute the resulting Z for a *second*
guess, the attacker would need `y·M` with y unknown, which is the hard
Diffie–Hellman problem. So each connection tests exactly the one guess baked
into X.

**Why the compute's stored data is weaker than the code but not trivial.**
Someone who steals `(w0, L)` can derive w0 for every possible code and compare.
With 10^10 codes and a 128 MiB scrypt run per guess, that is roughly a month
of one high-end GPU per device (a rough estimate; it was under an hour with
8 digits and PBKDF2). Slower, not impossible, so the record is still treated
as a secret. That is the limit documented in `PROTOCOL.md` §14.

### 5.4 Key schedule

```cpp
Keys key_schedule(const Params& p, const Point& x_share, const Point& y_share,
                  const Point& z, const Point& v, const Scalar& w0) {
    SecureBytes tt;                       // holds Z, V and w0: wiped on release
    append_lp(tt, as_bytes(p.context));
    append_lp(tt, as_bytes(p.id_prover));
    append_lp(tt, as_bytes(p.id_verifier));
    append_lp(tt, kM);
    append_lp(tt, kN);
    append_lp(tt, x_share);
    append_lp(tt, y_share);
    append_lp(tt, z);
    append_lp(tt, v);
    append_lp(tt, w0.bytes);
    … K_main = SHA-256(TT)
    … K_confirmP ‖ K_confirmV = HKDF(K_main, info "ConfirmationKeys", 64)
    k.confirm_p = hmac_sha256(K_confirmP, shareV);
    k.confirm_v = hmac_sha256(K_confirmV, shareP);
    … K_shared  = HKDF(K_main, info "SharedKey", 32)
}
```

Everything that defines the run is in TT: who is talking, the fixed points,
both shares, both secrets. The confirmation values are MACs over the *other*
side's share, so each side proves it computed the same TT. `TT`, `K_main` and
the confirmation keys are wiped as they go out of scope.

### 5.5 How the code protects the maths

The `Curve` helper wraps a P-256 group and a secure `BN_CTX`.

* **Point decoding** accepts only 65-byte uncompressed points (`0x04‖X‖Y`),
  requires `EC_POINT_oct2point` to succeed and `EC_POINT_is_on_curve`, and
  rejects the point at infinity. P-256 has cofactor 1, so every other point on
  the curve is in the prime-order group: no small-subgroup tricks.
* **Identity check after the maths.** If Z or V comes out as the point at
  infinity, the run aborts (RFC requirement). That happens exactly when a share
  equals `w0·M` or `w0·N`, a share built to cancel the blinding. The test
  `SharesThatCancelTheBlindingAreRejected` sends those exact points.
* **Constant time.** Every multiplication is a single-scalar `EC_POINT_mul`
  call:

  ```cpp
  // shareP = x*P + w0*M   computed as two separate multiplications, then an add
  share_p_ = c.encode(c.add(c.mul_g(xb.get()).get(), c.mul(c.fixed(kM).get(), w0.get()).get()).get());
  ```

  OpenSSL uses its constant-time ladder for single-scalar multiplication. A
  combined `x·P + w0·M` call would use a faster multi-scalar algorithm that is
  *not* constant time, which could leak bits of w0 through timing.
* **Secret scalars** (`x`, `y`, `w0`, `w1`) are loaded into `BN_secure_new()`
  memory with `BN_FLG_CONSTTIME` set, and freed with `BN_clear_free`.
* **Random scalars** come from `BN_priv_rand_range_ex` (uniform in [0, n)) with
  a retry on zero.
* **Fixed-scalar entry points** (`Prover::start_with_scalar`,
  `respond_with_scalar`) exist only so the test vectors are reproducible. They
  reject scalars ≥ n or of the wrong length.

### 5.6 How it is verified

* `tests/vectors/spake2plus.py` implements the same thing in pure Python (point
  addition and multiplication written out, no OpenSSL) and checks itself against
  the **RFC 9383 test vector** on every run.
* `test_spake2plus.cpp` checks the C++ against the same RFC vector.
* `test_vectors.cpp` checks the C++ against the Python on Keymaker's own
  parameters, byte for byte (w0, w1, L, shares, confirmations, K_shared).

Two independent implementations, both matching the RFC and each other.

---

## 6. Device certificates

`cert.hpp` / `cert.cpp`.

`TrustAnchor` holds the pinned demo CA's public key and a denylist. Its
constructor is private: you get one only from `from_pem()` / `from_der()`, which
check that the certificate really is a CA. `revoke()` normalises serials
(lowercase, leading zeros dropped) so `007E7E0001` and `7e7e0001` match.

`verify_device_cert(anchor, der, claimed_id, label_id, now)` runs the checks in
this order, each failing fast:

```cpp
if (X509_get_signature_nid(x.get()) != NID_ecdsa_with_SHA256) …   // algorithm pinned
if (X509_verify(x.get(), anchor.key().native()) != 1) …            // signed by our CA
… not_before / not_after vs now …                                  // validity
if ((flags & EXFLAG_INVALID) != 0U) …                               // malformed extensions
if ((flags & EXFLAG_CRITICAL) != 0U) …                              // unknown critical extension
if ((flags & EXFLAG_BCONS) == 0U) …                                 // basicConstraints present
if ((flags & EXFLAG_CA) != 0U) …                                    // CA:FALSE
… KU_DIGITAL_SIGNATURE …                                            // may sign
… EcKey::from_native(pub) …                                         // P-256 only
if (single_common_name(x.get()) != expected_cn) …                   // exactly one CN = Teton-<ID>
if (claimed_id != label_id) … ErrorKind::WrongDevice                // the compute on the label
… denylist …                                                        // not revoked
```

Notes on the less obvious checks:

* **Signature algorithm pinned.** Only ECDSA-SHA256 is accepted, so a
  certificate signed with something weaker is rejected before verification.
* **Unknown critical extensions.** RFC 5280 §4.2 says a verifier must reject a
  certificate with a critical extension it does not understand. OpenSSL sets
  `EXFLAG_CRITICAL` for exactly that case, so one flag test covers it. Only the
  pinned CA can issue certificates, so this is defence in depth
  (`CertificateWithAnUnknownCriticalExtensionIsRejected`).
* **Exactly one common name.** A certificate with two CNs could make different
  parsers read different names. `single_common_name()` returns `nullopt` if the
  CN is missing, repeated, or not valid UTF-8.
* **Name vs label.** A genuine Teton certificate issued to *another* compute
  passes the CA check. The CN and label checks are what stop a technician
  provisioning the wrong box (`GenuineCertificateForAnotherDeviceIsRejected`).
* **Time is a parameter.** `now` comes from the caller, so expiry is testable;
  the error tells the technician to check the clock if the certificate looks
  "not yet valid".

The certificate check runs as soon as M2 arrives, before any SPAKE2+ maths.

---

## 7. Wire messages, credentials, labels

### 7.1 `msg.hpp` / `msg.cpp`

**Builders** produce one message type each, with keys in a fixed order (using
nlohmann's `ordered_json`), so the bytes match the Python reference exactly:

```cpp
Bytes client_hello(ByteView share);                                   // M1
Bytes server_hello(std::string_view device_id, ByteView share, ByteView cert); // M2
Bytes device_auth(ByteView sig, ByteView confirm);                    // M3
Bytes confirm(ByteView confirm);                                      // M4
Bytes record(std::uint64_t n, std::string_view iv_b64, std::string_view ct_b64);
SecureBytes inner_set_wifi(const WifiCredentials& c);                 // contains the password
…
```

**Parsers** return a typed variant per *receiver*:

```cpp
using ToDevice       = std::variant<ClientHello, Confirm, Record>;
using ToConfigurator = std::variant<ServerHello, DeviceAuth, Record, PlainError>;
using Inner          = std::variant<AuthOk, Scan, SetWifi, Networks, StatusUpdate, ResultMsg, Finish, Bye, InnerError>;
```

A compute parser has no case for `device_auth`, so a compute cannot be confused
by one. The `"t"` field selects the case, and unknown types are errors. Binary
fields are decoded with strict base64 at parse time, so sessions only ever see
decoded bytes.

**`parse_set_wifi`** is careful with the password: it reads `psk` straight into
a `Secret` and calls `wipe_string(j, "psk")` on **every** path out of the
function, including the error paths, so the parsed JSON object never frees an
unwiped copy.

### 7.2 `wifi.hpp` / `wifi.cpp`

`WifiCredentials::validate()` mirrors what Wi-Fi itself allows:

| Security | Password rule |
|---|---|
| WPA2, WPA2/WPA3 mixed | 8–63 printable ASCII, or exactly 64 hex digits (a raw PSK) |
| WPA3 (SAE) | 1–128 characters (UTF-8 counted as characters) |
| Open | must be empty |

plus SSID 1–32 bytes and an optional 2-letter uppercase country code.
Enterprise and WEP parse (so a scan can show them) but `request_set_wifi`
refuses them.

Validation runs on **both** sides: the configurator refuses to send bad
credentials, and the compute answers bad ones with an encrypted `bad_request`
instead of passing them to NetworkManager.

`ResultBody` is the provisioning outcome (ok, device ID, SSID, IP, compute,
reachability, failure reason, boot ID, uptime). It round-trips through
`to_json()` / `from_json()` byte for byte, which `fuzz_messages` checks.

### 7.3 `label.hpp` / `label.cpp`

`SetupCode::parse()` accepts `1234567890`, `12345-67890` or `12345 67890`,
collects exactly `kSetupCodeDigits` (10) digits into a `SecureBytes`, and stores
them as a `Secret`. `formatted()` gives `12345-67890` for display. An old
8-digit code is refused with a message that shows the expected form.

`Label::parse()` reads the QR text `TETON:1;ID=3F9A2C;CODE=1234567890;`. The
`TETON:1;` prefix carries a version, and unknown fields are ignored, so a
future label can add fields without breaking old configurators. `Label::make()`
upper-cases and trims a typed ID.

---

## 8. The compute session

`device.hpp` / `device.cpp`.

### 8.1 Identity and storage

```cpp
struct DeviceIdentity {
    std::string device_id;
    Bytes cert_der;
    crypto::EcKey signing_key;
    spake2plus::VerifierRecord verifier;   // (w0, L), never the code
};
```

Sessions hold it as `std::shared_ptr<const DeviceIdentity>`: shared, immutable,
and impossible to free while a session still uses it.

```cpp
class AttemptStore {
  public:
    virtual Result<AttemptState> load() = 0;
    virtual Status save(const AttemptState& s) = 0;
};
struct AttemptState { std::uint32_t failures; std::uint64_t locked_until; std::uint64_t last_seen; };
```

The core never writes files. Stage 3's `FileAttemptStore` (§20.3) writes
atomically (temporary file, `fsync`, rename, `fsync` of the directory).

`load()` returns a `Result` (changed in Stage 3): a missing store is a fresh
counter, but a **damaged** one is an error, and the session treats it exactly
like a failed `save()`: it sends nothing derived from the record and closes.
Reading a damaged file as "zero failures" would turn corrupting the file into
unlimited guesses. Tests use `MemoryAttemptStore`, a store whose `save()`
always fails, and one whose `load()` always fails.

### 8.2 States

```cpp
struct AwaitHello {};
struct AwaitConfirm { spake2plus::Keys keys; Bytes m1; Bytes m2; Bytes m3; };
struct Ready        { crypto::SecureChannel chan; };
struct Closed {};
using Phase = std::variant<AwaitHello, AwaitConfirm, Ready, Closed>;
```

Data lives *inside* the state that needs it. There is no `chan` member that
could be used before keys exist: the channel only exists inside `Ready`.

| State | Accepts | Anything else |
|---|---|---|
| `AwaitHello` | M1 | protocol error, close |
| `AwaitConfirm` | M4 | protocol error, close |
| `Ready` | encrypted records: `scan`, `set_wifi`, `finish` | protocol error, close |
| `Closed` | nothing | state error |

### 8.3 `handle()` and failure handling

```cpp
std::vector<DeviceEvent> DeviceSession::handle(ByteView raw, AttemptStore& store, std::uint64_t now_unix) {
    auto r = handle_inner(raw, store, now_unix);
    if (r) {
        return std::move(*r);
    }
    return fail_session(r.error());
}
```

`handle_inner()` returns a `Result`. Any error goes through `fail_session()`,
which sends one last error message (encrypted if keys exist, plaintext before
that, with only the code `protocol` or `version`, never details) and closes.
Every failure ends in `Closed`: there is no "error but keep going".

### 8.4 `on_hello`: answering M1

```cpp
auto loaded = store.load();
if (!loaded) return fail(…);                         // damaged counter: fail closed, like a failed save
AttemptState state = *loaded;
now = std::max(now, state.last_seen);                // the clock may not go backwards
if (now < state.locked_until) { … send locked_out + retry_after, close … }

auto reply = spake2plus::respond(id_->verifier, params, share_p);   // invalid share → error
…
state.failures = … failures + 1 (saturating) …;
if (state.failures >= kMaxFreeAttempts) {
    state.locked_until = now + lock_seconds(state.failures);       // applies to the NEXT connection
}
if (auto saved = store.save(state); !saved) {
    return fail(…);                                   // fail closed: confirmV never sent
}
Bytes m2 = msg::server_hello(id_->device_id, reply->share_v, id_->cert_der);
const crypto::Hash th2 = crypto::transcript_hash("device-auth", {m1, m2});
Bytes m3 = msg::device_auth(crypto::sign(id_->signing_key, th2), reply->keys.confirm_v);
```

The ordering is the security argument:

1. **The attempt is counted before M3 leaves.** M3 carries confirmV, which is
   what lets the other side test its one guess. If the counter were updated
   only when M4 failed, an attacker could take confirmV and disconnect,
   guessing for free forever. `AbandonedHandshakeStillCostsAnAttempt` tests
   exactly that.
2. **Fail closed.** If the counter cannot be written (disk full, read-only
   filesystem), the compute sends nothing and closes.
   `CorrectCodeIsRefusedWhenTheAttemptCounterCannotBeSaved` checks that even the
   right code is refused and that `device_auth` never appears on the air.
3. **The clock cannot be wound back.** `last_seen` is stored; `now` is never
   allowed to be earlier. Setting the clock back does not shorten a lock.

Lockout arithmetic:

```cpp
std::uint64_t lock_seconds(std::uint32_t failures) {
    const std::uint32_t exp = std::min<std::uint32_t>(failures - kMaxFreeAttempts, 16);
    return std::min<std::uint64_t>(kLockBaseSecs << exp, kLockMaxSecs);
}
```

| Attempt | Lock afterwards |
|---|---|
| 1–4 | none |
| 5 | 30 s |
| 6 | 60 s |
| 7 | 120 s |
| … | doubles … |
| 12 and later | 1 h (cap) |

The exponent is clamped to 16 so the shift can never overflow.

### 8.5 `on_confirm`: checking M4

```cpp
if (!crypto::equal_ct(confirm_p, phase.keys.confirm_p)) {
    … send plaintext {"t":"error","code":"auth_failed","attempts_left":N}, close …
}
state.failures = 0;  state.locked_until = 0;  … save (fail closed) …
const crypto::Hash th = crypto::transcript_hash("session", {phase.m1, phase.m2, phase.m3, m4});
crypto::SecureChannel chan(crypto::SessionKeys::derive(phase.keys.k_shared, th), th, true);
auto ok = chan.seal(msg::inner_simple("auth_ok"));
phase_ = Ready{std::move(chan)};   // `phase` must not be used after this line
```

* The comparison is constant time.
* The wrong-code reply is plaintext: there are no agreed keys to encrypt with,
  and it contains nothing secret.
* Record keys are derived only now, from `K_shared` *and* TH over all four
  handshake messages, so the records are bound to this exact handshake.
* The comment on the last line marks a real C++ hazard: `phase` is a reference
  into the variant, and assigning a new alternative destroys the old one.
  Nothing touches `phase` afterwards.

### 8.6 Requests and replies

In `Ready`, decrypted requests become events:

```cpp
if (std::holds_alternative<msg::Scan>(*inner))   → RequestEvent{ScanRequest{}}
if (std::holds_alternative<msg::Finish>(*inner)) → RequestEvent{FinishRequest{}}
if (auto* sw = std::get_if<msg::SetWifi>(…))     → validate, then RequestEvent{SetWifiRequest{creds}}
                                                    or an encrypted bad_request
```

The Stage 3 agent answers with:

* `reply_networks(list)`, `reply_status("connecting")`, `reply_error(code, msg)`;
* `reply_result(body)`: serialises the body, signs
  `result_digest(TH, body)`, sends both;
* `reply_bye()`: sends `bye` and moves to `Closed` even if sealing fails.

---

## 9. The configurator session

`configurator.hpp` / `configurator.cpp`.

### 9.1 Starting

```cpp
static std::pair<ConfiguratorSession, Bytes> start(cert::TrustAnchor anchor, const Label& label, std::uint64_t now_unix);
```

Derives `(w0, w1)` from the label (the 128 MiB scrypt run happens here),
starts a `Prover` with a random x, and returns the session plus M1.

A second overload takes already-derived secrets (for batch mode, where one
technician provisions many computes, and for tests) and an optional fixed x
(test vectors and fuzzing only).

### 9.2 States and checks

```
AwaitHello ──M2──▶ AwaitDeviceAuth ──M3──▶ AwaitAuthOk ──auth_ok──▶ Ready ──bye──▶ Closed
```

**On M2** (`ServerHello`):

```cpp
auto dev = cert::verify_device_cert(anchor_, hello->cert, hello->device_id, device_id_, now_);
if (!dev) return fail(dev.error());
auto keys = prover_.finish(hello->share);          // rejects invalid points
if (!keys) return fail(keys.error());
phase_ = AwaitDeviceAuth{.m2 = …raw bytes…, .device = std::move(*dev), .keys = std::move(*keys)};
```

The certificate is checked first. A rogue device is rejected before any
SPAKE2+ work and before anything derived from the code exists.

**On M3** (`DeviceAuth`), three checks, in order:

```cpp
// 1. A genuine Teton compute signed this handshake.
if (!crypto::verify(st->device.key, th2, da->sig))        → BadSignature
// 2. It also knows the setup code (SPAKE2+ confirmV).
if (!crypto::equal_ct(da->confirm, st->keys.confirm_v))   → WrongCode
// 3. Only now: M4 and the channel.
Bytes m4 = msg::confirm(st->keys.confirm_p);
… TH over M1..M4, SecureChannel …
return SendBytes{std::move(m4)};
```

This is where the two-factor property lives. To get Wi-Fi credentials, a
compute must hold **both** a private key matching a CA-signed certificate for
the label's ID, **and** the SPAKE2+ record for the label's code. A leaked CA
key alone (which, in the demo, is public on purpose) is not enough.

On `WrongCode` the configurator stops without sending M4. The compute has
already counted the attempt.

**On records:** `auth_ok` moves to `Ready` and returns `Authenticated`. After
that: `networks` → `NetworksEvent`, `status` → `StatusEvent`, `result` →
signature check, then `ResultEvent{SignedResult}`, `bye` → `ByeEvent` and
`Closed`.

**Errors from the device** become a `DeviceErrorEvent`, under two rules
(PROTOCOL §7.5 and §8):

```cpp
if (auto* e = std::get_if<msg::PlainError>(&*parsed)) {
    if (std::holds_alternative<Ready>(phase_)) → Protocol error, session closed
    phase_ = Closed{};  return DeviceErrorEvent{…};
}
…
if (auto* e = std::get_if<msg::InnerError>(&*inner)) {
    if (!ready || e->code != "bad_request") phase_ = Closed{};
    return DeviceErrorEvent{…};
}
```

* **Plaintext errors only before the channel is open.** Until `auth_ok` the
  device may have no keys (`version`, `locked_out`, and `auth_failed` after a
  wrong M4), so plaintext is the only way it can answer. After `auth_ok` the
  real device always encrypts, so a plaintext error must have been injected by
  someone on the radio path, for example a fake `locked_out` with
  `retry_after: 3600` meant to send the technician away. It ends the session
  and is never shown (`PlaintextErrorAfterTheChannelIsOpenIsRejected`).
* **Encrypted errors.** `bad_request` means "fix the request and resend", so the
  session stays open; every other code closes it
  (`EncryptedBadRequestKeepsTheSessionOpenOtherErrorsCloseIt`). The optional
  `msg` names the failing field and never a value; the CLI picks its own words
  from `code`.

### 9.3 Receipts

```cpp
struct SignedResult { ResultBody body; Bytes body_bytes; Bytes sig_der; crypto::Hash transcript_hash; Bytes cert_der; };
```

Everything needed to verify the result later is kept: the exact body bytes, the
signature, the session's TH, and the device certificate. `verify_receipt()`
re-runs the certificate check and the signature check offline. Stage 5's
`keymaker verify-receipts` will use it to audit a batch of 200 installs.

### 9.4 Requests

`request_set_wifi()` validates the credentials, refuses enterprise and WEP,
builds the JSON in a `SecureBytes` (wiped when it goes out of scope), and seals
it. `request_scan()` / `request_get_result()` / `request_finish()` seal the simple messages. All of them
fail with a `State` error before `auth_ok`.

---

## 10. The encrypted channel

`crypto::SecureChannel`, shared by both sides.

```cpp
SecureChannel(const SessionKeys& keys, const Hash& th, bool i_am_device);
Result<Bytes> seal(ByteView inner);                               // → {"t":"enc","n","iv","ct"}
Result<SecureBytes> open(std::uint64_t n, std::string_view iv_b64, std::string_view ct_b64);
```

### Keys and directions

`SessionKeys::derive(K_shared, TH)` = HKDF-SHA256 with
`info = "TETON-PROV-v1|keys|" ‖ TH`, 64 bytes, split into `k_c2d` and `k_d2c`.
Each direction has its own key. The constructor picks send/receive keys from
`i_am_device`, so a record can never be decrypted with the key that sealed it.

### The AAD

```
"TETON-PROV-v1" ‖ "|record|" ‖ direction tag (C2D\0 or D2C\0) ‖ u64be(n) ‖ TH
```

AES-GCM authenticates this data without encrypting it. Because of it:

| Attack | Why it fails |
|---|---|
| Reflect a compute record back to the compute | wrong key **and** wrong direction tag (`ReflectedRecordDoesNotDecrypt`) |
| Replay record 3 in place of record 4 | counter check first, and n is in the AAD |
| Move a record into a different session | TH differs, so the tag fails |
| Change the counter field in the JSON | the AAD no longer matches |

### Counters and limits

```cpp
const std::uint64_t expected = received_ + 1;
if (n != expected) → Sequence error
if (n > kMaxRecordsPerKey) → Sequence error          // 1000
```

Counters start at 1 and must increase by exactly one, so replay, reorder and
drops are all detected. `received_` advances only **after** successful
decryption, so a forged record cannot desynchronise the counter. The 1000-record
limit keeps each key far below the 2^32 random-IV limit for GCM; a provisioning
session needs about ten. `seal()` returns a `Result` so hitting the limit ends
the session cleanly instead of aborting the process.

### Padding

```cpp
SecureBytes pad_record(ByteView inner);              // u16be(len) ‖ inner ‖ zeros, to a multiple of 256
Result<SecureBytes> unpad_record(ByteView padded);   // strict inverse
```

Without padding, the ciphertext is exactly 16 bytes longer than the plaintext,
so a listener could read off the length of the SSID plus password. Every record
plaintext is therefore padded to the next multiple of `kRecordPadBlock` (256)
before encryption, inside `seal_record` / `seal_record_with_iv`, and unpadded
inside `open_record` after the tag has been checked. All WPA2 credentials fit
in one block, so in the air capture every configurator record is 413 bytes,
whether it is a scan request, a wrong password or the right one.

Two details:

* **The length goes first, and the padding is zeros.** The receiver does not
  have to search for a marker, and `unpad_record` can check everything:
  whole blocks, length in range, every padding byte zero, and less than one
  block of padding. That last rule makes the encoding canonical (one message,
  one padded form), which `fuzz_text` checks by re-padding whatever it accepts.
  Only a peer holding the session key can reach `unpad_record`, so a failure
  means a buggy or malicious *authenticated* peer, and the session ends.
* **Oversized messages are refused before anything leaves.** `seal()` builds
  the record, and if it would exceed `kMaxMessage` (8192) it puts the counter
  back and returns `ErrorKind::Invalid`. The receiver would have rejected the
  message anyway; this way the sender finds out instead of the session dying
  on the other side.

### The Bluetooth layer underneath

On real hardware the link is also encrypted by Bluetooth itself (LE Secure
Connections only, Just Works, no bonds; PROTOCOL §2.5). That is configured in
BlueZ by the Stage 3 compute and the Stage 4 CLI, not in `keymaker_core`.
Nothing in this section depends on it: Just Works cannot detect a man in the
middle, so the core treats the link as hostile either way.

---

## 11. Site profiles

`profile.hpp` / `profile.cpp`. An IT person creates a profile once per site
(SSID, password, security, country) and gives technicians the file plus a
passphrase.

```
TETONPROFILE1:base64( salt(16) ‖ iv(12) ‖ ciphertext ‖ tag(16) )
key = PBKDF2-HMAC-SHA256(passphrase, salt, 600 000, 32)
AES-256-GCM, AAD = "TETON-PROFILE-v1"
```

* 600 000 iterations: roughly half a second per guess on a laptop, which makes
  offline guessing of a stolen file expensive.
* `pbkdf2()` uses OpenSSL's EVP_KDF with its SP 800-132 lower-bound checks on
  (salt ≥ 128 bits, ≥ 1000 iterations, key ≥ 112 bits).
* `encrypt()` refuses passphrases under 12 characters and refuses to write a
  profile whose credentials do not validate.
* `decrypt()` returns one generic error (`site profile could not be decrypted
  (wrong passphrase or damaged file)`) for every failure, so it does not reveal
  whether the passphrase or the file was wrong.
* `from_json()` wipes the password from the parsed JSON on every path.
* The `detail::` functions take an iteration count and switch the lower-bound
  checks off, so the fuzzer can run at one iteration per input. Production code
  never calls them.

---

## 12. The link layer and the simulated BLE radio

### 12.1 The seam (`link.hpp`, `link.cpp`)

```cpp
class CentralLink {      // configurator (BLE central)
    virtual std::size_t mtu() const noexcept = 0;
    virtual Status write(ByteView chunk) = 0;                         // GATT write to RX
    virtual Result<std::optional<Bytes>> next_notification() = 0;     // TX notifications
};
class PeripheralLink {   // compute (BLE peripheral)
    virtual std::size_t mtu() const noexcept = 0;
    virtual Result<std::optional<Bytes>> next_write() = 0;
    virtual Status notify(ByteView chunk) = 0;
};
```

These are the only things a radio has to provide. `std::nullopt` means "peer
disconnected". The free functions `central_send` / `central_recv` /
`peripheral_send` / `peripheral_recv` add chunking and reassembly on top, so
sessions deal only in whole messages.

The interfaces are non-copyable and non-movable: a link is a connection, not a
value.

### 12.2 The simulated radio (`sim.hpp`, `sim.cpp`)

A TCP connection on `127.0.0.1` stands in for a BLE connection. It never binds
to other interfaces, so a test can never be reached from the network.

Frame format on the socket:

```
kind (1 byte: 'A' advert, 'W' write, 'N' notify) ‖ length (2 bytes, big-endian) ‖ payload
```

* `SimPeripheral::bind(port, name, mtu, capture)` listens and builds an
  advertisement: `{"name":"Teton-3F9A2C","service":"6e5f0001-…","mtu":23}`.
* `accept()` sends the advert to each new connection first, as a BLE device's
  advertisement is seen before connecting.
* `scan(ports, timeout)` connects to each port, reads the advert, and keeps
  devices advertising the Keymaker service UUID with a sane MTU (23–517).
* `connect(port)` does the same and returns a `SimCentralConn`.

Robustness details: frames are capped at 4096 bytes; `read_exact()` loops over
short reads and `EINTR`; `send()` uses `MSG_NOSIGNAL` so a closed peer gives an
error instead of killing the process with `SIGPIPE`; sockets are created with
`SOCK_CLOEXEC`; `TCP_NODELAY` keeps small chunks from being delayed. `Fd` owns
each socket and closes it exactly once.

### 12.3 Air captures (`capture.hpp`, `capture.cpp`)

Every chunk crossing the simulated air is written to a text file:

```
# dir   time(s)  len  hdr  payload (printable; '.' = non-printable)
C->D    0.173   20 0x40 {"t":"hello","v":1,
```

`record()` takes a `std::scoped_lock`, because the compute and configurator run
on two threads in the end-to-end test. ThreadSanitizer runs that test and
reports no races.

---

## 13. The life of a Wi-Fi password

Following one secret through the code shows how the secret-handling rules fit
together.

1. **Typed by the technician** (Stage 4) straight into a `Secret`, never onto
   the command line, where other processes could read it.
2. **Validated** by `WifiCredentials::validate()` on the configurator.
3. **Serialised** by `inner_set_wifi()` into a `SecureBytes`. The password
   goes from the `Secret` straight into the JSON value (`j["psk"] =
   c.psk.view()`, no `std::string` temporary), and `dump_secure` wipes the
   serialised string and the JSON object's copy.
4. **Padded and encrypted** by `SecureChannel::seal()`: padded to 256 bytes
   so its length gives nothing away, then sealed with `k_c2d`. The plaintext
   buffers are wiped when `request_set_wifi()` returns.
5. **On the air:** only `{"t":"enc","n":2,"iv":"…","ct":"…"}`. The air captures
   prove the password never appears (`grep` finds 0 matches), and the tests
   search the reassembled byte stream so a password split across two chunks
   would still be found.
6. **Decrypted** on the compute into a `SecureBytes`.
7. **Parsed** by `parse_set_wifi()` into a `Secret`; the JSON object's copy is
   wiped on every path, success or error.
8. **Validated again** by the compute.
9. **Handed to the agent** as `SetWifiRequest{creds}` (Stage 3 passes it to
   NetworkManager over D-Bus).
10. **Destroyed:** every holder wipes itself when it goes away.

Keymaker's own code never puts the password in an error message, a log, or a
`std::string` of its own that outlives a single expression. Copies made
inside the JSON library are not all reachable; §19 lists them.

---

## 14. Tests

### 14.1 The independent reference

`tests/vectors/` is a second implementation of the protocol in Python:

* `spake2plus.py`: P-256 point arithmetic and SPAKE2+ written out by hand,
  checked against the RFC 9383 test vector each time it runs.
* `generate.py`: the rest of the protocol (transcripts, signatures via
  `cryptography`, record encryption, chunking, profiles, labels), producing
  `handshake_v1.json` from the fixed inputs in `inputs.json` (fixed scalars x
  and y, fixed IVs, the demo device key).
* ECDSA signatures are random, so they are created once (`--resign`) and stored;
  afterwards they are only verified.
* `--check` regenerates and fails if anything differs from the committed file.

Two implementations written separately, in different languages, on different
crypto libraries, producing identical bytes is strong evidence that both follow
the spec.

### 14.2 Shared fixtures (`helpers.hpp`)

Test constants (`kNow`, `kCode`, `kPsk`), file loading, hex helpers, the demo
CA as a `TrustAnchor`, and device identities. `record_for(id)` caches the
SPAKE2+ record per device ID so the suite does not repeat a 128 MiB scrypt run
for every test. For the vector device it reads the record from
`handshake_v1.json` instead of deriving it (`Vectors.Spake2PlusRegistration`
checks the two agree). Each GoogleTest case runs in its own process, so this
saves one derivation per test.

### 14.3 `test_session.cpp`: the attack tests (36)

The `Air` helper sends each message through `chunk::split` at MTU 23 and keeps
every chunk, so tests can both run the protocol and ask "did this ever cross
the air?". `contains()` searches the *concatenated* payloads, so a secret split
across two chunks is still found.

```cpp
Result<ConfigEvent> handshake(ConfiguratorSession& cfg, ByteView m1, DeviceSession& dev,
                              device::AttemptStore& store, std::uint64_t now, Air& air);
```

runs the full handshake and returns the configurator's final event or error.

What is covered, grouped:

* **Normal flow:** full provisioning with a wrong Wi-Fi password, then a retry
  with the right one; no plaintext on air.
* **Setup code:** wrong code detected by the configurator (`WrongCode`, counter
  at 1, no M4 sent, nothing encrypted); a bogus M4 gets `auth_failed` with
  attempts left; abandoned handshakes still count; a counter that cannot be
  saved refuses even the right code; lockout after five attempts, doubling,
  survives a backwards clock, cleared by the right code.
* **Device identity:** rogue CA, genuine certificate for another device, an ID
  the certificate does not name, a CA-flagged certificate, a certificate with
  an unknown critical extension, a copied certificate without its private key,
  revoked, expired / not yet valid.
* **Device errors:** a plaintext error after `auth_ok` is refused and closes
  the session; plaintext errors before it are reported; an encrypted
  `bad_request` keeps the session open, other encrypted codes close it.
* **Man in the middle:** swapping the SPAKE2+ share breaks the signature.
* **Records:** replayed, tampered, reflected; IVs fresh every time; the
  per-key limit; padding hides credential length (including the exact
  71/72-escape boundary stated in PROTOCOL §5); malformed padding rejected;
  an oversized message refused without using up a counter.
* **Parsing:** version mismatch, second hello, chunk framing errors, Wi-Fi
  credential rules, labels and codes, site profiles, errors never echo input,
  duplicate keys and deep nesting rejected.

### 14.4 `test_spake2plus.cpp` (8)

The RFC 9383 vector; the RFC 7914 scrypt vector; random runs agree and a one-digit-different code does not;
the record is bound to the device ID; hostile shares (off-curve, compressed,
all-zero, empty, `0xFF…`) are rejected on both sides; shares equal to `w0·M` /
`w0·N` are rejected (identity check); scalars ≥ n and records with an identity
L are refused.

### 14.5 `test_vectors.cpp` (12)

Byte-for-byte comparison with the Python reference. The last test,
`StateMachinesReproduceWireBytes`, drives the *real* sessions with the fixed
scalars and checks M1, M2 and M4 are exactly the reference bytes. (M3 differs
only in its random ECDSA signature, so the test compares its confirmV field.)

### 14.6 `test_e2e.cpp` (2)

The closest thing to the real system: a compute thread serving a
`SimPeripheral`, a configurator connecting through `sim::connect`, full
provisioning over sockets at MTU 23, writing `air-capture-provisioning.txt`.
The test rebuilds each direction's byte stream from the capture and checks it
contains the expected handshake messages, the `confirm` message, and an `enc`
record, but never the password. The second test points the configurator at a
compute with a rogue certificate and checks that only M1 was ever sent.

---

### 14.7 Every other test, and the harnesses

| File / ctest | Count | What it proves |
|---|---|---|
| `test_base64.cpp` | 2 | strict, canonical base64 only |
| `test_compute.cpp` | 26 | the agent core (`compute::Agent`) driven by a real `ConfiguratorSession` through real chunking, with BlueZ and NetworkManager played by the test (`Bench`): lifecycle, one session at a time, timers, setup window, commit on `finish`, rollback after the fail-safe and after a reboot, `get_result`, offline and back, reset keeps the attempt counter, damaged state file, and **no secret in any journal line, published status or the state file over a whole session** |
| `test_compute_files.cpp` | 8 | atomic writes with exact modes, counter and state files fail closed when damaged, identity loading (key readable by others refused, key loaded through an OpenSSL store URI, a key not matching the certificate refused) |
| `test_engine.cpp` | 9 | the configurator engine against the real agent on its own thread behind the simulated radio: happy path with a verifiable receipt, wrong code, lockout, not found, wrong password then retry, choosing a network, a lost link confirmed with `get_result`, a lost `bye`, every failure code has catalogue text |
| `test_receipts.cpp` | 13 | receipts verify offline, any edit is caught, checked at `received_at`, foreign CA fails, a signed failure is not a receipt, malformed files, CSV quoting and formula defusing, UTC times, name order, never overwrite, copied receipts are duplicates, no terminal escapes, only technical fields |
| `test_factory.cpp` | 6 | codes are 10 uniform digits; a personalized identity loads, verifies for its ID only and completes a handshake; two identities share nothing; bad input refused; a certificate request from `enroll` is signed without the key; bad requests refused |
| `test_status_service.cpp` (ctest `ComputeDbus.StatusService`) | 2 | on a private bus under `dbus-run-session`: properties, the state file's mode, `Reset()` / `OpenSetupWindow()` refused for a normal user and allowed for root |
| `Compute.PythonConfiguratorOverSim` | — | `tests/hw/run_sim_e2e.py` runs the Python test client (`tests/hw/provision.py`, on the Python reference) against the real agent in `tests/sim/sim_compute.cpp`: a second, independent configurator agrees with the C++ compute |
| `Cli.EndToEnd` | — | `tests/cli/run_cli_e2e.py`: the real `keymaker` binary against `keymaker_sim_compute`: JSON mode with no secret in events or receipts, `factory personalize` (counter and `--csr`), the device label refused, secret-carrying arguments refused, `--loop`, `verify-receipts` and `export-csv` (edited and copied receipts, never overwriting), batch edge cases |
| `Gui.Driver` | — | `tests/gui/run_gui_driver.py`: the GUI's `JobDriver` (no GTK) with a scripted UI against the real `keymaker --json`: network choice, wrong password then Try again, wrong code, unsaved receipt, keymaker dying early, no secret on the command line |

`tests/sim/sim_compute.cpp` is a whole compute in one process: the real
`compute::Agent` and identity (the demo one, or `--identity DIR`) on the
simulated link, with a fake NetworkManager that accepts the password from
`KEYMAKER_SIM_PSK`. It prints `PORT n` and exits 0 once provisioned. It is
what `keymaker --sim PORT` and `keymaker-gui --sim PORT` talk to.

Totals: 122 GoogleTest tests in `keymaker_tests`, 2 in `keymaker_dbus_tests`,
3 Python harnesses: 126 ctest entries (TSan skips the D-Bus one).

## 15. Fuzzing

Fuzzers feed millions of random and mutated inputs into the code under the
address and undefined-behaviour sanitizers, looking for crashes, memory errors
and violated invariants.

| Target | Input goes into | Extra checks |
|---|---|---|
| `fuzz_chunk` | the reassembler | split→reassemble must return the original; no message over 8192 |
| `fuzz_text` | base64, label, setup-code parsers, record unpadding | accepted base64 re-encodes identically; labels round-trip; accepted padding re-pads identically |
| `fuzz_messages` | every JSON parser | accepted result bodies round-trip |
| `fuzz_cert` | `verify_device_cert` | |
| `fuzz_profile` | profile envelopes, and plaintext sealed with the right key | accepted profiles round-trip |
| `fuzz_device_raw` | a fresh compute session | |
| `fuzz_device_session` | a compute after a real handshake | |
| `fuzz_configurator` | a configurator after a real handshake | |
| `fuzz_receipt` | receipt files: parse, verify against the demo CA, CSV row (Stage 5) | `verified` exactly when there is no problem; every CSV row is one RFC 4180 record |

**Getting past the encryption.** A fuzzer's random bytes never pass AES-GCM
authentication, so it would never reach `parse_set_wifi` or the result
verification. The two session harnesses play the honest peer: they run a real
SPAKE2+ handshake (with fixed scalars, so runs are reproducible), then encrypt
each fuzz input with the real session keys and feed it in as a valid record.
The parsers behind the encryption see fully attacker-controlled plaintext.

`common.hpp` holds the shared pieces: the input splitter (`u16` length-prefixed
frames), the vector compute identity, and `harness_bug()`, which aborts loudly
if the harness's own setup fails, so a broken harness can never pass silently.

`make_seeds.py` turns the test vectors into starting inputs, and `smoke.sh`
runs every target for N seconds and fails on any crash, leak, sanitizer report
or timeout.

---

## 16. Build, warnings, hardening, static analysis, CI

### 16.1 Toolchain

C++23 (`std::expected`, `std::format`, `std::ranges`), Clang 19 or newer
(`CMakeLists.txt` refuses older versions or GCC), OpenSSL 3.0–4.x,
nlohmann/json 3.11+, GoogleTest, CMake 3.25+, Ninja.

### 16.2 `cmake/KeymakerSafety.cmake`

`keymaker_apply_safety(target)` applies everything to each target.

**Warnings, all errors:** `-Wall -Wextra -Wpedantic`, conversions and sign
conversions (no silent truncation), shadowing, old-style casts, `-Wcast-qual`,
null dereference, format security, implicit fallthrough, `-Wcomma`,
`-Wmissing-prototypes`, unreachable code, `-Wthread-safety`, and
**`-Wunsafe-buffer-usage`** (Safe Buffers, including C library calls such as
`fprintf("%s")` in Clang 23).

**Hardening (all presets):**

| Flag | Protects against |
|---|---|
| `-fstack-protector-strong` | stack buffer overflows overwriting the return address |
| `-fstack-clash-protection` | stack growing into the heap |
| `-ftrivial-auto-var-init=zero` | reading uninitialised stack memory |
| `-D_GLIBCXX_ASSERTIONS` | out-of-bounds `operator[]` on standard containers and `std::span` (aborts) |
| `-fcf-protection=full` (x86) / `-mbranch-protection=standard` (arm64) | control-flow hijacking (CET / PAC+BTI) |
| `-grecord-command-line` | records the compiler flags in the debug info, so `check-hardening.sh` can prove FORTIFY even in a binary with no fortifiable call |
| `-fno-strict-overflow`, `-fno-strict-aliasing`, `-fno-delete-null-pointer-checks` | optimisations that turn UB into silent removal of checks |
| `-fstrict-flex-arrays=3` | treating trailing arrays as unbounded, which weakens bounds checks |
| PIE, full RELRO (`-z relro -z now`), `-z noexecstack` | fixed addresses, writable GOT, executable stack |
| `_FORTIFY_SOURCE=3` (release only) | overflows in libc calls |

`scripts/check-hardening.sh` reads the release binary with `readelf` (and
`objdump` on arm64) and checks each protection really made it into the ELF
file. Each check must be able to fail:

* **FORTIFY** counts `__*_chk` imports but not the stack protector's
  `__stack_chk_*`, which also end in `_chk`. A binary can have no call the C
  library fortifies at all (the daemon on Ubuntu 24.04's glibc has none), so
  without a `_chk` import the script reads the compiler flags recorded in the
  debug info (`-grecord-command-line`) and requires `_FORTIFY_SOURCE=3` in
  every Keymaker compile unit (18 of 18 in the daemon; 0 of 18 without
  hardening, which fails).
* **x86 CET**: `endbr64` landing pads must be in Keymaker's own functions;
  the IBT / SHSTK property needs a CET-built C library, like BTI below:
  Ubuntu 24.04's has it, Debian 13's x86 `Scrt1.o` has no property notes, so
  there it is a warning.
* **arm64 PAC / BTI in our code** looks for `paciasp` and `bti` only inside
  `keymaker::` functions. The distro builds the statically linked GoogleTest
  and libgcc code with them too, so a whole-binary search would pass even
  without our flags.
* **arm64 BTI/PAC ELF property** (what makes the kernel enforce BTI) is set by
  the linker only if every linked object has it, including the C library's
  startup files. Debian 13's glibc has it; Ubuntu 24.04's does not, so no arm64
  program linked on Ubuntu 24.04 can carry it. The script therefore requires
  the property when the C library's `Scrt1.o` has it and prints a warning
  when it does not. Forcing it with `-z force-bti` would be wrong: Ubuntu's
  startup code has no landing pads and would fault on BTI-capable CPUs.

### 16.3 Presets

| Preset | Purpose |
|---|---|
| `asan-ubsan` | AddressSanitizer + UndefinedBehaviorSanitizer, no recovery |
| `tsan` | ThreadSanitizer (the end-to-end test is multi-threaded) |
| `release` | optimised + FORTIFY; what the `.deb` will ship |
| `tidy` | clang-tidy on every source file |
| `fuzz` | libFuzzer + ASan + UBSan, coverage instrumentation on every target |

### 16.4 clang-tidy

`.clang-tidy` enables whole check groups (bugprone, cert, core guidelines,
analyzer, concurrency, misc, modernize, performance, portability, readability),
every finding an error. Disabled checks are listed with the reason next to each. CMake passes
the file explicitly (`--config-file`) so no other `.clang-tidy` can be picked up.

### 16.5 CI (`.github/workflows/ci.yml`)

Runs on pushes to `main`, `dev` and `stage*` branches, on pull requests, by
hand (`workflow_dispatch`), and as a reusable workflow called by the release
(`workflow_call`). Jobs (full list and the release and CodeQL workflows in
§28.6):

| Job | What |
|---|---|
| `vectors` | `openssl verify` on the demo certificates, `generate.py --check` |
| `format` | clang-format 19 `--Werror` on every C++ file |
| `build-test` | matrix: `asan-ubsan` (amd64, arm64), `tsan` (amd64), `release` (amd64, arm64); `release` also runs the hardening check and the air-capture grep |
| `python-lint` | `ruff check .` with `ruff.toml` |
| `tidy` | clang-tidy 19 over everything that ships, findings are errors |
| `fuzz` | every fuzz target for 60 s |
| `compute-deb` | the three `.deb` packages in Ubuntu 24.04 and Debian 13 containers, amd64 and arm64, with content checks and validated SPDX 3.0.1 SBOMs |
| `arch-package` | `makepkg` in an Arch container (all tests), install, hardening check, SBOM |

CI covers the oldest supported toolchain (Clang 19, OpenSSL 3.0); the Arch
build covers the newest (Clang 23, OpenSSL 4.1).

---

## 17. One session, step by step

```
Technician enters label "TETON:1;ID=3F9A2C;CODE=4821390756;"
```

1. **Configurator:** `ConfiguratorSession::start` → `derive_secrets` (scrypt) →
   `Prover::start` (random x, shareP) → `client_hello` = **M1** →
   `central_send` splits it into chunks.
2. **Compute:** `peripheral_recv` reassembles → `DeviceSession::handle` →
   `parse_to_device` → `on_hello`:
   lockout check → `spake2plus::respond` (random y, shareV, Z, V, keys) →
   failures+1 saved → **M2** (shareV + certificate) and **M3** (signature over
   TH2 + confirmV) as two `SendEvent`s. State: `AwaitConfirm`.
3. **Configurator, M2:** `verify_device_cert` → `Prover::finish` (Z, V, keys).
   Returns `Pending`.
4. **Configurator, M3:** verify signature over TH2 → `equal_ct(confirmV)` →
   build **M4** → TH over M1..M4 → `SessionKeys::derive` → `SecureChannel`.
   Returns `SendBytes{M4}`. State: `AwaitAuthOk`.
5. **Compute, M4:** `on_confirm` → `equal_ct(confirmP)` → failures = 0 saved →
   same TH and keys → seal `auth_ok`. State: `Ready`.
6. **Configurator:** `auth_ok` → `Authenticated`. State: `Ready`.
7. `request_scan` → compute `RequestEvent{Scan}` → `reply_networks` →
   `NetworksEvent`.
8. `request_set_wifi` → compute validates → `RequestEvent{SetWifi}` → agent
   joins Wi-Fi (Stage 3) → `reply_status("connecting")`, then `reply_result`
   (signed over TH) → configurator verifies → `ResultEvent{SignedResult}`, kept
   as the receipt.
9. `request_finish` → `reply_bye` → both `Closed`.

Total traffic for this run at MTU 23: 344 lines in
`air-capture-provisioning.txt`, none containing the password or the code.

---

## 18. How to change things safely

**Adding a message type**

1. Specify it in `docs/PROTOCOL.md` first.
2. Add a builder and a parsed struct in `msg.hpp`, and add the struct to the
   right receiver variant (`ToDevice`, `ToConfigurator` or `Inner`).
3. Parse it with `json::Object` accessors only; if it carries a secret, read it
   into a `Secret` and `wipe_string` on every path.
4. Handle it in the session's state machine, in the states where it is allowed.
5. Add it to `generate.py`, regenerate the vectors, add a vector test.
6. Add a seed in `make_seeds.py`.

**Changing anything that affects wire bytes** (field names, key order,
transcript inputs, KDF labels): until v1.0.0 is released, list the change in
the pre-release note at the top of `docs/PROTOCOL.md`; from v1.0.0 on, the
protocol version must change. Either way `generate.py --check` fails until the
vectors are regenerated. That failure is intentional: wire changes must never
happen by accident.

**Adding a secret field anywhere:** use `Secret` / `SecureBytes` /
`SecretArray`. Never `std::string`, never in an error message.

**Touching OpenSSL:** only in `core/src/`, always through the `ossl.hpp` smart
pointers, `fatal()` only for failures that valid input cannot cause, and any
pointer/length interop inside a `#pragma clang unsafe_buffer_usage` fence with
a comment explaining why the length is right.

**Before handing anything over:** the full gate from the README (vectors, three
test presets, hardening check, tidy, fuzz smoke, clang-format, air-capture
grep).

---

## 19. Known limits

These are documented in `docs/PROTOCOL.md` §14 and are intentional for the demo:

* **Demo keys are public.** The CA private key is in the repository. SPAKE2+
  means this alone cannot be used to steal Wi-Fi credentials, but it does let
  anyone mint certificates.
* **Software device keys by default.** The device key and SPAKE2+ record are
  files. Someone with root on a compute (or its SD card) can copy them,
  impersonate that compute, and recover its code by brute force (one 128 MiB
  scrypt run per guess, 10^10 codes: about a month of one high-end GPU, per
  device). The key can live in a TPM or token (`device.key.uri`, §24); the
  record and the storage still need platform protection (R5, R19).
* **Setup-card holders can provision.** Whoever holds a compute's setup card
  can point it at a network of their choice. Technician certificates as a
  second factor are designed (PROTOCOL §16), not built.
* **Shared Wi-Fi password.** On a WPA-Personal network every compute holds the
  same password; the network must be isolated (COMPUTE.md §5.6). 802.1X
  EAP-TLS is designed (PROTOCOL §17), not built.
* **Site profiles are not in the configurator.** The format and crypto are in
  the core and tested; the CLI side is designed only (CONFIGURATOR §8.1).
* **No FIPS 140-3.** SPAKE2+ is not a NIST-approved scheme; this was a
  deliberate trade-off for mutual code authentication.
* **The simulated link is not BLE.** It reproduces chunking and MTU limits, not
  radio behaviour (pairing, link encryption, connection parameters,
  disconnects mid-write). Those are exercised only with BlueZ on real hardware
  (the evidence procedure, §29.3).
* **Copies of secrets inside nlohmann::json.** Keymaker wipes every buffer it
  owns, but the JSON library makes a few copies it cannot reach: the parser's
  token buffer (the password while `set_wifi` or a site profile is parsed),
  the serializer's internal escape buffer, and the old buffers freed while the
  serialised string grows. They are freed without being wiped and stay in
  process memory until reused. Reading them needs code running in the
  process or a memory dump, which already exposes the live secret. Removing
  them would mean replacing the library's string type with a wiping allocator
  throughout; not worth it for v1.
* **No CET enforcement for x86 builds made on Debian 13.** Its C library
  startup files carry no IBT / SHSTK property, so the kernel does not enforce
  CET for those binaries; Keymaker's code still has the landing pads. Ubuntu
  24.04 x86 builds get both. (The compute target, a Pi 5, is arm64.)
* **No BTI enforcement for arm64 builds made on Ubuntu 24.04.** Its C library
  startup files lack the BTI property, so the kernel does not enforce BTI for
  those binaries (PAC still works). Builds on Debian 13, the compute's OS, get
  both. See §16.2.
* **Padding costs airtime.** It roughly doubled the bytes of a session (342
  chunks at MTU 23 instead of 179). At the recommended MTU 517 that is about
  17 chunks, so it only matters on old adapters stuck at MTU 23.

---

## 20. The compute agent (Stage 3)

`docs/COMPUTE.md` is the design (what the compute does and why); this section
explains how the code is put together. Directory `compute/`:

```
compute/include/keymaker/compute/  agent.hpp, state.hpp, files.hpp   (no GLib)
compute/src/                       agent.cpp, files.cpp                (no GLib)
compute/glib/                      bluez, nm, status, regdomain, glib helpers, main.cpp
packaging/                         systemd, sysusers, D-Bus, polkit, bluetoothd config, CPack
tests/hw/                          demo identity installer, Python BLE test client
```

### 20.1 The same split as the core, one level up

The core's sessions are sans-IO: bytes in, events out. The agent repeats that
for the whole compute. `compute::Agent` takes **events** (`on_connected`,
`on_write`, `on_disconnected`, `on_scan_result`, `on_wifi_result`,
`on_connectivity`, `on_timer`, `reset`) and returns **actions**:

```cpp
using Action = std::variant<Notify, Disconnect, SetAdvertising, SetBluetooth, RequestScan, ApplyWifi,
                            CancelWifi, DeleteWifi, SetCountry, Publish, Log>;
```

It never touches D-Bus, files directly (only through the `AttemptStore` and
`StateStore` interfaces) or the clock (time comes in as `Clock{mono_ms,
unix_s}`). That is why all of its behaviour is tested in CI without a radio
(`tests/unit/test_compute.cpp`): the test drives a real `ConfiguratorSession`
through real chunking and plays BlueZ and NetworkManager itself by reading
the actions and answering them.

The daemon (`compute/glib/main.cpp`) is the only place where the two meet:

```cpp
void run(Actions actions) {
    for (Action& a : actions) std::visit([this](auto& act) { this->perform(act); }, a);
    reschedule();   // one GLib timeout, armed for agent_.next_deadline_ms()
}
bool on_write(const std::string& device, ByteView chunk, std::size_t mtu) override {
    auto w = agent_.on_write(device, chunk, mtu, now());
    run(std::move(w.actions));
    return w.accepted;   // false -> the BlueZ adapter answers with an ATT error
}
```

### 20.2 Inside the agent

* **One session.** `std::optional<Session> session_` holds the
  `DeviceSession`, the `Reassembler`, the MTU, the timers and the pending
  request. `on_connected` for a second central returns only
  `Disconnect{that central}`: no `Notify`, because a TX notification would go
  to every subscribed client and break the session in progress
  (PROTOCOL §2.3). `allow_pairing()` refuses it at pairing; `on_write()` from
  it returns `accepted = false`; `info()` answers it with `"state":"busy"`.
* **Advertising** is switched off when a session starts and back on when it
  ends without provisioning (if the setup window is still open), so other
  configurators do not even find a busy compute.
* **Requests.** `scan` → `RequestScan`; `set_wifi` → `status: connecting`, then
  `ApplyWifi` with the credentials *moved* out of the request, so the agent
  keeps no copy of the password; `get_result` → the last result, re-signed;
  `finish` → `bye`, then the session ends (and commits, see below). A
  second request while one is pending gets `bad_request` (PROTOCOL §7.5).
  Enterprise and WEP get a signed `unsupported_security` straight away.
* **Results.** NetworkManager's answer arrives as a `WifiOutcome`; the agent
  adds `device_id`, `ssid`, `boot_id` and `uptime_s` (from `Clock::mono_ms`,
  which is `CLOCK_BOOTTIME`) and has the session sign it. A timeout (45 s) is
  produced by the agent itself, with `CancelWifi`, so a stuck NetworkManager
  cannot leave the technician waiting.
* **Commit only on `finish` (Stage 4, PROTOCOL §7.4).** `success_sent` is set
  only when `send(reply_result(...))` returned true, and only for the *last*
  result: a failed retry after a success clears it. `get_result` sets it too,
  for the pending connection, when it re-sends a successful result after a
  reconnect. `finish` calls `end_session(..., commit = true)`, which commits
  only if `success_sent`:

  ```cpp
  if (commit && success) { state_.connection_uuid = …; state_.country = …; become_provisioned(out); return; }
  if (success && uuid)   { pending_ = PendingJoin{uuid, country, now + failsafe}; state_.pending_uuid = uuid; }
  ```

  A session that ends any other way after a success leaves a **pending**
  join: the connection stays, `pending_uuid` is persisted, advertising
  resumes. `on_timer` rolls it back (`DeleteWifi`, `rolled_back` in the
  journal) when the 5-minute fail-safe ends with no session running, and
  `start()` deletes a persisted `pending_uuid` (a reboot during the
  fail-safe). A new `set_wifi` drops the pending join: the NetworkManager
  adapter removes Keymaker's previous attempt before joining.
* **`get_result` (PROTOCOL §7.6).** The agent keeps `last_sent_result_` (the
  last result sent since boot or reset, not the persisted `last_result`) and
  answers `get_result` with `reply_result(*last_sent_result_)`: the same body
  bytes, signed under the new session's transcript hash. Without one it sends
  the in-record error `no_result`, which leaves the session open on both
  sides.
* **Setup window (PROTOCOL §2.1).** `window_open_` and `window_until_ms_`.
  `start()` (unprovisioned), `reset()` and `open_setup_window()` open it:
  Bluetooth on, advertising on. `window_end_ms()` is the later of the window's
  own end and a pending fail-safe. `on_timer` closes it only when no session
  runs (`end_session` repeats the check when a session ends), turning
  advertising and Bluetooth off; `allow_pairing()` and `on_connected()`
  refuse everything while it is closed. `open_setup_window()` does nothing
  once provisioned: only `reset()` returns a compute to setup.
* **Offline.** In `provisioned`, `on_connectivity(false)` records when the
  connection went down; `on_timer` moves to `offline` after the retry window;
  `on_connectivity(true)` moves back.
* **Reset** ends any session, asks for Keymaker's connection (and a pending
  one) to be deleted, clears the state, keeps the attempt counter (COMPUTE.md
  Q5 in §30) and opens the setup window: Bluetooth and advertising back on.
* **Start** fails if the state file is damaged: the daemon exits instead of
  guessing "unprovisioned" and advertising on a provisioned compute.

### 20.3 Files (`files.cpp`)

* `atomic_write(path, data, mode)`: `open(path.tmp, O_CREAT|O_TRUNC|O_NOFOLLOW)`,
  `fchmod` to the exact mode (the umask cannot widen or narrow it), write all,
  `fsync`, `close` (its result is checked: a failed close can mean lost data),
  `rename`, then `fsync` of the directory so the rename itself is durable.
* `read_into<Buf>` reads into `Bytes`, or into `SecureBytes` for key material
  (`read_secret_file`), refuses non-regular files and symlinks
  (`O_NOFOLLOW`), and for secrets refuses files readable by group or others.
* `FileAttemptStore` / `FileStateStore`: small versioned JSON
  (`"v":1`). Missing file → fresh state; anything unparsable, a wrong
  version, a missing field or an out-of-range value → an error (fail closed).
* `load_identity(dir)`: device ID, certificate, key (wiped memory), and the
  SPAKE2+ record from `verifier.json`, whose `w0` copy inside the JSON object
  is wiped after decoding. The record is validated by
  `VerifierRecord::from_bytes` (w0 < n, L on the curve).

### 20.4 The adapters (`compute/glib/`)

GLib's C API is used only here, through owning pointers in `glib.hpp`
(`ObjectPtr<T>`, `VariantPtr`, `ErrorPtr`, `CharPtr`, `NodeInfoPtr`), the same
idea as `ossl.hpp`. Pointer/length interop is fenced in three helpers
(`variant_bytes`, `ptr_at`, the SSID conversion) with the reason next to each.

* **BlueZ (`bluez.cpp`).** Exports the GATT application (an `ObjectManager`
  at `/com/example/keymaker`, the service, RX / TX / INFO with
  `encrypt-write` / `encrypt-notify` / `encrypt-read`), the advertisement and
  the `NoInputNoOutput` agent from one introspection XML, and dispatches
  method calls to the daemon. Every call into bluetoothd is **asynchronous**:
  during `RegisterApplication` bluetoothd calls back into our
  `GetManagedObjects`, which would deadlock a synchronous call on the same
  main loop. Connections are tracked from `Device1.Connected`, both in
  `PropertiesChanged` and in `InterfacesAdded` (a device seen for the first
  time arrives already connected, with no `PropertiesChanged`; since devices
  are removed after each session, that is every configurator); after every
  disconnection the device is removed (`Adapter1.RemoveDevice`), so no pairing
  data stays behind.
* **NetworkManager (`nm.cpp`).** Builds "Keymaker Wi-Fi" from libnm settings
  (the password goes from the `Secret` into a wiped, NUL-terminated buffer
  for libnm), activates it, and maps the device's state reason to PROTOCOL's
  result reasons. The router check is one ICMP echo through an unprivileged
  ICMP socket on a GLib worker thread (`GTask`), so the main loop never
  blocks. A `generation` counter makes callbacks from an earlier attempt
  harmless. A failed attempt's connection is deleted so a wrong password is
  not retried forever.
* **Regulatory domain (`regdomain.cpp`).** One generic-netlink request,
  `NL80211_CMD_REQ_SET_REG`, built with `std::bit_cast` into a byte vector (no
  pointer arithmetic, no extra library). Needs `CAP_NET_ADMIN`, the service's
  only capability.
* **Status service (`status.cpp`).** `com.example.Keymaker1` on the system
  bus. `Reset()` asks the bus for the caller's user ID and allows only root or
  members of `keymaker-admin` (`may_reset`), whatever the D-Bus policy let
  through. `publish()` emits `PropertiesChanged`, rewrites
  `/run/keymaker/state.json` (mode 0640) and starts
  `keymaker-provisioned.target` on becoming provisioned.
* **Disconnects are delayed 500 ms** in the daemon, so the notifications
  queued just before (`bye`, `locked_out`) reach the central first.
* **Journal** (`glib::log`): one `FIELD=value` string per field through
  `sd_journal_sendv` (no format strings). The daemon adds `KEYMAKER_STATE` to
  every agent entry and `KEYMAKER_OUTCOME` to `result` entries.
* **Losing bluetoothd or NetworkManager.** Both forget everything the agent
  registered when they restart. The daemon watches their bus names
  (`g_bus_watch_name_on_connection`); if one vanishes it exits with code 1
  and systemd's `Restart=on-failure` starts it again, which re-registers
  everything from the persisted state. Planned restarts are propagated by
  `PartOf=` in the unit. Restarting the whole agent is simpler and safer than
  re-registering piecemeal inside a running process.
* **Taking the status name.** `StatusService::create()` calls the bus
  daemon's `RequestName` synchronously (do not queue) and fails unless the
  agent becomes the primary owner, so a denied name (policy not loaded yet,
  or a second agent) stops startup with exit code 1 instead of leaving the
  agent running without its status service. On failure it unregisters the
  object it exported, which points at memory that is about to be freed. The
  daemon creates the status service before registering with bluetoothd.

### 20.5 Packaging (`packaging/`)

The service runs as `keymaker` with `CAP_NET_ADMIN` only and the systemd
sandbox listed in COMPUTE.md §9. polkit allows that user four NetworkManager
actions and starting one unit; the D-Bus policy lets it own its name and lets
the `keymaker` / `keymaker-admin` groups read the status and reset. A
`bluetooth.service` drop-in starts bluetoothd with Keymaker's own config
(Secure Connections on, LE only, no MIDI plugin, 16-byte keys) instead of editing the bluez
package's file. `ConditionPathExists` keeps the service from starting (and
restart-looping) before an identity is installed. CPack builds three packages
from one tree, as install components: `teton-compute` (all of the above, plus
a common demo identity that `postinst` copies into `/var/lib/keymaker/identity/`
when none is there), `keymaker` (per distribution and architecture: the CLI,
the GUI, the menu entries, the Python test configurator `keymaker-provision`,
the Python reference and the demo CA certificate) and `keymaker-demo-factory`
(the demo CA key, lab only). `scripts/make-sbom.py` writes an SPDX 3.0.1 SBOM
for each package from the build host's package versions. Details in §28.

### 20.6 What only the Pis can show

The adapters talk to real bluetoothd and NetworkManager, so CI compiles,
lints and links them but cannot run them. What CI *can* run is the hardware
test client against the real agent: `tests/sim/sim_compute.cpp` drives
`compute::Agent` over the simulated link with a fake NetworkManager, and the
`Compute.PythonConfiguratorOverSim` ctest has `tests/hw/provision.py --sim`
provision it (wrong password, then right, signed results verified). So the
Python client is known to agree with the agent before the Pis are involved. EVIDENCE.md §3 (§32 here has the results) is the test
procedure; the points it must settle are: SAE on a WPA2/WPA3 network through
a `wpa-psk` profile, the busy behaviour against a second real central, and
the reset. Bonding (Q4 in §30) is settled: the first Pi run showed Linux refuses
pairing from a configurator that asks to bond while the compute is not
bondable, so `Bluez::set_powered` now makes the adapter bondable (no
timeout), `remove_devices()` deletes paired devices at startup, and
`RemoveDevice()` still runs at every disconnection. The provisioning run
then showed that powering off straight inside the `finish` write failed that
write (ATT error 0x0e, so `bye` never arrived) and left the configurator's
bond behind, because BlueZ refuses `RemoveDevice` once the adapter is off. So
`set_powered(false)` now stops advertising at once and, 1.5 s later
(`kPowerOffDelayMs`), unregisters the GATT application, removes every device
and only then powers off; a reset during the delay cancels it.

## 21. The configurator (Stage 4)

Full design: `docs/CONFIGURATOR.md`. The parts, in the order a job uses them:

* **`Radio` / `Connection`** (`cli/include/keymaker/cli/radio.hpp`): find a
  compute by ID, connect and pair, move chunks, read INFO. `SimRadio` wraps
  the simulated link; a "scan" there is a connection that writes nothing, so
  the simulated computes treat such connections as probes. `BluezRadio`
  (`cli/bluez/bluez_radio.cpp`) is the real one: a private D-Bus connection
  and `GMainContext`, every call asynchronous (bluetoothd calls our agent
  during `Pair`), and an agent that accepts Just Works only for the compute
  being provisioned.
* **`Engine`** (`cli/src/engine.cpp`): `run()` is five steps, each a small
  function: `find`, `open_session` (connect, INFO `busy` check, handshake
  through `ConfiguratorSession`), `pick_network`, `join` (password,
  `set_wifi`, signed result, retry loop), and `Session::finish` (wait for
  `bye`). Without `bye`, `confirm_after_lost_link` reconnects: a compute
  still advertising gets `get_result` and `finish`; one that is gone most
  likely committed (success, not confirmed). Core errors become catalogue
  codes in `from_error` / `from_device_error`; the engine adds no protocol
  logic of its own.
* **Catalogue** (`cli/src/catalogue.cpp`): one table of code → text.
  Receipts moved to `receipts.cpp` in Stage 5 (§22).
* **`main.cpp`**: `WizardUi` (prompts, no echo for the label and passwords)
  and `JsonUi` (JSON Lines; answer lines are wiped after parsing, and
  `take_secret` moves a password out of the parsed JSON and wipes the JSON's
  copy). Neither has an argument that could carry a secret.
* **Factory** (`core/src/factory.cpp`): `SetupCode::random()` draws digits
  by rejection sampling (bytes below 250, mod 10, so every digit is
  uniform). `personalize()` generates the key, issues the certificate (the
  subject is built as its own `X509_NAME` because OpenSSL 4 returns the
  certificate's name as `const`), derives the record with scrypt, and writes
  the key PEM through OpenSSL's secure heap (`BIO_s_secmem`), which is
  cleared on free. `CaSigner::from_pem` refuses a non-CA certificate and a
  key that does not match it.

## 22. Batches and receipt audit (Stage 5)

Full design: `docs/CONFIGURATOR.md` §8. Nothing on the wire changed; all of it
is configurator code over the core's existing receipt verification. Site
profiles are designed (CONFIGURATOR §8.1) but left out of the code to keep the
demo simple.

* **Engine** (`cli/src/engine.cpp`): `pick_network` emits `NetworkSeen` when
  a network given in advance is in the compute's scan, which the wizard shows
  instead of a question.
* **`--loop`** (`run_jobs` in `cli/main.cpp`): trust anchor, radio and engine
  are created once; `next_label` and `report_outcome` run per compute, and
  `make_job` builds each job from the options. A failure is shown and the
  batch goes on; the summary decides the exit code.
* **Files**: `write_new_file` writes receipts and CSV exports safely:
  `write_temp` creates a hidden temporary file next to the target (`O_EXCL |
  O_NOFOLLOW`), writes, `fsync`s and closes it; `publish` gives it its name with
  `renameat2(RENAME_NOREPLACE)` (falling back to `link()` + `unlink()` where the
  file system lacks it), so an existing file is never replaced and a reader
  never sees a half-written one; `sync_dir` then `fsync`s the directory so the
  new name survives a power cut. Two receipts in the same second get `-2`,
  `-3`, … suffixes.
* **Receipts** (`cli/src/receipts.cpp`): `parse_receipt` decodes the file;
  `check_receipt` calls the core's `configurator::verify_receipt` at the
  receipt's `received_at` (a receipt records the past, so it must outlive its
  certificate), then requires `ok: true`. When verification fails, the body
  is still parsed so the CSV can show what the file claims, marked
  `verified=no`. `check_receipts` lists `*.json` regular files in name order,
  and refuses files over 64 KiB before parsing.
* **CSV** (`csv_field`): RFC 4180 quoting, and a `'` in front of cells that
  start with `=`, `+`, `-`, `@`, tab or CR, so a spreadsheet never evaluates a
  hostile SSID as a formula. `fuzz_receipt` checks that every row, from any
  input, is one well-formed record.

## 23. GUI, packaging and releases (Stage 6)

Full design: `docs/CONFIGURATOR.md` §9 (GUI) and `docs/RELEASE.md`
(packages, releases, Arch).

* **`gui/keymaker_gui.py`** is two layers. `JobDriver` (plain Python, no GTK)
  reads `keymaker --json` event lines and turns them into calls on a small UI
  interface (`progress`, `ask_network`, `ask_password`, `ask_retry`,
  `finished`, `log`), and turns the answers back into JSON lines. The GTK
  `Window` implements that interface with one `Gtk.Stack` page per state.
  The split is what makes `Gui.Driver` possible: the same driver runs against
  the real `keymaker` and compute agent with a scripted UI, without a display.
* **No threads.** `Gio.Subprocess` starts `keymaker` with pipes (stderr
  merged), `Gio.DataInputStream.read_line_async` reads one line at a time on
  the GTK main loop, and `wait_async` reports the exit. The job ends when both
  end-of-output and exit have arrived (`_maybe_ended`), so a crash without a
  final event is still reported.
* **Secrets.** The label and the password go to `keymaker`'s stdin only, and
  each field is cleared as soon as its answer is sent; `build_command` never
  puts one on the command line (the driver test checks argv). Python cannot
  wipe its string copies, which is documented as the GUI's one weaker point.
* **Modes.** One compute (default) or batch (`--batch`, or the switch): the
  result page shows Close / Try again, or Next compute / Done with a tally.
  An online compute whose receipt could not be saved (`receipt_error`) shows
  ⚠ and is counted separately, never as a plain success, and is not offered
  Try again.
* **Packaging** (`packaging/CMakeLists.txt`): the `configurator` CMake
  component holds everything for the provisioning device, so CPack (`.deb`)
  and the Arch `PKGBUILD` (`cmake --install --component configurator`) ship
  the same files: `keymaker`, `keymaker-gui`, the two menu entries (each with
  a batch action), the icon, `keymaker-provision` and the demo CA.
* **Releases** (`.github/workflows/release.yml`): the `version` job accepts
  only a `vX.Y.Z` tag equal to the CMake version and the `PKGBUILD` `pkgver`;
  `ci.yml` runs as a reusable workflow; `publish` counts the files (12 `.deb`
  including `keymaker-demo-factory`, 1 Arch, 13 SBOMs), writes `SHA256SUMS` and attests every file with Sigstore
  build provenance. The last step, written by the owner, drafts the GitHub Release (RELEASE.md §1.1).
* **SBOMs** (`scripts/make-sbom.py`, SPDX 3.0.1 JSON-LD since 2026-11-30: one
  `CreationInfo`, an `SpdxDocument` holding a build `software_Sbom`, `dependsOn`
  as `LifecycleScopedRelationship` with scope runtime or build,
  `hasOptionalDependency`, licences as `simplelicensing_LicenseExpression`; a
  package that is both a runtime dependency and a build input is one element;
  CI validates each file with `spdx3-validate`) read either a `.deb` (`dpkg-deb`) or an
  Arch package (`.PKGINFO` through `bsdtar`), and record runtime, optional
  (Recommends / optdepends) and build-time dependencies with the versions on
  the build machine.


## 24. Risk-register fixes (2026-11-30)

The owner asked for the risks in `docs/SECURITY_MODEL.md` §11 to be fixed,
deciding four of them: the setup code on a removable card (R16), technician
certificates designed only (R2, R4), network requirements with 802.1X EAP-TLS
designed only (R17), and codes never kept (R11). The rest followed the register.

* **802.1X EAP-TLS (R17)** was built, then taken out again on the owner's
  decision the same day: it is specified in PROTOCOL §17 and not in the code.
  What stays for R17 are the site network requirements (COMPUTE.md §5.6).
  `Vectors.SetWifiMessageMatchesThePythonReference`, added with it, stays: it
  checks the C++ `set_wifi` encoder against the Python reference byte for byte.
* **Setup card (R16).** `factory personalize` writes `device-label.txt`
  (`TETON:1;ID=…;`, for the compute) and `setup-card.txt` (the code, for the
  removable card). `Label::parse` recognises the ID-only form and answers
  "scan the setup card"; the wizard and GUI prompts say "setup card".
* **Codes never kept (R11).** Nothing new to store: the factory's output text
  says to delete the directory once both are printed.
* **Keys made on the compute (R18).** `factory::certificate_request()` builds a
  PKCS#10 request for `Teton-<ID>` (serialNumber = ID) signed by any key,
  including one held by a provider. `compute::enroll()` (in the compute
  library, so tests reach it) makes a key or loads one by URI, refuses a
  directory that already has an identity, writes `device.key` or
  `device.key.uri` and `device-id`, and returns the request;
  `keymaker-compute enroll` wraps it and hands the files to the `keymaker`
  user. `factory::personalize_request()` checks the request's own signature
  (proof of possession), the P-256 key and the ID, then issues the certificate
  with the same profile as before; the returned identity has no key.
* **Keys in a TPM or token (R5).** `crypto::EcKey::from_store_uri()` opens any
  OpenSSL store URI with `UI_null()`, so a key needing a PIN fails instead of
  prompting. `load_identity()` uses `device.key.uri` when there is no
  `device.key`. `DeviceIdentity::from_key()` now refuses a key that does not
  belong to the certificate (`EVP_PKEY_eq`), for both paths: with R18 the two
  arrive separately, and a mismatch should stop the agent at start rather than
  fail every session at the configurator.
* **Hardening audit (R19).** `packaging/compute/keymaker-compute-audit`
  (bash, shellcheck-clean, read-only) prints ok / WARN / RISK per check
  (COMPUTE.md §7.2) and exits 1 on any RISK.
* **Release gate (R21).** The `publish` job runs in the `release` environment;
  with required reviewers set (RELEASE.md §1.3) it waits for the owner.
* **Tests closing assurance gaps.** `Spake2Plus.TheVerifierShareIsFreshEveryRun`
  (G6); `Receipts.ResultsAndExportsCarryOnlyTechnicalFields` (R20) fails when
  a result field or CSV column is added without review.
* **Wording.** The `not_found` message no longer suggests a setup button (R4).

## 25. Stage 7: evidence

* `Compute.NoSecretReachesTheJournalTheStatusServiceOrTheStateFile` drives one
  whole session through the agent (a wrong password, a retry, `finish`) and
  searches every `Log` action (the journal), every `Publish` snapshot rendered
  as the D-Bus status JSON, and the persisted state file for the passwords and
  the code, as text and hex. The bench records `Log` and `Publish` actions.
* The hardware evidence is captured by hand with standard tools
  (`docs/EVIDENCE.md` §3). Capture and checker scripts were written, then kept
  out of the code on the owner's decision (2026-11-30); their design is in
  `docs/EVIDENCE.md` §4.

---

## 26. The configurator in detail

### 26.1 Commands, options, exit codes

| Command | Does |
|---|---|
| `keymaker` | wizard for one compute: card, network, password, result |
| `keymaker --loop` | one compute after another; Enter (or `stop` in JSON mode) ends the batch with a summary |
| `keymaker --json` | the same, as JSON Lines on stdin/stdout (§26.4) |
| `keymaker verify-receipts [--receipts DIR] [--ca FILE] [--json]` | re-checks every receipt offline |
| `keymaker export-csv [--receipts DIR] [--ca FILE] [--out FILE]` | one verified CSV row per receipt |
| `keymaker factory personalize --ca-cert F --ca-key F (--csr F \| --device-id ID \| --counter F) [--out DIR] [--validity-days N]` | a compute identity (§26.7) |

Options for a job: `--ssid`, `--security wpa2|wpa3|wpa2/wpa3|open`, `--country`,
`--hidden`, `--receipts DIR`, `--ca FILE`, `--adapter hciN`, `--sim PORT`
(repeatable). Text options without a value are a usage error (`kTextOptions`
and `set_text_option` keep `main_impl` under the complexity limit). There is
deliberately no `--label` or `--psk`: anything on the command line is
readable by other users through `/proc`.

Exit codes: **0** online and confirmed, **1** failed (or online without a saved
receipt), **2** usage, **3** joined but not confirmed. In a batch the summary
decides: any failure makes it 1.

### 26.2 Reading the setup card

`read_secret_line` turns terminal echo off (`termios`), reads one line into
wiped memory and restores the terminal. `parse_label_input` accepts the card's
QR text `TETON:1;ID=3F9A2C;CODE=4821390756;` (what a USB barcode scanner
types) or `3F9A2C 48213-90756` typed by hand. `Label::parse` (core) is strict:
6 uppercase hex characters, exactly 10 digits with optional dashes or spaces;
an ID-only string (`TETON:1;ID=3F9A2C;`, the label on the compute) gets
"this is the device label (ID only): scan the setup card".

### 26.3 The wizard

`WizardUi` prints progress lines for each engine event, lists the networks
the compute sees with a signal word (strong / good / fair / weak) and its
security, asks for the password without echo, and after a Wi-Fi failure asks
"Try again?". A failure prints the catalogue text (§26.5) with ✘.

### 26.4 JSON mode, exactly

Every line keymaker writes is one JSON object with `"v":1` and an `event`.
Every line it reads is one JSON object with `"v":1` and an `answer`. Secrets
travel only inside answers, and keymaker wipes the line and the parsed copy.

| keymaker writes (`event`) | Fields | Then expects |
|---|---|---|
| `need_label` | — | `{"answer":"label","label":"TETON:1;…"}` or `{"answer":"stop"}` (with `--loop`) |
| `scanning`, `found` | `device_id`, `rssi` | — |
| `authenticating`, `authenticated` | `device_id` | — |
| `network_seen` | `ssid`, `signal` (a network given in advance is in the scan) | — |
| `choose_network` | `networks`: `[{ssid, signal, security}]` | `{"answer":"network","ssid":"…"}` |
| `need_password` | `ssid` | `{"answer":"password","psk":"…"}` |
| `connecting` | `ssid` | — |
| `wifi_failed`, then `need_retry` | `code`, `message`, `ssid` | `{"answer":"retry","retry":true|false}` |
| `reconnecting` | — (the link dropped before `bye`) | — |
| `succeeded` | `device_id`, `ssid`, `ip`, `confirmed`, `receipt` (path) or `receipt_error` | — |
| `failed` | `code`, `message`, optional `attempts_left`, `retry_after`, `ssid` | — |
| `summary` (with `--loop`) | `online`, `unconfirmed`, `no_receipt`, `failed` | — |
| `error` | `message` (a line that is not one JSON object) | — |

`verify-receipts --json` writes one object per receipt and a final
`{"event":"summary","checked":N,"failed":M}`.

An answer that does not fit (`invalid_answer`) or a card that does not parse
(`invalid_label`) fails that job, and in a batch fails the batch. The GUI
(§23) is nothing but a client of this protocol.

### 26.5 The message catalogue

`cli/src/catalogue.cpp` is one table, code → text, with `{id}`, `{ssid}`,
`{left}` (tries left) and `{minutes}` filled in by `message()`. Codes:
`not_found` (with the setup-window hint and `keymaker-compute open-window`,
never a button), `connect_failed`, `busy`, `auth_failed`, `locked_out`,
`wrong_device`, `not_genuine`, `version`, `link_lost`, `protocol`,
`network_not_found`, `wrong_password`, `invalid_credentials`, `no_ip`,
`timeout`, `unsupported_security`, `device_error`, `rolled_back`,
`unconfirmed`, `no_result`, `cancelled`. A test checks every code has text,
no placeholder is left, and every reason a compute can sign has an entry.

### 26.6 Where receipts go, and the path rule

`default_receipts_dir()` is `$XDG_DATA_HOME/keymaker/receipts` **only when
`XDG_DATA_HOME` is an absolute path with no `..` component** (the XDG Base
Directory spec says to ignore a relative one), else
`<home>/.local/share/keymaker/receipts`, where `<home>` comes from the
password database (`getpwuid_r(getuid())`), not from `$HOME`. This answered a
CodeQL `cpp/path-injection` alert: the environment no longer feeds file paths
unchecked. (It was never exploitable: keymaker is not setuid, so whoever sets
the variables already is the user.)

A receipt is `<ID>-<unix time>.json`: the signed result body, the signature,
the transcript hash, the device certificate (base64) and `received_at`. It is
everything `verify_receipt` needs offline; no secret is in it.

### 26.7 The factory command

`allocate_id` takes the next ID from a counter file under an exclusive
`flock`, so two stations never hand out the same ID. With `--csr`,
`factory::personalize_request` checks the request's self-signature (proof the
compute holds the key), that the key is P-256 and that `serialNumber` is a
valid ID, then issues the certificate; the station never sees a key. Without
it, `factory::personalize` generates the key too (demo flow). Either way
`write_identity` writes `device-id`, `device.crt`, `verifier.json`,
`device-label.txt` (ID only), `setup-card.txt` (the code, 0600) and, in the
demo flow, `device.key`. The code never goes to stdout, and the station is
told to delete the directory once both are printed.

### 26.8 The BlueZ central (`cli/bluez/bluez_radio.cpp`)

A private system-bus connection and its own `GMainContext` (`Loop`), so
keymaker's calls never mix with anything else. `find()` sets a discovery
filter on the Keymaker service UUID, starts discovery and waits for a device named `Teton-<ID>` with an
RSSI (a cached, silent device has none, so it is not "found"). `connect()`
connects, registers keymaker's own `Agent1` (`NoInputNoOutput`) as the default
agent for the duration (a desktop agent would otherwise ask the technician to
confirm), calls `Pair`, `StartNotify` on TX, and reads INFO; every call is
asynchronous because bluetoothd calls back into the agent during `Pair`. The
agent accepts Just Works only for that one device. Closing stops
notifications, disconnects and calls `Adapter1.RemoveDevice`, so no bond is
kept on the technician's side either.

---

## 27. The compute daemon in detail

### 27.1 Wiring

`compute/glib/main.cpp` builds the pieces in this order: read
`/etc/keymaker/compute.conf` (`retry_window_hours`, `setup_window_minutes`,
`adapter`, `wifi_interface`), find the state and runtime directories, load
the identity (a failure stops the daemon), create the `Agent`, connect to the
system bus, create the status service **first** (so a refused bus name stops
startup before anything is registered with bluetoothd), then BlueZ and
NetworkManager, then `agent.start()`.

`Daemon` implements `BluezEvents`, `NmEvents` and `StatusEvents`. Every event
becomes one call on the agent; every call returns `Actions`, which `run()`
performs in order and then re-arms one GLib timer at the agent's next
deadline:

| Action | Performed by |
|---|---|
| `Notify` | `Bluez::notify` (a TX notification) |
| `Disconnect` | `Bluez::disconnect`, **500 ms later**, so queued notifications (`bye`, `locked_out`) arrive first |
| `SetAdvertising`, `SetBluetooth` | `Bluez::set_advertising`, `Bluez::set_powered` |
| `RequestScan`, `ApplyWifi`, `CancelWifi`, `DeleteWifi` | `Nm` |
| `SetCountry` | `set_regulatory_domain` (§27.5) |
| `Publish` | `StatusService::publish` |
| `Log` | `glib::log` → journal |

### 27.2 Timers and persistent state

`next_deadline_ms()` is the earliest of: handshake (30 s, until
authenticated), idle (120 s since the last write), session (10 min), the
Wi-Fi attempt (45 s), the pending result's fail-safe (5 min), the setup
window (15 min), and in `provisioned` the retry window (24 h without
Keymaker's connection → `offline`). Time comes from `CLOCK_BOOTTIME`, which
keeps counting during suspend and cannot be set.

`state.json` holds `state`, `connection_uuid`, `country`, `pending_uuid` and
`last_result`. `start()` refuses a damaged file (no guessing, no
advertising); with `pending_uuid` set it deletes that connection
(`rolled_back reboot before finish`); in `provisioned` it re-applies the
country and keeps Bluetooth off.

### 27.3 The status service and who may do what

`com.example.Keymaker1` at `/com/example/Keymaker1`: properties `State`,
`DeviceId`, `SessionActive`, `SetupWindowOpen`, `LastResult` (a dictionary of
the signed result's fields), `Version`; methods `Reset()` and
`OpenSetupWindow()`. Two layers guard the methods:

1. The D-Bus policy (`packaging/compute/com.example.Keymaker1.conf`): user
   `keymaker` owns the name; root may call anything; group `keymaker` may read
   properties; group `keymaker-admin` may read and call the two methods;
   everyone else is refused by the bus ("AccessDenied").
2. `may_reset()` asks the bus for the caller's Unix user ID and allows only
   root or a member of `keymaker-admin` (`getgrouplist`), whatever the policy
   let through.

`publish()` emits `PropertiesChanged`, rewrites `/run/keymaker/state.json`
(0640) and, on becoming provisioned, starts `keymaker-provisioned.target`
through systemd's D-Bus API (polkit allows exactly that unit).

### 27.4 Commands

`keymaker-compute run` (the daemon), `status`, `reset`, `open-window` (D-Bus
clients), `enroll` (§27.6), `--version`. When the bus refuses a client
command, it prints "not allowed: run it with sudo, or add your user to the
keymaker (or keymaker-admin) group" instead of the raw D-Bus error. The state
and runtime directories come from systemd (`STATE_DIRECTORY`,
`RUNTIME_DIRECTORY`) and are used only when absolute without `..`; otherwise
`/var/lib/keymaker` and `/run/keymaker`, with a `config_error` journal entry.

### 27.5 NetworkManager and the regulatory domain

* **Scan:** `request_scan`, then wait for the device's `last-scan` property to
  change (bounded). `security_of()` maps access-point flags: 802.1X →
  `enterprise`, SAE and PSK → `wpa2/wpa3`, SAE → `wpa3`, PSK → `wpa2`, privacy
  without WPA → `wep`, else `open`. The agent then drops hidden networks and
  other `Teton-*` devices, sorts by signal and keeps 40.
* **Join:** one system connection "Keymaker Wi-Fi" (`autoconnect`, the
  password with `psk-flags = 0`, so NetworkManager stores it itself in its
  root-only file); `wpa3` → `sae`, `wpa2` and `wpa2/wpa3` → `wpa-psk`
  (NetworkManager adds SAE itself where the driver supports it).
* **Result:** `ACTIVATED` → read the IPv4 address and router, then one ICMP
  echo to the router through an unprivileged ICMP datagram socket on a GLib
  worker thread (`GTask`), so the main loop never blocks. `FAILED` maps the
  state reason: no secrets / supplicant disconnect → `wrong_password`, SSID
  not found → `network_not_found`, DHCP / IP failures → `no_ip`, supplicant
  timeout → `timeout`, anything else → `device_error`. A failed attempt's
  connection is deleted. A `generation` counter makes callbacks from an
  earlier attempt harmless.
* **Offline:** after provisioning, `watch(uuid)` reports Keymaker's connection
  up or down; down for the retry window means `offline`, up again means
  `provisioned`.
* **Country:** `regdomain.cpp` sends one generic-netlink
  `NL80211_CMD_REQ_SET_REG` (resolving the `nl80211` family first), built
  with `std::bit_cast` into a byte vector. It needs `CAP_NET_ADMIN`, the
  service's only capability.

### 27.6 Enroll, key URIs, the audit

* `compute::enroll()` (in the library, so tests reach it) refuses a directory
  that already holds an identity, makes a P-256 key (or loads one by URI),
  builds the certificate request with `factory::certificate_request`, writes
  `device.key` or `device.key.uri` and `device-id`, and returns the request.
  `keymaker-compute enroll` wraps it and, as root, gives the files to user
  `keymaker`.
* `crypto::EcKey::from_store_uri()` opens any OpenSSL store URI
  (`OSSL_STORE`) with `UI_null()`, so a key that needs a PIN fails instead of
  prompting: `handle:0x81000001` with tpm2-openssl, `pkcs11:…` with
  pkcs11-provider, `file:/path` in tests. `load_identity` uses
  `device.key.uri` when there is no `device.key`.
  `DeviceIdentity::from_key` refuses a key that is not the certificate's
  (`EVP_PKEY_eq`), so a certificate on the wrong compute stops the agent at
  start.
* `keymaker-compute-audit` (bash, read-only) reports ok / WARN / RISK: key as
  a file vs in a provider, identity permissions, the demo identity, TPM
  present, `/var/lib/keymaker` on an encrypted device, serial console or
  login, Raspberry Pi boot order and signed boot, SSH password login, a shared
  Wi-Fi password. Exit 1 on any RISK.

---

## 28. Packaging, CI and releases in detail

### 28.1 The packages

| Package | Built for | Contents |
|---|---|---|
| `teton-compute` | Ubuntu 24.04 and Debian 13, amd64 and arm64 | `keymaker-compute`, `keymaker-compute-audit`, the service and `keymaker-provisioned.target`, sysusers entry, D-Bus policy, polkit rule, `bluetooth.service` drop-in and `bluetooth-main.conf`, `/etc/keymaker/compute.conf` (conffile), the demo identity, `COMPUTE.md` |
| `keymaker` | same four, plus Arch x86_64 | `keymaker`, `keymaker-gui` (+ `keymaker_gui.py`), the menu entries and launcher, the icon, `keymaker-provision` (+ the Python reference), the demo CA certificate |
| `keymaker-demo-factory` | same four (not Arch) | the demo CA private key only, for `factory personalize` in a lab; depends on `keymaker` |

Versions: `X.Y.Z~debian13` / `X.Y.Z~ubuntu24.04` (`~` sorts before the plain
version), Arch `X.Y.Z-<pkgrel>`. A release has 12 `.deb`, 1 Arch package,
13 SBOMs and `SHA256SUMS`.

### 28.2 What `teton-compute` installs and why

* **sysusers:** user `keymaker` (no login), group `keymaker-admin`, and
  `keymaker` added to `bluetooth` so BlueZ's own D-Bus policy lets it in.
* **polkit rule:** user `keymaker` may modify system connections, control the
  Wi-Fi device, scan, enable Wi-Fi, and start exactly
  `keymaker-provisioned.target`.
* **Service unit:** `Type=notify` (the daemon tells systemd when it is ready),
  `User=keymaker`, `UMask=0077`, `AmbientCapabilities` and `CapabilityBoundingSet` = `CAP_NET_ADMIN`,
  `PrivateDevices`, the `Protect*` and `Restrict*` options,
  `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `NoNewPrivileges`,
  `RestrictAddressFamilies`, `SystemCallFilter=@system-service`,
  `MemoryDenyWriteExecute`, `StateDirectory` / `RuntimeDirectory`,
  `ConditionPathExists` on the identity (no restart loop before one exists),
  `Restart=on-failure`, `PartOf=` bluetooth and NetworkManager.
* **bluetoothd drop-in:** starts `bluetoothd -f
  /usr/share/teton-compute/bluetooth-main.conf --noplugin=midi` instead of
  editing the bluez package's file: `ControllerMode = le`, `SecureConnections
  = on`, `JustWorksRepairing = never`, `KeySize = 16`, no MIDI plugin.
* **postinst:** runs sysusers, installs the demo identity only if none
  exists, reloads D-Bus (its trigger runs too late otherwise), restarts
  bluetoothd, enables and restarts the service. **prerm** stops and disables
  it; **postrm** reloads systemd and bluetoothd.

### 28.3 What `keymaker` installs

`/usr/bin/keymaker-gui` is a wrapper that runs `keymaker_gui.py` with
`python3 -I` (ignore `PYTHON*` variables, user site-packages and the current
directory). Menu entries: **Keymaker** (the GUI, with a batch action) and
**Keymaker (terminal)** (`Terminal=true`, runs `keymaker-desktop`, which
waits for Enter so the result stays readable). Debian: GTK and PyGObject are
`Recommends`. Arch: `depends`.

### 28.4 Arch

`packaging/arch/PKGBUILD` builds from the checkout it sits in
(`_root=$(realpath "$startdir/../..")`), with `-DKEYMAKER_COMPUTE_DAEMON=OFF`,
`options=(!lto !debug)` (the project sets its own flags), runs every test in
`check()`, and installs only the `configurator` component. makepkg refuses to
run as root, so CI builds as a `builder` user.

### 28.5 SBOMs

`scripts/make-sbom.py` writes SPDX 3.0.1 JSON-LD: one `CreationInfo` shared
by every element; an `Organization` (creator) and a `Tool`; an `SpdxDocument`
holding one `software_Sbom` (type `build`); the package with its package URL
(`pkg:deb/…` or `pkg:alpm/arch/…`), SHA-256 and declared licence (a
`simplelicensing_LicenseExpression`); `dependsOn` as
`LifecycleScopedRelationship` with scope `runtime` (Depends) or `build`
(compiled-in -dev packages); `hasOptionalDependency` (Recommends /
optdepends). A package that is both a runtime and a build dependency is one
element. Versions are what the build host has installed. CI validates every
file with `spdx3-validate` (SHACL against the SPDX model).

### 28.6 Workflows

* **`ci.yml`:** §16.5.
* **`codeql.yml`:** CodeQL `security-extended` on C/C++ (a traced release
  build, no tests), Python and the workflows themselves; on pushes, pull
  requests and weekly. Findings appear under Security → Code scanning.
* **`release.yml`** (a `v*` tag): `version` (tag = `v` + the CMake version =
  the PKGBUILD `pkgver`, `X.Y.Z` only), then `ci.yml` as a reusable workflow,
  then `publish` (in the `release` environment, which can require a
  maintainer's approval): download all packages, count them, write
  `SHA256SUMS`, attest every file with Sigstore build provenance
  (`actions/attest-build-provenance`), fill the release notes template, and
  create a **draft** release. A person publishes it.
* **Supply chain:** every third-party action is pinned by commit SHA with the
  version in a comment; Dependabot proposes updates weekly. ruff lints the
  Python (`ruff.toml`).

**Checking a download:** `sha256sum --ignore-missing -c SHA256SUMS`, then
`gh attestation verify <file> --repo <owner>/Keymaker`, which proves the file
came from this repository's release workflow at the tagged commit.

### 28.7 The hardening check

`scripts/check-hardening.sh` reads the ELF: PIE, RELRO and BIND_NOW,
non-executable stack, stack protector, FORTIFY (`__*_chk` imports, or all
Keymaker units compiled with `_FORTIFY_SOURCE=3` per the recorded command
line), and landing pads **in Keymaker's own functions** (`endbr64` on x86,
PAC/BTI on arm64), found by symbol; plus the CET / BTI ELF properties, which
need a C library built for them. makepkg strips the packaged binary, so the
Arch job checks the unstripped build and compares its `.text` byte for byte
with the installed binary.

---

## 29. Security model, evidence and compliance in brief

### 29.1 The layers

L0 physical (no button; the code on a removable card, only the ID on the
compute) → L1 BLE link (LE Secure Connections, 16-byte key, no bond) → L2
handshake (SPAKE2+ with an scrypt record, device certificate, signature over
the transcript, persistent lockout, setup window) → L3 records (AES-256-GCM,
per-direction keys bound to the transcript, counters, padding) → L4
application (validation, credentials only after authentication, signed
results, commit on `finish`) → L5 implementation (sans-IO core, wiped
secrets, strict parsers, sanitizers, fuzzing, hardening, CodeQL) → L6 life
cycle (Bluetooth off once provisioned, reset only by an administrator) → L7
supply chain (attestations, SBOMs, pinned actions).

### 29.2 The invariants (SECURITY_MODEL §8)

No credentials before full authentication; no confirmation before the
attempt is saved; no unauthenticated plaintext; keys belong to one handshake;
one run, one secret; secrets only in wiping types; every failure closes; a
provisioned compute is silent; commit only on acknowledgement; reset never
refunds guesses; no secret in arguments or the environment.

### 29.3 The evidence

CI proves what software can: no plaintext on the simulated air, the attack
tests, no secret in the journal, status or state file, no secret in JSON mode
or arguments, fuzzing. On hardware (EVIDENCE.md): E1 a `btmon` trace (SC flag
in both pairing PDUs, key size 16, Encryption Change before the first
write, no plaintext); E2 the journal, the agent's D-Bus traffic, state files,
NetworkManager without secrets; E3 an unencrypted write refused with ATT
error 0x05 / 0x0F; E4 no secret in process arguments with the GUI, no bonds
left; E5 lockout survives a restart, an unconfirmed join rolls back.

### 29.4 The risks that remain

Status in SECURITY_MODEL §11. The ones to know: R17 (on WPA-Personal every
compute holds the same password; isolated network required; 802.1X designed),
R2/R4 (technician certificates and authenticated reset designed), R19 and R5
(platform hardening and a TPM for production; the audit reports them), R6
(demo CA key public), R21 (release trust rests on GitHub and the maintainers'
settings), R22 (the compute cannot refuse legacy pairing; the protocol never
relies on the link layer).

### 29.5 Compliance

COMPLIANCE.md maps GDPR, HIPAA, SOC 2 Type II, UK Cyber Essentials and US law.
The short version: no framework certifies software; Keymaker holds no
personal or clinical data, and its design (minimal data, per-device secrets,
signed receipts, attested releases) supports the controls; what blocks real
deployment is the demo material, the platform hardening, the shared Wi-Fi
password, technician authentication, an update path for installed computes,
and the operator's own processes (retention, DPIA, BAAs, incident response).

---

## 30. Decisions and their reasons

| Date | Decision | Why |
|---|---|---|
| 2026-11-28 | C++23, Clang ≥ 19, OpenSSL 3/4, nlohmann_json, GoogleTest, CMake presets + Ninja | modern C++ with `std::expected`; Clang for Safe Buffers and sanitizers; OpenSSL on every target |
| 2026-11-28 | SPAKE2+ (RFC 9383) plus a device certificate | proves both sides know the code without revealing anything testable offline; the certificate proves the compute is genuine even if a code leaks |
| 2026-11-28 | scrypt (N = 2^17, r = 8, p = 1) and 10-digit codes, instead of PBKDF2 and 8 digits | a stolen record costs about a GPU-month per device instead of under an hour; Argon2id needs OpenSSL 3.2, Ubuntu 24.04 has 3.0 |
| 2026-11-28 | FIPS 140-3 readiness dropped | SPAKE2+ is not NIST-approved; mutual code authentication mattered more |
| 2026-11-28 | GDBus (GLib) instead of sdbus-c++ | sdbus-c++ is 1.4 on Ubuntu 24.04 and 2.1 on Debian 13 (incompatible); libnm needs GLib anyway: one library, one loop |
| 2026-11-28 | agent as a dedicated `keymaker` user, one process, one main loop | least privilege through polkit and D-Bus policy |
| 2026-11-28 | integration through the status interface (D-Bus, state file, systemd target), never by linking | keeps link security, counter and timeouts in one audited process |
| 2026-11-28 | one package per device: `teton-compute`, `keymaker` | install what each device needs |
| 2026-11-28 | Q1: no `busy` message to a second configurator; refuse it at pairing, ATT errors, INFO `busy` | BlueZ's GATT server sends a notification to every client, which would break the active session |
| 2026-11-28 | Q2: ship a `bluetooth.service` drop-in | a dedicated compute; the alternative edits a file owned by bluez |
| 2026-11-28 | Q3: keep the country code, raw generic netlink | no new library; only `NL80211_CMD_REQ_SET_REG` |
| 2026-11-28 | Q5: `Reset()` keeps the attempt counter | otherwise reset + five guesses, repeated, bypasses the lockout |
| 2026-11-28 | Q6: packages for both Ubuntu 24.04 and Debian 13 | a Debian build does not run on Ubuntu (glibc) |
| 2026-11-29 | Q4: bondable while unprovisioned, remove every bond at disconnection and start | Linux refuses pairing from a central asking to bond when the peripheral is not bondable |
| 2026-11-29 | `SecureConnections = on`, not `only` (option A) | `only` admits only authenticated pairing, which a headless compute cannot offer; Just Works links dropped after a reboot. The protocol never relies on the link layer (R22) |
| 2026-11-29 | setup window, commit on `finish` with rollback, `get_result` (Matter-inspired) | an unprovisioned compute is not open forever; it never stays on a network nobody confirmed |
| 2026-11-29 | factory generates the whole identity (demo flow) | simplest for the demo; later complemented by enroll (R18) |
| 2026-11-29 | site profiles designed only | keep the demo simple to test; format and crypto stay in the core |
| 2026-11-29 | `keymaker` built per distribution and architecture; keeps `keymaker-provision`; packaged for Arch | it holds the C++ CLI; a technician laptop may run Arch |
| 2026-11-29 | releases: a `vX.Y.Z` tag drafts a release with Sigstore attestations and `SHA256SUMS`; no signing key; a person publishes | provenance without a long-lived key to protect |
| 2026-11-29 | a basic GUI in the packaging stage instead of after v1 | technicians on a desktop; it is only a JSON-mode client |
| 2026-11-30 | GitHub Actions pinned by commit SHA, Dependabot | a moved or hijacked tag cannot change what builds a release |
| 2026-11-30 | rename the device "gateway" → "compute" everywhere | owner's naming; wire fields where `gateway` means the router stayed |
| 2026-11-30 | R16: setup code on a removable card; device label ID only | a visitor could photograph a label on the compute |
| 2026-11-30 | R11: never keep codes | a code database is worth stealing; a lost card means re-personalising |
| 2026-11-30 | R2/R4: technician certificates and authenticated reset designed only | larger wire change; documented in PROTOCOL §16 |
| 2026-11-30 | R17: network requirements; 802.1X EAP-TLS designed only (built, then removed the same day) | keep the demo's wire format and test scope small |
| 2026-11-30 | R18 enroll + `--csr`, R5 key URIs, R19 audit, R21 release environment | the parts of the risk register that software can fix |
| 2026-11-30 | SBOMs in SPDX 3.0.1 | the current SPDX version, validated in CI |
| 2026-11-30 | `keymaker-demo-factory` package | the factory step works in a lab after install; `keymaker` never carries a CA key |
| 2026-11-30 | evidence capture and checker scripts designed only | the procedure with standard tools is enough for the demo |
| 2026-11-30 | public docs describe only the final project; these notes keep the history | readers see the product, the author keeps the reasons |

---

## 31. History: what changed and why

* **Protocol, before the first release:** the ECDH + HMAC setup-code proof
  became SPAKE2+; the record IV moved into the record; record plaintexts were
  padded to 256-byte blocks; BLE link encryption became mandatory; in-record
  errors, refusing plaintext errors once the channel is open, and rejecting
  unknown critical extensions were specified; the second-configurator
  `busy` message was dropped (Q1); the code grew from 8 to 10 digits and
  PBKDF2 became scrypt (record and derived values changed, no message
  format); chunks were capped at 512 bytes after BlueZ silently truncated a
  certificate at MTU 517; the setup window, commit on `finish`, `get_result`
  and `no_result` were added; the label split into device label and setup
  card.
* **Bluetooth settings learned on hardware:** bondable while unprovisioned;
  `SecureConnections = on` not `only`; LE only (BR/EDR caused classic link
  keys and connection attempts); no MIDI plugin (PipeWire's MIDI service
  triggered a colliding security request); power-off 1.5 s after `bye`.
* **Naming:** the device was the "gateway" (package `teton-gateway`, daemon
  `keymaker-gateway`, `GATEWAY.md`) until the rename; the new package
  declared `Conflicts/Replaces teton-gateway` for the lab Pis, removed again
  once they were upgraded.
* **Built, then removed:** 802.1X EAP-TLS with the compute's own certificate
  (an `eap` object in `set_wifi`, `certificate_rejected`, `--eap-*` options,
  GUI fields, tests and a vector), taken out to keep the demo small; the
  Stage 7 capture scripts and btsnoop checker, replaced by the manual
  procedure; site-profile CLI code (Stage 5), kept as a design.
* **Fixed from reviews and scanners:** receipts written via temp file +
  `RENAME_NOREPLACE` + directory fsync, copied receipts flagged as
  duplicates, control characters escaped in terminal and CSV output (Sourcery
  review); clang-tidy 19 quirks (named references for `Result<optional>`);
  CodeQL path injection (§26.6); the Arch hardening check on the unstripped
  build (§28.7); `keymaker-compute` "not allowed" message; the `not_found`
  text no longer suggests a button.
* **Stages:** 1 spec, PKI, vectors; 2 core, simulated link, tooling, CI; 3
  compute agent, packages, two-Pi test; 4 CLI, factory, BlueZ central; 5
  batches, receipts audit, CSV; 6 packaging, releases, GUI, Arch, then the
  risk-register fixes; 7 security evidence and the public docs; 8 v1.0.0.

---

## 32. What the hardware tests found

Two Raspberry Pi 5s (Raspberry Pi OS 13), packages from CI, a real
WPA3-Personal network; later an Arch laptop for the GUI.

**Compute (2026-11-29):** five wrong codes then `locked_out` with
`retry_after` (the certificate verified each time); WPA3 joined with SAE and
PMF required; a wrong Wi-Fi password gave a signed `wrong_password`, then the
right one a signed `ok` in the same session; `bye` received and Bluetooth off;
no bond on either Pi; reset deleted "Keymaker Wi-Fi" and kept the attempt
counter; provisioning still worked after a reboot; MTU 517 negotiated.

| Problem found | Cause | Fix |
|---|---|---|
| Pairing refused | Linux refuses a bonding request on a non-bondable peripheral | bondable while unprovisioned; bonds removed at disconnection and start |
| Pairing waited for a click | the desktop's agent (DisplayYesNo) handled the confirmation | the configurator registers its own NoInputNoOutput agent |
| Status name not owned | dpkg's D-Bus trigger runs after postinst | postinst reloads D-Bus; the daemon fails fast |
| The compute never saw the connection | a new device arrives in `InterfacesAdded`, already connected | watch `InterfacesAdded` too |
| Certificate in M2 corrupted | an ATT value is at most 512 bytes; BlueZ truncates silently | chunks capped at 512 bytes |
| INFO read stalled, link dropped mid-pairing | bluetoothd's MIDI plugin read the configurator's PipeWire MIDI service | `--noplugin=midi` |
| `finish` failed, bond left behind | power-off inside the write handler; `RemoveDevice` refused once off | power-off 1.5 s after `bye`, devices removed first |
| Every Just Works link dropped after a reboot | SC-only mode admits only authenticated pairing; applied only on a fresh adapter | `SecureConnections = on` |
| Advertising never resumed after some resets | re-registering a registered GATT app gave `AlreadyExists` | skip registration when registered |

**Configurator (2026-11-29):** the wizard (scan, pairing, genuine check,
network list, WPA3 join, receipt); a given network asked only for the card and
password; a wrong code detected; no bonds; a closed setup window gave
`not_found` and `open-window` fixed it; JSON mode with no secret in events;
a factory identity provisioned with its own card; a reboot during the
fail-safe rolled back. Lesson: the card is typed without echo, so a typo shows
only as a refused format or a wrong code.

**Batches and receipts (2026-11-29):** `--loop` across a reset (2 online,
exit 0); `verify-receipts` all `ok`, including receipts from an earlier build;
an edited receipt → "device signature invalid", exit 1; `export-csv` refused
an existing file and marked the edited row `verified = no`; no bonds.

**Packages and GUI (2026-11-30, reported by the owner):** the renamed
packages installed on the Pis, the CLI provisioned from the Pi, the GUI worked
on the Arch laptop; `keymaker-compute status` needs root or the
`keymaker` / `keymaker-admin` group (now explained by the command itself).

**Full run on 0.2.1 (2026-11-30):** compute `teton`, second Pi `keymaker`, Arch
laptop; a WPA3 network. Images, a CSV export and a trace excerpt are in
`docs/real-world/`.

| Shown | Result |
|---|---|
| Install on all three devices | packages from CI; the audit reports 5 RISK items, among them the demo identity and unencrypted storage |
| `keymaker --loop` (Pi) and `keymaker-gui` (laptop) | online over WPA3; `provisioned`, window closed, Bluetooth off, no paired device on the compute |
| Five wrong codes, then a sixth try | refused; `locked out` (journal and wizard agree) |
| Wrong Wi-Fi password, Python client | signed `wrong_password`, signature verified |
| `keymaker-provision --no-finish` | `pending` at 17:43:01, `rolled_back` at 17:48:01: exactly the 5-minute fail-safe |
| Reboot while provisioned | still `provisioned`, Bluetooth off (a new `boot_id` seen afterwards) |
| `export-csv` | five receipts, all verified |
| `btmon` on the compute | LE Secure Connections, max key size 16 on both sides; AES-CCM on before the first RX write; only handshake messages and encrypted records; no code, SSID or credential field, reassembled in both directions |

| Found | Cause | What was done |
|---|---|---|
| "Check the label" after a wrong code | text older than the setup card (R16) | messages say "setup card" (catalogue, hint, help, GUI) |
| No "tries left" after a wrong code | `keymaker` sees the compute's confirmV fail first and disconnects, so the compute never gets an M4 to answer with `attempts_left` | docs corrected; the field stays for a configurator that sends a wrong M4 |
| Pi B used its public Bluetooth address | `Privacy` is off by default in bluetoothd; PROTOCOL §2.5 is a SHOULD | docs say how to turn it on (GUIDE §3); not tested on hardware yet |
| Bluetooth MIDI still on the air | the compute itself offered the MIDI service; `--noplugin=midi` was active (checked with `ps`), but stops only bluetoothd's MIDI client. WirePlumber 0.5 on desktop images has its own Bluetooth MIDI monitor and creates `bluez_midi.server` by default: the likely source, not yet confirmed on the Pi | warning and workaround in COMPUTE §4.2 (disable `monitor.bluez-midi`, untested on the Pi); prefer Raspberry Pi OS Lite |
| Session closed, then two connections failed with Authentication Failure | see below | documented |
| Switching Bluetooth off at "Connecting" did not roll back | the result is not there yet, so the compute cancels the join (`CancelWifi`): nothing to roll back | EVIDENCE E5 uses `--no-finish` |

**The reconnects, from the trace.** The last write of the first session was at
41.66 s; at 161.69 s, 120 s later, the compute ended the session: the idle timer
(§27.2), while `keymaker` waited at a prompt. It deleted its bond. At 169 s and
174 s the second Pi connected again and at once asked to encrypt with the old key
(`LE Long Term Key Request`); the compute no longer had it, so the controller
closed the link. At 190 s a new session paired from scratch and worked. `keymaker`
cannot have made the two failed connections: while it waits for a password it runs
no code, and the engine reconnects only after `finish` (§26). The likely maker is
the second Pi's bluetoothd, which still had the bond and reconnects by itself to
devices with some profiles (MIDI among them); its journal would confirm it.

---

## 33. Explaining it: likely questions

* **Why not just a QR code with the Wi-Fi password?** It would put the site's
  password on a label and in any photo of it; Keymaker never puts a reusable
  secret on the device, and the password only ever travels encrypted to the
  one genuine compute.
* **Why SPAKE2+ and not plain BLE pairing with a passkey?** A passkey derived
  from the label is broken by one recorded pairing, and Just Works has no
  authentication. SPAKE2+ gives mutual authentication from a short code with
  no offline test, and the protocol is secure even over an unencrypted link.
* **What does an attacker with a radio get?** Nothing usable: the handshake
  reveals nothing testable, records are AES-GCM with keys bound to the
  transcript, and one guess per connection with a persistent lockout.
* **What if someone steals a compute?** Its own identity and, on a
  WPA-Personal site, the Wi-Fi password; never other computes' secrets. The
  code needs a GPU-month of scrypt guessing. Production adds a TPM and
  encrypted storage; the site isolates the Teton network.
* **What if the CA key leaks?** Fake certificates still cannot produce
  confirmV without the compute's record, so no credentials leak; revocation is
  a denylist shipped with keymaker.
* **How does the compute know a technician is allowed?** Today: holding the
  setup card. Designed: technician certificates as a second factor.
* **Why commit only on `finish`?** So a compute never stays on a network the
  technician did not see succeed; the receipt and the compute's state agree.
* **How do you know the C++ is right?** An independent Python implementation
  produces the same bytes; RFC 9383 and RFC 7914 vectors; attack tests;
  fuzzing behind the encryption; sanitizers; static analysis.
* **How do you know a release is what you built?** Sigstore build provenance
  for every file, `SHA256SUMS`, SBOMs, SHA-pinned actions, a draft a person
  publishes.
* **Why a separate agent and not a library in the product?** Link security,
  the attempt counter and timeouts stay in one audited process; the product
  integrates through D-Bus, a state file and a systemd target.
* **What is still demo?** The public CA key, the shared demo identity, the
  Raspberry Pi platform without encrypted storage or signed boot, site
  profiles and technician certificates not built.

---

## 34. Alternatives, zero trust and brute force

The full version is `docs/DESIGN.md` §2 and `docs/SECURITY_MODEL.md` §15–§17.
This is the spoken version.

### 34.1 Why not the alternatives, in one line each

* **BLE alone:** a headless compute can only pair Just Works, so nothing stops
  a man in the middle or proves which device is there. BLE is only the pipe.
* **Matter:** the same building blocks (BLE, SPAKE2+, device certificate,
  fail-safe), but a whole smart-home stack with CSA certification and phone or
  hub commissioners. Keymaker borrows the setup window, commit on `finish` with
  rollback, and `get_result`. Matter's passcode is 8 digits (about 27 bits)
  with PBKDF2; Keymaker has 10 digits (about 33 bits) with scrypt.
* **SoftAP:** the laptop leaves its network, hospital Wi-Fi monitoring flags a
  rogue access point, nothing authenticates the device (an evil twin collects
  the password), and a recorded WPA2 handshake can be cracked offline.
* **DPP:** the right standard, but the Pi 5's driver support is a kernel patch
  under review, NetworkManager does not offer it, and legacy mode hands over a
  shared password anyway. No manufacturer check, no signed receipt.
* **Wi-Fi Aware:** Linux support is new and limited to a few drivers; it would
  still need a protocol like Keymaker's on top.

### 34.2 Likely follow-up questions

* **Is DPP not more secure?** In two ways: its key is 256-bit, so there is
  nothing to brute-force, and Connectors give each device its own network key.
  Keymaker is better at proving the device is a genuine Teton compute, at
  feedback and receipts, and at running on today's hardware. Connectors could
  be carried inside `set_wifi` if a site and the driver supported them.
* **Is Keymaker zero trust?** Partly. Per-device identity and authentication of
  every session: yes. A shared site password (R17), any card holder may
  provision (R2) and no remote attestation: not yet. Designed answers: 802.1X
  EAP-TLS (PROTOCOL §17) and technician certificates (PROTOCOL §16).
* **How can it be attacked?** Around the cryptography: the SD card (Wi-Fi
  password, device key, record), a setup card, the laptop, the factory, the
  platform. The SD card is the cheapest damaging one; the answer is a TPM,
  encrypted storage and an enclosure (R5, R19).
* **Can the code be brute-forced?** Over the air: one guess per connection, a
  lockout up to 1 hour, only during a setup window; at most about 8,760 guesses
  a year out of 10^10. From a stolen record: yes, about a GPU-month (R1).
* **How would you remove that?** Replace the code with a 128-bit secret on the
  card (nothing to guess), delete the record after `finish`, and seal it to a
  TPM. A short code as a fallback would bring the problem back, because it
  needs its own record. Deleting on flash is not a reliable erase, and `reset`
  keeps the record today, so deletion needs an authenticated reset first (R4).
* **What must be decided before the first batch?** The TPM and enclosure, the
  card secret, and shipping without the demo identity. Everything else can come
  as an update.
