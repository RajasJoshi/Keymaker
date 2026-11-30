# Teton BLE Provisioning Protocol — v1

Status: **v1, frozen for the demo.** Any change to bytes on the wire bumps the
version and regenerates `tests/vectors/`. (Before the first release, stage 2
replaced the ECDH + HMAC setup-code proof with SPAKE2+, §4 and §6, moved
the record IV into the record, §5, padded record plaintexts to 256-byte
blocks, §5, and made BLE link encryption mandatory, §2.5. Without changing
any bytes, it also specified the errors sent inside records, §7.5, and made
two configurator checks explicit: plaintext errors are refused once the
channel is open, §8, and certificates with an unrecognised critical
extension are rejected, §4.4. Stage 3 changed how a second configurator is
refused, §2.3: the device no longer sends it a `busy` error message, because
a notification would also reach the configurator in session. The Stage 3
hardware test showed that Linux refuses pairing from a configurator that asks
to bond when the compute is not bondable, so the compute is now bondable while
unprovisioned and deletes every bond itself, §2.5. After stage 3,
the setup code grew from 8 to 10 digits, §6 and §10, and the registration
record is derived with scrypt instead of PBKDF2, §4.1, so that a stolen record
is far more expensive to turn back into the code. Both change the record, the
shares and every value derived from them, but no message format. The Stage 3 hardware test also capped a chunk at 512
bytes, §2.4: at an ATT MTU above 516 a chunk used to be longer, which BlueZ
silently truncates. Chunks at an MTU up to 516 are unchanged. It also showed
that "Secure Connections only" and Just Works contradict each other: Secure
Connections Only mode admits only authenticated (MITM) pairing, so Linux drops
every Just Works link once the mode is really in effect. The compute now runs
Secure Connections in "on" mode; configurators must still use LE Secure
Connections, §2.5, and the threat table records what the compute cannot
enforce, §15. Stage 4 added a setup window, §2.1: an unprovisioned device
accepts setup for 15 minutes after boot, a reset or a local request, not
indefinitely. It also made the device commit only on `finish`, §7.4: a joined
network that no configurator confirms within a 5-minute fail-safe is rolled
back. A configurator that lost the link fetches the result again with the new
`get_result` request, §7.6, which may answer with the new in-record error
`no_result`, §7.5. On 2026-11-30, for the risk register
(`docs/SECURITY_MODEL.md` §11): the label split into a device label with only
the ID and a removable setup card with the code, §10 (R16), with no change to
any message. Technician certificates (§16, R2, R4) and 802.1X EAP-TLS (§17,
R17) are specified but not built.)

This document is the single source of truth. The C++23 core library
(`core/`, `keymaker_core`), shared by the compute agent and the command-line
configurator, implements it.
`tests/vectors/` pins every deterministic value.

Notation: `||` is concatenation, `u32be(x)` / `u64be(x)` are big-endian
integers, strings are ASCII/UTF-8 bytes without terminator, `b64()` is
standard Base64 (RFC 4648 §4) **with** padding.

---

## 1. Roles and goals

| Role | Who | Proves | With |
|---|---|---|---|
| **Device** | Teton compute (BLE + Wi-Fi) | it is a genuine Teton device **and** it knows this device's setup code | P-256 key + certificate chained to the Teton CA; SPAKE2+ registration record |
| **Configurator** | `keymaker` command-line tool | physical access to *this* device | 10-digit setup code printed on the device label (SPAKE2+) |

Properties:

* The BLE link is encrypted (LE Secure Connections, Just Works, §2.5), but nothing is
  trusted because of it: Just Works pairing proves nothing about who is at the
  other end. Authentication and end-to-end encryption come from this protocol,
  which stays secure even if the link layer is broken. No bonds are kept.
* Wi-Fi credentials are sent only to a device that passes **both** checks: a
  valid certificate for the ID on the label, and a SPAKE2+ confirmation that
  proves it holds the record for that label's code. A leaked CA key alone is
  not enough to receive credentials.
* The setup code cannot be guessed offline from anything on the air, by either
  side or a man in the middle: every connection is worth exactly one guess,
  and the device limits guesses with a counter persisted across reboots.
* The device stores only the SPAKE2+ record (w0, L), never the code.
* Wi-Fi credentials travel only inside AES-256-GCM records keyed from a fresh
  SPAKE2+ exchange (forward secrecy).
* The device returns a signed, session-bound result (a receipt).

---

## 2. BLE transport

### 2.1 Advertising and the setup window
* Only while the device is **unprovisioned** (factory-new or after `reset`)
  **and its setup window is open**.
* The setup window opens for **15 minutes** (configurable on the device, 1–60
  minutes) when an unprovisioned device boots, after a `reset`, and on an
  authorised local request (`keymaker-compute open-window` by root or the
  compute application's administrator; COMPUTE.md). It never opens over the
  radio, and never through a button or a power-cycle pattern: brief physical
  access must not reopen provisioning (R4, §15.1).
* While the window is closed the device does not advertise, and it
  disconnects any central that connects anyway. A session that is running
  when the window's time is up is not cut short: the window closes when that
  session ends (the session limits of §2.3 still apply).
* A pending result (§7.4) keeps the window open at least until its fail-safe
  ends, so the configurator can reconnect.
* The window limits *when* anyone can try the setup code; the lockout (§6)
  limits *how often*. Both apply.
* Advertisement data: Flags + complete list of 128-bit service UUIDs (the service below).
* Scan response: Complete Local Name `Teton-<ID>` where `<ID>` is 6 uppercase hex characters.

### 2.2 GATT
Service `6e5f0001-b2c4-4d1e-9a3f-7465746f6e01`

| Characteristic | UUID | Properties | Direction / content |
|---|---|---|---|
| RX | `6e5f0002-b2c4-4d1e-9a3f-7465746f6e01` | Write (with response) | configurator → device chunks |
| TX | `6e5f0003-b2c4-4d1e-9a3f-7465746f6e01` | Notify | device → configurator chunks |
| INFO | `6e5f0004-b2c4-4d1e-9a3f-7465746f6e01` | Read | plaintext JSON `{"device_id":"3F9A2C","state":"unprovisioned","v":1}`; `state` is `unprovisioned`, or `busy` when read by a central other than the one in session (§2.3) |

Every characteristic requires an encrypted link (§2.5). In BlueZ terms: RX has
`encrypt-write`, TX has `encrypt-notify` (which restricts writes to its CCCD, so
a client cannot subscribe before encryption), INFO has `encrypt-read`. An access
on an unencrypted link is refused by the ATT server with a security error, and
the configurator pairs first (§2.5).

### 2.3 Sessions
* One configurator at a time. While a session runs, the device does not
  advertise. A second central that connects anyway is refused without
  disturbing the session: its pairing request is rejected; if it is already
  paired, its writes to RX fail with an ATT error and a read of INFO returns
  `"state":"busy"`; the device then disconnects it. The device never notifies
  anything for it, because a TX notification would also reach the
  configurator in session. A configurator that is refused this way reports
  that the compute is being set up by someone else.
* Limits: handshake complete within **30 s**, idle timeout **120 s**, total session **10 min**.
* Configurators SHOULD request ATT MTU 517.

### 2.4 Chunking
Every message is split into chunks that each fit one ATT write/notification:

```
chunk = header(1 byte) || payload
header bit 6 (0x40) = START   first chunk of a message
header bit 7 (0x80) = FINAL   last chunk of a message
other bits                     must be 0
payload length            <= min(ATT_MTU - 3 - 1, 511)
```

* A chunk is at most **512 bytes**, the largest attribute value ATT allows
  (Bluetooth Core, Vol 3, Part F, §3.2.9), even when the ATT MTU (up to 517)
  would fit more. BlueZ cuts longer values to 512 bytes without an error; the
  Stage 3 hardware test lost 2 bytes of M2's certificate that way at MTU 517.

* A single-chunk message has header `0xC0`.
* A START chunk discards any partial message being reassembled.
* A continuation without a preceding START, a reserved bit set, an empty chunk,
  or a reassembled message larger than **8192 bytes** is a protocol error.

### 2.5 Link security (mandatory)

| Rule | Value | Why |
|---|---|---|
| Pairing | **LE Secure Connections**, Just Works. Configurators **must** pair with LE Secure Connections and never fall back to LE Legacy Pairing. The compute runs BlueZ `SecureConnections = on`, not `only`: Secure Connections Only mode (security mode 1 level 4) admits only *authenticated* pairing, which a headless compute cannot offer without a static or label-derived secret, and Linux disconnects every Just Works link in that mode (Stage 3 hardware test). So the compute cannot refuse a legacy pairing itself; §15 records what that costs | A recorded legacy pairing can be brute-forced offline. The configurator never offers it; this protocol protects everything regardless (§15) |
| Association model | **Just Works**. Compute IO capability `NoInputNoOutput`; the configurator registers its own BlueZ agent with `NoInputNoOutput`, so no pairing dialog appears | The compute has no display or keypad |
| Encryption key size | **16 bytes**; a shorter negotiated key is refused | Prevents key-size downgrade |
| Bonding | **No bond is kept.** A configurator's BlueZ asks to bond by default, and Linux refuses such a pairing outright when the peripheral is not bondable, so the compute is bondable while unprovisioned. It accepts pairing only from the configurator of the current session, and deletes that device and its keys when it disconnects; at startup it also deletes any bond left by a crash. The configurator removes the compute after the session. Every session pairs afresh, and re-pairing is never silently accepted (BlueZ `JustWorksRepairing = never`) | Nothing reusable is left behind on either side |
| Configurator address | Configurators SHOULD use resolvable private addresses (BlueZ `Privacy`) | A technician's laptop cannot be tracked between sites by a fixed address |

**Forbidden:** Passkey Entry with a static or label-derived passkey. A recorded
LE Secure Connections passkey pairing reveals the passkey, and the Bluetooth
Core specification says passkeys must not be reused. Deriving it from the setup
code would leak the setup code to anyone who recorded one install.

**What the link layer adds:** everything after pairing, including the handshake
messages, the device certificate and the message types, is encrypted against
passive listeners (AES-CCM with an ECDH-derived key).

**What it does not add:** authentication. Just Works cannot detect a man in the
middle. Device authenticity, setup-code proof and end-to-end encryption are §4
and §5, and they do not depend on the link layer.

How the compute enforces each rule on BlueZ is documented in `COMPUTE.md`. The
simulated link used in tests models chunking and MTU only, not link encryption.

---

## 3. Message encoding

* Each message is a UTF-8 JSON object with a string field `"t"` (type).
* Unknown fields MUST be ignored; unknown `"t"` values are protocol errors.
* **Transcripts hash the exact bytes received/sent.** Implementations never
  re-serialize JSON before hashing (key order and spacing differ between libraries).

---

## 4. Handshake (SPAKE2+ with device certificate)

The key exchange is **SPAKE2+** (RFC 9383), ciphersuite
**P256-SHA256-HKDF-HMAC-SHA256**: the configurator is the *Prover* (it knows
the code), the device is the *Verifier* (it stores only the registration
record). The device's certificate and signature are added on top, so the
configurator also knows it is talking to a genuine Teton compute.

```
M1  C→D  {"t":"hello","v":1,"share":b64(shareP, 65 bytes)}
M2  D→C  {"t":"hello","v":1,"device_id":"3F9A2C","share":b64(shareV, 65 bytes),"cert":b64(DER)}
M3  D→C  {"t":"device_auth","sig":b64(DER ECDSA signature),"confirm":b64(confirmV, 32 bytes)}
M4  C→D  {"t":"confirm","confirm":b64(confirmP, 32 bytes)}
M5  D→C  first encrypted record: {"t":"auth_ok"}
```

* Shares are P-256 points, SEC1 **uncompressed** (`0x04 || X || Y`, 65 bytes).
  Receivers MUST reject anything that is not a valid point, and the identity.
* `cert` is the device's X.509 certificate, DER.
* The device sends M2 and M3 back to back after receiving M1.

### 4.1 SPAKE2+ parameters

```
Context    = "TETON-PROV-v1|spake2plus"
idProver   = ""                                   (configurators are anonymous)
idVerifier = "Teton-" || device_id                 e.g. "Teton-3F9A2C"
M, N       = the RFC 9383 §4 points for P-256
```

Registration (factory, once per device), RFC 9383 §3.2 with scrypt as the
password hashing function:

```
salt      = SHA-256("TETON-PROV-v1|spake2plus-salt|" || device_id)
w0s||w1s  = scrypt(len(code)||code || len(idProver)||idProver || len(idVerifier)||idVerifier,
                   salt, N = 2^17, r = 8, p = 1, 80 bytes)              len() = u64 little-endian
w0 = w0s mod n,  w1 = w1s mod n                  (40 bytes each before reduction)
device stores (w0, L = w1·P); the configurator recomputes (w0, w1) from the label every session
```

scrypt is RFC 7914. These parameters need 128 MiB of memory and take about
0.3 s on a laptop. Only the factory (once per device) and the configurator
(once per session) run it; the compute stores (w0, L) and never does. So the
cost falls on the hardware that can afford it, and it is what someone who
copies a compute's record has to pay per guess (§14). RFC 9383 anticipates
this: it notes that the protocol can be combined with a salted password
hashing function to increase the cost of recovering the password from stolen
verifier data. scrypt is such a function, and memory-hard on top.

Why scrypt and not Argon2id: Argon2id is the stronger choice on paper, but
OpenSSL only has it from 3.2, and Ubuntu 24.04 ships OpenSSL 3.0. scrypt is in
OpenSSL 3.0 on every target. The parameters are fixed for label version
`TETON:1`: labels already printed cannot change, so stronger parameters (or
Argon2id) would come with a new label prefix, and a configurator would accept
both.

Online (RFC 9383 §3.3–3.4), x and y fresh random scalars in [1, n−1]:

```
shareP = x·P + w0·M            Prover:   Z = x·(shareV − w0·N),  V = w1·(shareV − w0·N)
shareV = y·P + w0·N            Verifier: Z = y·(shareP − w0·M),  V = y·L
both abort if Z or V is the identity

TT = len(Context)||Context || len(idProver)||idProver || len(idVerifier)||idVerifier
     || len(M)||M || len(N)||N || len(shareP)||shareP || len(shareV)||shareV
     || len(Z)||Z || len(V)||V || len(w0)||w0          (points uncompressed, w0 32 bytes big-endian)
K_main                  = SHA-256(TT)
K_confirmP || K_confirmV = HKDF-SHA256(salt = none, IKM = K_main, info = "ConfirmationKeys", 64)
K_shared                = HKDF-SHA256(salt = none, IKM = K_main, info = "SharedKey", 32)
confirmP = HMAC-SHA256(K_confirmP, shareV)       confirmV = HMAC-SHA256(K_confirmV, shareP)
```

### 4.2 Transcript hashes

```
TH(ctx, m1, …, mk) = SHA-256( "TETON-PROV-v1|" || ctx || u32be(len(m1)) || m1 || … || u32be(len(mk)) || mk )

TH2 = TH("device-auth", M1, M2)
TH  = TH("session",     M1, M2, M3, M4)
```

### 4.3 Device signature (M3)
`sig = ECDSA-P256-SHA256(device_private_key, TH2)`: the 32-byte TH2 is the
*message* passed to ECDSA with SHA-256 (it is hashed again by ECDSA).
Signatures are DER-encoded. Verifiers MUST accept both low-S and high-S values.

### 4.4 Configurator checks — in this order, before sending M4
1. `v == 1` in M2; `share` is a valid point.
2. Certificate signature verifies under the pinned Teton CA public key, and the
   current time is within its validity period.
3. Profile: extensions well-formed and no unrecognised extension marked
   critical (RFC 5280 §4.2); `basicConstraints` present with `CA:FALSE`;
   `keyUsage` contains `digitalSignature`; public key is P-256.
4. Subject `CN == "Teton-" || device_id` **and** `device_id` equals the ID read
   from the device label (QR or typed).
5. Certificate serial number is not on the configurator's denylist (empty in the demo).
6. `sig` verifies over TH2 with the certificate's public key.
7. `confirm` in M3 equals confirmV (constant-time). If not, the setup code is
   wrong for this device: report it to the technician.

Any failure → abort and disconnect **without** sending M4. Without M4 the
device never derives record keys, so nothing more can happen in that session.

### 4.5 Record keys

```
k_c2d || k_d2c = HKDF-SHA256(IKM = K_shared, salt = none,
                             info = "TETON-PROV-v1|keys|" || TH, L = 64)
k_c2d = configurator → device AES-256-GCM key,  k_d2c = device → configurator
```

---

## 5. Encrypted records

After M4 every message is wrapped:

```
{"t":"enc","n":<counter>,"iv":b64(12 bytes),"ct":b64(ciphertext || 16-byte tag)}

key = k_c2d (C→D) or k_d2c (D→C)
iv  = 96 bits from the sender's crypto-module DRBG, fresh for every record
AAD = "TETON-PROV-v1" || "|record|" || dir || u64be(n) || TH
      dir = "C2D\0" (43 32 44 00) or "D2C\0" (44 32 43 00)
pt  = pad(inner JSON message bytes)

pad(m) = u16be(len(m)) || m || 00 00 … 00
         with as many zero bytes as needed to make len(pt) the smallest
         multiple of 256 that is >= 2 + len(m)
```

* **Padding** hides the length of what is inside. A `set_wifi` with an SSID of
  up to 32 bytes and a WPA2 passphrase (up to 63 characters or 64 hex digits),
  or a WPA3 passphrase of up to 128 ASCII characters, fits in one 256-byte
  block, so all such records are the same size. Only unusual content moves a
  record to the next block (more than 71 characters that JSON must escape,
  such as `"` or `\`, control characters in the SSID, or a long non-ASCII WPA3
  passphrase), and that reveals only that it is longer. After
  authentication, a receiver requires `len(pt)` to be a non-zero multiple of
  256, `len(m) <= len(pt) - 2`, fewer than 256 padding bytes (the smallest
  multiple), and every padding byte to be zero; anything else ends the session. A sender refuses to build a record whose message would
  exceed 8192 bytes.

* The IV is a fresh random 96-bit value generated by OpenSSL (Keymaker
  supplies no IV when encrypting), never computed by the application, so no
  bookkeeping bug can repeat a key/IV pair. Receivers take the IV from the record.
* Counters start at **1** in each direction and increase by exactly 1.
  A receiver accepts only `n == last_received + 1`; anything else ends the session.
  The counter, direction and session (TH) are authenticated through the AAD.
* At most **1000 records per direction** per session (`kMaxRecordsPerKey`): far
  below the 2^32 random-IV invocations SP 800-38D allows per key. A sender that
  reaches it ends the session; a receiver rejects `n > 1000`.
* A record that fails authentication ends the session.

---

## 6. Setup code and lockout

The setup code is proven by SPAKE2+ (§4): confirmV in M3 proves the device holds
the record for the code; confirmP in M4 proves the configurator knows it.

```
C→D  M4 {"t":"confirm","confirm":…}
D→C  first record {"t":"auth_ok"}                                  correct code
  or plaintext {"t":"error","code":"auth_failed","attempts_left":N}  then the device disconnects
```

* `code` = the 10 ASCII digits, separators removed ("12345-67890" →
  "1234567890"). The factory draws it uniformly at random from a CSPRNG, so
  every code is one of 10^10 equally likely values.

Device rules:
* confirmV lets the peer test exactly one guess, so **every M1 the device
  answers is an attempt**. Before sending M3, increment the persisted failure
  counter and write it to disk (atomically); if the write fails, send nothing
  and close (fail closed). Reset to 0 only after a correct M4 (constant-time
  comparison). A peer that disconnects after M3 has still used its attempt.
* When the counter reaches **5**, the device locks for 30 s from that attempt;
  each further attempt doubles the lock, capped at 1 h. A correct M4 clears the
  lock. The lock survives reboots.
* While locked, the device answers M1 with plaintext
  `{"t":"error","code":"locked_out","retry_after":<seconds>}`.
* Before `auth_ok`, the device accepts only M1 and then M4; any encrypted record
  is a protocol error.

---

## 7. Requests (encrypted, after `auth_ok`)

### 7.1 Scan
```
C→D  {"t":"scan"}
D→C  {"t":"networks","networks":[{"ssid":"StMarys-Devices","signal":84,"security":"wpa2"}, …]}
```
`signal` is 0–100. `security` ∈ `wpa2`, `wpa3`, `wpa2/wpa3`, `open`, `enterprise`, `wep`.
Hidden networks and other `Teton-*` devices are omitted.

### 7.2 Set Wi-Fi
```
C→D  {"t":"set_wifi","ssid":"…","psk":"…","security":"wpa2","hidden":false,"country":"US"}
D→C  {"t":"status","state":"connecting"}             (zero or more progress messages)
D→C  {"t":"result","body":b64(result JSON),"sig":b64(DER ECDSA)}
```

| Field | Rule |
|---|---|
| `ssid` | 1–32 bytes UTF-8 |
| `security` | `wpa2` → NM `wpa-psk`; `wpa3` → NM `sae`; `wpa2/wpa3` → `sae` if the adapter supports SAE, else `wpa-psk`; `open` → no security. `enterprise`/`wep` → result `unsupported_security` (802.1X EAP-TLS is designed, §17). |
| `psk` | `wpa2`: 8–63 chars or exactly 64 hex digits. `wpa3`: 1–128 chars. `open`: must be empty. |
| `hidden` | optional, default `false`; when true the device probes for the SSID. |
| `country` | optional ISO 3166-1 alpha-2 regulatory domain, applied before connecting. |

A failed `set_wifi` may be repeated in the same session (e.g. after a wrong password).

### 7.3 Signed result
```
body (success) = {"ok":true,"device_id":"3F9A2C","ssid":"…","ip":"192.168.50.23","gateway":"192.168.50.1",
                  "gateway_reachable":true,"boot_id":"…","uptime_s":1234}
body (failure) = {"ok":false,"device_id":"3F9A2C","ssid":"…","reason":"wrong_password","boot_id":"…","uptime_s":1234}
reason ∈ wrong_password | network_not_found | no_ip | timeout | unsupported_security | device_error

sig = ECDSA-P256-SHA256(device_private_key, SHA-256("TETON-PROV-v1|result|" || TH || body_bytes))
```
`body_bytes` are the decoded bytes of `body`. The device has no trusted clock, so
it reports `boot_id` and `uptime_s`; the configurator adds its own timestamp when
exporting. Binding to `TH` makes a result unusable in any other session.

### 7.4 Finish, commit and rollback
```
C→D  {"t":"finish"}
D→C  {"t":"bye"}
```

The device **commits** (becomes `provisioned`) only when it receives `finish`
while the last result of the session was a success. A configurator sends
`finish` only after it has verified that signed success, so `finish` is its
acknowledgement. After `bye` the device removes its GATT service, stops
advertising and powers the Bluetooth adapter off. A `finish` without a
preceding success ends the session and changes nothing.

A success that has been sent but not acknowledged is **pending**:

* If the session ends without `finish` (link lost, timeout), the device keeps
  the new Wi-Fi connection, stays `unprovisioned` and starts a **5-minute
  fail-safe**. The setup window stays open at least that long (§2.1).
* A configurator that reconnects and completes the handshake again sends
  `get_result` (§7.6) and then `finish`: the device commits. It may instead
  send a new `set_wifi`, which replaces the pending connection.
* When the fail-safe expires, the device **rolls back**: it deletes the Wi-Fi
  connection it created, stays `unprovisioned`, and the pending result is
  dropped.
* A reboot during the fail-safe also rolls back: the device deletes the
  unconfirmed connection at startup.

The configurator treats a verified success without `bye` as **not yet
committed**. It reconnects within the fail-safe and sends `get_result` and
`finish`. If it cannot find the device advertising any more, the device most
likely committed and the `bye` was lost (a device with a pending result keeps
advertising); the configurator reports that, rather than plain success.

### 7.5 Errors inside records
```
D→C  {"t":"error","code":<code>,"msg":<text>}        "msg" is optional
```

| `code` | When | Session afterwards |
|---|---|---|
| `bad_request` | a request was understood but a field is invalid (for example a `set_wifi` passphrase outside §7.2's rules) | stays open; the configurator may send a corrected request |
| `protocol` | a record or request could not be processed (wrong counter, failed tag, bad padding, unknown request) | the device closes the session after sending it |
| `no_result` | `get_result` while the device holds no result (none since boot or `reset`) | stays open |

* `msg` is a short English description for logs, naming the field or rule
  that failed (`"psk: must be 8-63 characters"`). The sender MUST NOT put any
  value from the request in it. Configurators treat it as diagnostic text and
  choose what to tell the technician from `code`.
* A configurator closes the session on any code other than `bad_request`
  and `no_result`.
* Before `auth_ok` the device has no channel, so these codes are never sent
  in a record before it; errors at that stage are plaintext (§8).

### 7.6 Get result
```
C→D  {"t":"get_result"}
D→C  {"t":"result","body":b64(result JSON),"sig":b64(DER ECDSA)}
  or {"t":"error","code":"no_result"}
```
The device returns its last result since boot or `reset` (success or
failure): the same `body_bytes` as when it was first sent, signed again under
§7.3's rule with **this** session's `TH`, so the receipt is bound to the
session that fetched it. `body` keeps its original `uptime_s`. It is how a
configurator that lost the link learns the outcome of its `set_wifi` before
acknowledging it with `finish` (§7.4).

---

## 8. Plaintext errors (before keys exist)

`{"t":"error","code":<code>, …}` with `code` ∈ `version`, `locked_out`
(+`retry_after`), `auth_failed` (+`attempts_left`), `protocol`. After keys
exist, errors are sent inside records (§7.5).

A configurator accepts a plaintext error only until it has received
`auth_ok`: before M2 (`version`, `locked_out`, `protocol`) and while
waiting for `auth_ok` (`auth_failed`, because the device has no keys when M4
is wrong). After `auth_ok`, a plaintext error is a protocol violation: anyone
on the radio path could have injected it, so the configurator ends the
session without reporting the error.

---

## 9. Device states

| State | BLE | Wi-Fi |
|---|---|---|
| `unprovisioned` | advertising while the setup window is open (§2.1) | not configured, or a pending connection during the fail-safe (§7.4) |
| `provisioned` | **off** | connected / auto-reconnecting |
| `offline` | **off** | lost for longer than the retry window (default 24 h); stays offline |

`keymaker-compute reset` → `unprovisioned`: deletes the Wi-Fi profile and the
provisioning state, keeps the device identity (key, certificate, SPAKE2+ record),
and opens the setup window.

---

## 10. Device label and setup card

Two printed items per compute (R16, owner's decision 2026-11-30):

```
device label (stays on the compute):   TETON:1;ID=3F9A2C;              and "Teton-3F9A2C"
setup card (removable, taken away):    TETON:1;ID=3F9A2C;CODE=1234567890;  and "12345-67890"
```

* The **device label** carries only the ID, so anyone in the room can read it
  without learning anything that provisions the compute.
* The **setup card** (or the packaging) carries the code. It travels with the
  compute to the site; the installer scans it and takes it away. Keymaker
  keeps no copy of the code anywhere (R11: the factory prints it once and
  deletes it), so a lost card means re-personalising the compute.
* For people, the code is printed as two groups of five, `12345-67890`, and it
  is accepted with or without the dash or a space. The configurator accepts the
  whole card string in its input field (typed, pasted, or entered by a USB 2D
  barcode scanner, which behaves like a keyboard), or the ID and code typed
  separately. Given the device label's ID-only string, it answers that the
  setup card is needed.
* The device holds only the SPAKE2+ record derived from the code.

---

## 11. Site profile

IT prepares a site profile once; technicians import it into the configurator as
a file. The passphrase is given out separately. The envelope is plain text, so a
future mobile configurator could carry the same envelope in a QR code.

```
profile JSON = {"v":1,"name":"St Marys Wing 4","ssid":"…","security":"wpa2","psk":"…",
                "hidden":false,"country":"US"}

envelope text = "TETONPROFILE1:" || b64( salt(16) || iv(12) || ciphertext || tag(16) )
key  = PBKDF2-HMAC-SHA256(passphrase UTF-8, salt, 600000 iterations, 32 bytes)
AES-256-GCM(key, iv, plaintext = profile JSON, AAD = "TETON-PROFILE-v1")
```

* PBKDF2 parameters meet SP 800-132's lower bounds (salt 128 bits, ≥ 1000
  iterations, 256-bit key), and OpenSSL's checks for them are switched on.
* Passphrases shorter than **12 characters** are refused when a profile is created.
* The IV is generated by OpenSSL, as for records (§5).

File extension: `.tetonprofile` (contains the envelope text).

---

## 12. Constants

| Name | Value |
|---|---|
| Protocol label | `TETON-PROV-v1` |
| SPAKE2+ context | `TETON-PROV-v1\|spake2plus` |
| Setup code | 10 decimal digits |
| SPAKE2+ scrypt cost | N = 2^17, r = 8, p = 1 (128 MiB) |
| SPAKE2+ share / confirmation | 65 / 32 bytes |
| Max message | 8192 bytes |
| Record IV | 12 bytes, random from OpenSSL |
| Record padding block | 256 bytes |
| BLE link | LE Secure Connections (compute `SecureConnections = on`), Just Works, 16-byte key, no bonding |
| Max records per direction per session | 1000 |
| Min site-profile passphrase | 12 characters |
| Attempts (answered M1s) before lock | 5 |
| Lock duration | 30 s doubling, max 3600 s |
| Handshake / idle / session timeout | 30 s / 120 s / 600 s |
| Wi-Fi retry window before `offline` | 24 h (configurable) |
| Setup window | 15 min (configurable, 1–60 min); opened by boot, `reset` or a local request |
| Commit fail-safe (pending result) | 5 min, then rollback |

---

## 13. Cryptographic algorithms

| Use | Algorithm | Reference |
|---|---|---|
| Key exchange + setup-code authentication | SPAKE2+ P256-SHA256-HKDF-HMAC-SHA256 | RFC 9383 |
| SPAKE2+ registration (w0, w1) | scrypt, N = 2^17, r = 8, p = 1, per-device salt | RFC 9383 §3.2, RFC 7914 |
| Device authentication, signed results | ECDSA P-256 with SHA-256 | FIPS 186-5 |
| Record keys | HKDF-SHA256 | RFC 5869 |
| Records, site profiles | AES-256-GCM, 96-bit random IV from OpenSSL, 128-bit tag | SP 800-38D |
| Transcript hashes | SHA-256 | FIPS 180-4 |
| BLE link encryption | LE Secure Connections (P-256 ECDH), AES-CCM | Bluetooth Core Specification, Vol 3 Part H |
| Site-profile key | PBKDF2-HMAC-SHA256, 600 000 iterations | RFC 8018 |

SPAKE2+ is not a NIST-approved key-establishment scheme, so the protocol is not
designed for FIPS 140-3 environments.

---

## 14. Security notes (demo scope)

* The demo CA private key is in this repository on purpose; demo trust is public.
  Even so, a fake compute with a self-made certificate gets no Wi-Fi credentials:
  it cannot produce confirmV without the device's SPAKE2+ record.
* Device keys and the SPAKE2+ record are software files under `/var/lib/keymaker/`
  (mode 0600). Production would use a TPM or secure element. What each stored
  item gives an attacker with physical access, and how production protects it:
  COMPUTE.md §7.1.
* Someone who extracts a device's record (w0, L) can impersonate that device's
  half of SPAKE2+, and can try to recover its setup code by testing guesses
  against w0 offline. Each guess costs one scrypt run (128 MiB, §4.1), and
  there are 10^10 codes. A rough estimate, generous to the attacker: one
  high-end GPU manages a few thousand guesses a second at best, because each
  guess writes and reads 256 MiB of memory, so it needs about a month for the
  whole code space (two weeks on average). With the earlier 8 digits and
  100 000 PBKDF2 iterations it was under an hour. The per-device salt means
  the work is per device: nothing can be precomputed for many devices at once.
  This raises the cost a great deal but does not make the record harmless, so
  it stays a secret file (0600, `keymaker` user), and production would keep it
  in a TPM or secure element.
* Residual risk: anyone holding a setup card can point that device at a network
  of their choice. The code is on the removable card, not on the installed
  device (§10, R16); technician certificates as a second factor are designed
  in §16, not built (R2).

---

## 15. Threats

| Threat | BLE link layer (§2.5) | This protocol (§4–§7) | Result |
|---|---|---|---|
| Passive eavesdropping | Protected when the configurator uses LE Secure Connections, as it must | Protected independently: SPAKE2+ keys, AES-256-GCM records, forward secrecy | Covered twice. A recording reveals nothing about the code or the credentials, even if the code leaks later |
| A central that pairs with LE Legacy Pairing | Not refused by the compute (Secure Connections Only mode would also refuse Just Works, §2.5): such a link can be decrypted from a recording | Unaffected: the link only ever carries SPAKE2+ messages and AES-256-GCM records | Accepted: the link layer is defence in depth. Our configurator never uses legacy pairing; a legacy link loses only that extra layer, never the credentials |
| Offline guessing of the setup code from a recording | — | Impossible: nothing on the air lets a guess be tested | Covered |
| Online guessing of the setup code | — | One guess per connection; persistent lockout (§6); guesses only while the setup window is open (§2.1) | At most about 8 760 guesses a year at the lock cap even with the window held open by repeated power cycles, out of 10^10; in practice a few per window |
| Unattended unprovisioned compute | — | Not reachable outside its 15-minute setup window (§2.1); the window never opens over the radio | Exposure limited to the minutes after boot, `reset` or a local request |
| Link lost after the compute joined Wi-Fi | — | Commit only on `finish`; a pending connection is rolled back after the 5-minute fail-safe; `get_result` lets the configurator confirm it (§7.4, §7.6) | The compute never stays on a network that no technician confirmed |
| Man in the middle | Not protected (Just Works) | Protected: certificate, signature over TH2, SPAKE2+ confirmations, transcript-bound keys, authenticated counters | Covered. A MITM can relay and cut the connection, nothing else |
| Fake compute | — | Fails the certificate check, or cannot produce confirmV | Never receives credentials |
| Stolen SPAKE2+ record (offline guessing) | — | One scrypt run (128 MiB) per guess, per-device salt, 10^10 codes (§4.1, §14) | Slowed, not prevented: roughly a GPU-month per device. The record stays a protected secret |
| Replay, reorder, reflection, injection of records | — | Counters, direction tags and TH in the AAD; GCM tags | Rejected; session ends |
| Injected plaintext error after authentication (a fake `locked_out`, say) | Protected against passive attackers only | Configurator refuses plaintext errors after `auth_ok` (§8) | Session ends; nothing misleading reaches the technician |
| Message length analysis | Not protected | Record padding (§5) | Credential lengths hidden within 256-byte blocks |
| Tracking | Configurator uses private addresses (§2.5) | — | Computes only advertise while unprovisioned and their ID is public anyway |
| Denial of service | Not protected (jamming, disconnects) | Lockout can be triggered by anyone in range; an attacker can also occupy the setup window | Accepted: at most a 1-hour delay per lock, the technician sees `locked_out` with `retry_after`; a closed window is reopened by power-cycling or the local request |
| Metadata | Advertising is public | — | Visible: that a session happened, when, and the compute's ID |
| Stolen site-profile file (§11) | — | PBKDF2 with 600 000 iterations per passphrase guess, passphrases of at least 12 characters, AES-256-GCM | Slowed, not prevented: a weak passphrase can be guessed offline. The passphrase travels separately from the file |
| Forged or edited receipt | — | The result body is signed by the device key over the session's TH (§7.3); `verify-receipts` checks it with only the CA certificate | A changed body, signature, TH or certificate is detected; a copied receipt is a duplicate of the same signed result and counted once. The configurator's `received_at` is not signed (the compute has no trusted clock and the configurator no key): editing it can only change the time at which the certificate's validity is checked |
| Photographed label (R16) | — | The label on the compute carries only the ID; the code is on a removable setup card (§10) | Covered: a photo of an installed compute provisions nothing. Whoever holds the card can provision (R2; technician certificates designed, §16) |
| Physical access to the compute's storage | — | — | **Open in the demo**: the SD card holds the device key (unless it is in a TPM or token, `device.key.uri`), the SPAKE2+ record and, on WPA-Personal sites, the Wi-Fi password (COMPUTE.md §7.1). `keymaker-compute-audit` reports what is exposed (§7.2); production: TPM key, encrypted storage, signed boot |
| Shared site Wi-Fi password (R17) | — | Delivered to one compute at a time, encrypted | **Contained, not removed**: every compute on a WPA-Personal network holds the same password, so one compute's password opens that network; it must be an isolated SSID or VLAN (COMPUTE.md §5.6). 802.1X EAP-TLS with per-compute certificates is designed (§17) |

### 15.1 Security model and risk register

`docs/SECURITY_MODEL.md` is the full security model: assets, assumptions,
adversaries, goals with the tests that prove them, invariants, secret life
cycles, and the residual risk register (section 11). The table above
summarises its section 6. The risks for computes in care rooms (owner's threat
model, 2026-11-30) are registered there, with what was done on 2026-11-30:
R16 the setup code moved to a removable card (§10, built), R17 site network
requirements (COMPUTE.md §5.6) with 802.1X EAP-TLS designed (§17), R18 keys
generated on the compute (built), R11 codes never kept
(decided), R2 and R4 technician certificates and reset (designed, §16), R19
exposed local interfaces (an audit tool built; the platform measures are
production work).

---

## 16. Technician certificates (designed, not built: R2, R4)

Owner's decision 2026-11-30: specified here, not implemented in v1. In v1 the
setup code is the only authorisation (R2). This design adds a second factor
and lets an offline compute be reopened without a button or console (R4).

* **Credentials.** Each technician holds a P-256 key (on the laptop, ideally in
  a token) and a short-lived certificate (days) from an operator **technician
  CA**, separate from the device CA, with `extendedKeyUsage` for a Keymaker
  technician OID and the technician's ID in the subject. Computes pin the
  technician CA at personalisation.
* **Proof in the session.** After `auth_ok` the configurator sends, inside a
  record, `{"t":"technician","cert":b64(DER),"sig":b64(ECDSA over
  SHA-256("TETON-PROV-v1|technician|" || TH))}`. The signature binds the
  certificate to this session's transcript, so it cannot be replayed. The
  compute refuses `set_wifi` until it has verified the chain, the validity
  window and the signature, and answers a missing or invalid certificate with
  the in-record error `technician_required`.
* **Receipts.** The signed result body gains `technician` (certificate serial
  and ID), so a receipt shows who provisioned the compute.
* **Clock.** The compute has no trusted clock (AS7): it accepts a certificate
  whose `notBefore` is not later than its last known good time plus the
  certificate's lifetime, and records the newest `notBefore` it has seen, so
  time only moves forward. Short lifetimes stand in for revocation; a
  revocation list can travel in the same message.
* **Reset (R4).** A provisioned or offline compute keeps Bluetooth off. It
  reopens the setup window only on an authenticated request: through the
  operator's fleet management over the site network, or when its Wi-Fi has
  been down longer than the retry window, in which case it advertises and
  accepts **only** sessions that present a technician certificate, keeping
  its current network until a new one is confirmed (§7.4). Never a button or
  a power-cycle pattern.
* **Wire impact.** One new message, one new error, one new field in the
  result body; the handshake and records are unchanged. A version bump to
  `TETON-PROV-v2` if done after v1.0.0.

---

## 17. 802.1X EAP-TLS (designed, not built: R17)

Owner's decision 2026-11-30: specified here, not implemented in v1. In v1
every compute on a site's WPA-Personal network holds the same password (R17);
the deployment requirements in `docs/COMPUTE.md` §5.6 contain what it opens.
This design removes the shared secret.

* **Idea.** The compute authenticates to the site's RADIUS server with its
  **own identity**: the device certificate and key the configurator verifies in
  the handshake (§4.4). The factory already issues the certificate with
  `extendedKeyUsage = clientAuth`. The RADIUS server trusts the Teton CA and
  allows the device IDs it expects, so no Wi-Fi secret is shared and none
  crosses the air; a compromised compute yields only its own identity, which
  the site can block.
* **Message.** `set_wifi` with `"security":"enterprise"`, an empty `psk`, and
  `"eap":{"method":"tls","ca_cert":PEM,"domain":"radius.example.org","identity":"Teton-3F9A2C"}`:
  `ca_cert` is the CA that signed the RADIUS server's certificate (PEM, at most
  4096 bytes, certificates only); `domain` is the server's name, checked
  against its certificate (NetworkManager `domain-suffix-match`); `identity` is
  optional and defaults to the device name. Nothing in it is secret.
* **Compute.** NetworkManager `wpa-eap` with EAP `tls`; client certificate and
  key by path from `/var/lib/keymaker/identity/` (or a `pkcs11:` URI for a key
  in a token, R5); the CA handed over as a blob. A compute whose key
  NetworkManager cannot use answers `unsupported_security`.
* **Result.** A new failure reason `certificate_rejected`: the RADIUS server
  refused the compute's certificate, or the compute did not trust the server.
  It is final for the technician (no password to correct).
* **Configurator.** `--eap-ca FILE`, `--eap-domain NAME`, `--eap-identity NAME`
  (and two GUI fields); no password prompt for such a network.
* **Wire impact.** An optional object in `set_wifi` and one result reason;
  personal-network messages unchanged. A version bump to `TETON-PROV-v2` if
  done after v1.0.0.
* **Testing it needs.** A FreeRADIUS server (EAP-TLS, trusting the Teton CA)
  behind hostapd or an enterprise access point.

