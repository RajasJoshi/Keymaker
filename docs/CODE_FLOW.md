# Keymaker code flow

How the code is organised and how data moves through it. Diagrams are
[Mermaid](https://mermaid.js.org/) and render directly on GitHub.

Status legend: solid boxes exist today (stages 1–3); dashed boxes are planned
(stage in brackets). The code is C++23, built with Clang 19+.

* [1. Libraries and source files](#1-libraries-and-source-files)
* [2. The sans-IO pattern: how bytes flow](#2-the-sans-io-pattern-how-bytes-flow)
* [3. One provisioning session, end to end](#3-one-provisioning-session-end-to-end)
* [4. Device-certificate checks](#4-device-certificate-checks)
* [5. Key schedule](#5-key-schedule)
* [6. Encrypted records](#6-encrypted-records)
* [7. Compute session state machine](#7-compute-session-state-machine)
* [8. Setup-code check and lockout](#8-setup-code-check-and-lockout)
* [9. Configurator session state machine](#9-configurator-session-state-machine)
* [10. Chunking and reassembly](#10-chunking-and-reassembly)
* [11. Site profiles](#11-site-profiles)
* [12. Tests and CI](#12-tests-and-ci)
* [13. Safety tooling](#13-safety-tooling)
* [14. Fuzzing](#14-fuzzing)
* [15. Memory safety rules in the code](#15-memory-safety-rules-in-the-code)
* [16. Compute agent (stage 3)](#16-compute-agent-stage-3)

---

## 1. Libraries and source files

```mermaid
flowchart TB
    subgraph bins["Executables"]
        GW["keymaker-compute<br/>compute/glib/: BlueZ, NetworkManager,<br/>status service (GDBus, libnm)"]
        CFG["keymaker<br/>command-line configurator<br/>(stages 4-5)"]
        FAC["keymaker-factory<br/>(stages 4-5)"]
    end

    subgraph gw["compute/ : keymaker_compute (no GLib, no radio)"]
        AG["agent.cpp<br/>Agent: lifecycle, one session,<br/>timers, Wi-Fi bookkeeping"]
        GF["files.cpp<br/>attempt counter, state, identity<br/>(atomic writes, fail closed)"]
    end

    subgraph link["link/ : keymaker_link"]
        TRAITS["link.hpp / link.cpp<br/>CentralLink / PeripheralLink<br/>central_send/recv, peripheral_send/recv"]
        SIM["sim.hpp / sim.cpp<br/>simulated BLE over loopback TCP"]
        CAP["capture.hpp / capture.cpp<br/>air capture (evidence)"]
    end

    subgraph core["core/ : keymaker_core (no I/O at all)"]
        DEV["device.cpp<br/>DeviceSession"]
        CONF["configurator.cpp<br/>ConfiguratorSession"]
        CRY["crypto.cpp<br/>TH, HKDF, HMAC,<br/>ECDSA, SecureChannel"]
        SPK["spake2plus.cpp<br/>SPAKE2+ RFC 9383 on P-256"]
        CERT["cert.cpp<br/>TrustAnchor, verify_device_cert"]
        MSG["msg.cpp + json.cpp<br/>wire messages, strict JSON"]
        CHK["chunk.cpp<br/>split / Reassembler"]
        WIFI["wifi.cpp<br/>credentials, results"]
        LBL["label.cpp<br/>Label, SetupCode"]
        PRF["profile.cpp<br/>encrypted site profiles"]
        BYT["bytes.hpp, error.hpp<br/>Secret, SecureBytes, Result"]
        OSSL["ossl.hpp<br/>RAII for every OpenSSL object,<br/>explicit algorithm fetches"]
        AEAD["aead.cpp<br/>AES-256-GCM, module-generated IV"]
    end

    GW --> AG
    GW --> GF
    AG --> DEV
    AG --> CHK
    CFG -.-> CONF
    CFG -.-> TRAITS
    CFG -.-> PRF
    FAC -.-> PRF
    FAC -.-> LBL

    TRAITS --> CHK
    SIM --> TRAITS
    SIM --> CAP

    DEV --> CRY
    DEV --> SPK
    DEV --> MSG
    DEV --> WIFI
    DEV --> LBL
    CONF --> CRY
    CONF --> SPK
    CONF --> CERT
    CONF --> MSG
    CONF --> WIFI
    CONF --> LBL
    CERT --> CRY
    PRF --> CRY
    PRF --> WIFI
    CRY --> AEAD
    PRF --> AEAD
    AEAD --> OSSL
    SPK --> CRY
    SPK --> OSSL
    CRY --> OSSL
    CERT --> OSSL

    classDef planned stroke-dasharray: 5 5
    class CFG,FAC planned
```

`keymaker_core` holds every security decision and never touches a radio,
file, socket or clock: callers pass bytes, the current time and an
`AttemptStore` in. Everything else is a thin layer around it.

Every fallible function returns `keymaker::Result<T>` (`std::expected<T, Error>`);
nothing in the core throws for bad input. The process aborts only if OpenSSL
itself fails on input that cannot be invalid (out of memory, broken library).

## 2. The sans-IO pattern: how bytes flow

The protocol core is a pure state machine: bytes in, bytes and events out.
The same core runs over real BLE (BlueZ, stage 3) and over the simulator.

```mermaid
flowchart LR
    subgraph C["Configurator process"]
        CS["ConfiguratorSession<br/>(keymaker_core)"]
        CL["CentralLink<br/>BLE central or sim"]
        CR["Reassembler"]
    end

    subgraph AIR["Radio (untrusted)"]
        RX["RX characteristic<br/>write with response"]
        TX["TX characteristic<br/>notify"]
    end

    subgraph D["Compute process"]
        PL["PeripheralLink<br/>BlueZ GATT or sim"]
        DR["Reassembler"]
        DS["DeviceSession<br/>(keymaker_core)"]
        APP["Compute agent<br/>Wi-Fi, state, store (stage 3)"]
    end

    CS -- "message bytes" --> CL
    CL -- "chunk::split" --> RX
    RX --> PL
    PL --> DR
    DR -- "whole message" --> DS
    DS -- "RequestEvent" --> APP
    APP -- "reply_* bytes" --> DS
    DS -- "SendEvent" --> PL
    PL -- "chunk::split" --> TX
    TX --> CL
    CL --> CR
    CR -- "whole message" --> CS

    classDef planned stroke-dasharray: 5 5
    class APP planned
```

| Call | Returns |
|---|---|
| `ConfiguratorSession::start(anchor, label, now)` | session + M1 bytes |
| `ConfiguratorSession::handle(bytes)` | `Result<ConfigEvent>`: a `std::variant` of `Pending`, `SendBytes`, `Authenticated`, `NetworksEvent`, `StatusEvent`, `ResultEvent`, `ByeEvent`, `DeviceErrorEvent`; an error aborts the session |
| `ConfiguratorSession::request_scan / request_set_wifi / request_finish` | encrypted record bytes (only after `Authenticated`) |
| `DeviceSession::handle(bytes, store, now)` | `std::vector<DeviceEvent>`: `SendEvent{bytes}`, `RequestEvent{ScanRequest / SetWifiRequest / FinishRequest}`, `CloseEvent{reason}` |
| `DeviceSession::reply_networks / reply_status / reply_result / reply_bye / reply_error` | encrypted record bytes |

The caller owns the I/O loop. Sessions are values with a `std::variant` of
states inside, so an impossible state (for example, keys before the handshake)
cannot be represented.

## 3. One provisioning session, end to end

```mermaid
sequenceDiagram
    autonumber
    participant T as Technician
    participant C as ConfiguratorSession
    participant D as DeviceSession
    participant G as Compute agent (stage 3)
    participant N as Wi-Fi network

    T->>C: label (ID 3F9A2C + setup code)
    Note over C: start(): w0, w1 = scrypt(code, ID)<br/>Prover: random x, shareP = xP + w0M
    C->>D: M1 hello {v, shareP}
    Note over D: on_hello(): version, lockout,<br/>respond(): random y, shareV = yP + w0N,<br/>Z, V, keys from its record (w0, L)
    Note over D: failures + 1 saved BEFORE M3
    D->>C: M2 hello {device_id, shareV, cert}
    Note over D: sig = ECDSA(device key, TH2)
    D->>C: M3 device_auth {sig, confirmV}
    Note over C: verify_device_cert(): CA, validity,<br/>profile, CN = Teton-ID, label ID, denylist
    Note over C: Prover.finish(shareV): Z, V, keys
    Note over C: verify sig over TH2, then<br/>confirmV matches? (else WrongCode)
    C->>D: M4 confirm {confirmP}
    Note over D: on_confirm(): confirmP matches?<br/>failures = 0
    Note over C,D: both: TH = TH(session, M1..M4)<br/>record keys = HKDF(K_shared, TH)
    D->>C: enc auth_ok
    C->>D: enc scan
    D->>G: RequestEvent ScanRequest
    G->>D: reply_networks(list)
    D->>C: enc networks
    T->>C: pick network, type password
    C->>D: enc set_wifi {ssid, psk, security, hidden, country}
    D->>G: RequestEvent SetWifiRequest(credentials)
    G->>D: reply_status(connecting)
    D->>C: enc status connecting
    G->>N: join (WPA2 / WPA3), DHCP, ping compute
    N-->>G: IP address
    G->>D: reply_result(body)
    Note over D: sig = ECDSA(device key,<br/>SHA-256(label, result, TH, body))
    D->>C: enc result {body, sig}
    Note over C: verify signature, keep SignedResult as receipt
    C->>D: enc finish
    D->>C: enc bye
    Note over G: provisioned, BLE off (stage 3)
```

The configurator sends M4, and so lets any keys exist, only after three
independent checks: the certificate, the M3 signature, and confirmV, which
only a device holding the SPAKE2+ record for this label's code can produce.

## 4. Device-certificate checks

`cert::verify_device_cert`, called by the configurator on M2. Revoked serials are
added with `TrustAnchor::revoke()` (case and leading zeros are normalised).

```mermaid
flowchart TD
    A["M2 received: device_id + cert (DER)"] --> B{"Parses as X.509?"}
    B -- no --> X1["reject: not a certificate"]
    B -- yes --> C{"Signed ECDSA-SHA256<br/>by the pinned Teton CA?"}
    C -- no --> X2["reject: not issued by the trusted Teton CA"]
    C -- yes --> D{"now inside<br/>notBefore .. notAfter?"}
    D -- no --> X3["reject: expired / not valid yet"]
    D -- yes --> D2{"extensions well-formed,<br/>no unknown critical one?"}
    D2 -- no --> X10["reject: malformed or<br/>unrecognised critical extension"]
    D2 -- yes --> E{"basicConstraints present<br/>and CA:FALSE?"}
    E -- no --> X4["reject: no basicConstraints / CA certificate"]
    E -- yes --> F{"keyUsage has<br/>digitalSignature?"}
    F -- no --> X5["reject: no digital signatures"]
    F -- yes --> G{"public key is P-256?"}
    G -- no --> X6["reject: wrong key type"]
    G -- yes --> H{"CN == Teton- + device_id?"}
    H -- no --> X7["reject: not issued to this device"]
    H -- yes --> I{"device_id == ID on the label?"}
    I -- no --> X8["reject: WrongDevice"]
    I -- yes --> J{"serial on denylist?"}
    J -- yes --> X9["reject: revoked"]
    J -- no --> OK["VerifiedDevice<br/>(key used to check M3 and results)"]
```

OpenSSL's chain check alone would accept a genuine certificate for another
device or one wrongly marked as a CA; the profile and identity steps stop them.
Keymaker does not use OpenSSL's chain verification (it checks the signature
against the pinned key directly), so it also rejects unknown critical
extensions itself.

## 5. Key schedule

`spake2plus.cpp` (RFC 9383) and `crypto.cpp`.

```mermaid
flowchart TD
    CODE["10-digit setup code + device ID"] --> PB["scrypt N=2^17 r=8 p=1 (128 MiB),<br/>salt = SHA-256(label, spake2plus-salt, ID)"]
    PB --> W["w0, w1 (configurator, every session)"]
    W --> REC["factory: record = w0, L = w1 P<br/>(the compute stores only this)"]

    W --> XS["shareP = x P + w0 M"]
    REC --> YS["shareV = y P + w0 N"]
    XS --> ZV["Z, V (same on both sides)"]
    YS --> ZV
    ZV --> TT["TT = context, ids, M, N, shareP, shareV, Z, V, w0<br/>K_main = SHA-256(TT)"]
    TT --> CK["HKDF: K_confirmP, K_confirmV"]
    CK --> CF["confirmP = HMAC(K_confirmP, shareV)<br/>confirmV = HMAC(K_confirmV, shareP)"]
    TT --> KS["HKDF: K_shared"]

    MSG["M1, M2, M3, M4 bytes"] --> TH["TH = SHA-256(label, session, M1..M4)"]
    KS --> HK["HKDF-SHA256(K_shared, info = label, keys, TH)"]
    TH --> HK
    HK --> K1["k_c2d: configurator to device"]
    HK --> K2["k_d2c: device to configurator"]
```

x and y are fresh for every session, so recorded sessions stay unreadable
even if the record or the device key leaks later (forward secrecy). Every
scalar multiplication is a single-scalar `EC_POINT_mul`, OpenSSL's constant-time
path; secret scalars live in `BN_secure` memory.

## 6. Encrypted records

`SecureChannel::seal` / `open`, one channel per side per session. The AES-GCM
work is in `aead.cpp`, shared with site profiles.

```mermaid
flowchart TD
    subgraph seal["seal(inner JSON)"]
        S0{"sent < 1000?"} -- no --> SX["error: record limit,<br/>session ends"]
        S0 -- yes --> S1["sent = sent + 1"]
        S1 --> SP["pad_record: u16be(len), message, zeros<br/>to a multiple of 256 bytes"]
        SP --> S2["AAD = label, record, direction tag,<br/>u64be(sent), TH"]
        S2 --> S3["aead::seal: AES-256-GCM, key only.<br/>OpenSSL makes a random 96-bit IV"]
        S3 --> S4["{t: enc, n: sent, iv: base64, ct: base64}"]
        S4 --> S5{"record <= 8192 bytes?"}
        S5 -- no --> SY["sent = sent - 1,<br/>error: message too large"]
    end

    subgraph open["open(record)"]
        O1{"n == received + 1<br/>and n <= 1000?"} -- no --> OX1["error: out of sequence<br/>(replay, reorder, over limit)"]
        O1 -- yes --> O2["AAD from n + peer direction tag + TH,<br/>IV from the record"]
        O2 --> O3{"AES-GCM tag valid?"}
        O3 -- no --> OX2["error: failed authentication<br/>(tamper, reflection, other session)"]
        O3 -- yes --> OP{"unpad_record: whole blocks,<br/>length in range, zero padding,<br/>under one block of it?"}
        OP -- no --> OX3["error: bad padding<br/>(only an authenticated peer can cause this)"]
        OP -- yes --> O4["received = n, return the message<br/>(SecureBytes, wiped on release)"]
    end
```

## 7. Compute session state machine

`DeviceSession` (one per BLE connection).

```mermaid
stateDiagram-v2
    [*] --> AwaitHello
    AwaitHello --> AwaitConfirm : valid M1, not locked, attempt saved, send M2 + M3
    AwaitHello --> Closed : locked out, send locked_out
    AwaitHello --> Closed : bad version, invalid share or save failed, send error
    AwaitConfirm --> Ready : correct confirmP, send auth_ok
    AwaitConfirm --> Closed : wrong confirmP, send auth_failed
    AwaitConfirm --> Closed : anything other than M4
    Ready --> Ready : scan / set_wifi, emit Request
    Ready --> Ready : invalid set_wifi, send bad_request
    Ready --> Closed : finish, compute sends bye
    Ready --> Closed : bad record, replay, unexpected message
    Closed --> [*]
```

## 8. Setup-code check and lockout

`DeviceSession::on_hello` / `on_confirm` with an `AttemptStore`
(`MemoryAttemptStore` in tests, a file on the compute in stage 3). confirmV in
M3 lets the peer test one guess, so the attempt is written to disk **before**
M3 goes out: disconnecting or cutting power cannot give a free guess.

```mermaid
flowchart TD
    A["M1 received"] --> C["state = store.load()<br/>now = max(now, last_seen)"]
    C --> L0{"now < locked_until?"}
    L0 -- yes --> LK["send locked_out + retry_after, close"]
    L0 -- no --> R["SPAKE2+ respond (invalid share: close)"]
    R --> D["failures = failures + 1<br/>if failures >= 5: locked_until =<br/>now + min(30 s x 2^(failures-5), 1 h)"]
    D --> E{"store.save() succeeded?"}
    E -- no --> X["fail closed: close,<br/>confirmV never sent"]
    E -- yes --> M3["send M2 + M3 (confirmV)"]
    M3 --> W{"M4 arrives?"}
    W -- "no (disconnect)" --> USED["attempt stays counted"]
    W -- yes --> F{"confirmP matches<br/>(constant time)?"}
    F -- yes --> G["failures = 0, locked_until = 0<br/>save, send auth_ok"]
    F -- no --> H["send auth_failed + attempts_left, close"]
```

The clock is never allowed to go backwards (`last_seen`).

## 9. Configurator session state machine

`ConfiguratorSession`. Any error is fatal for the session: nothing more is sent.
Plaintext device errors are accepted only before `Ready`; in `Ready` a
plaintext error is a protocol violation (PROTOCOL §8). Of the encrypted
errors, only `bad_request` keeps the session open (PROTOCOL §7.5).

```mermaid
stateDiagram-v2
    [*] --> AwaitHello : start() returns M1
    AwaitHello --> AwaitDeviceAuth : M2 ok, certificate verified, SPAKE2+ finished
    AwaitHello --> Closed : certificate rejected, wrong device or invalid share
    AwaitHello --> Closed : device error (version, locked_out)
    AwaitDeviceAuth --> AwaitAuthOk : signature ok and confirmV ok, send M4
    AwaitDeviceAuth --> Closed : bad signature
    AwaitDeviceAuth --> Closed : confirmV mismatch (WrongCode)
    AwaitAuthOk --> Ready : auth_ok
    AwaitAuthOk --> Closed : auth_failed
    Ready --> Ready : networks / status / verified result
    Ready --> Ready : encrypted error bad_request
    Ready --> Closed : encrypted error, any other code
    Ready --> Closed : plaintext error (possible injection)
    Ready --> Closed : bye
    Ready --> Closed : bad record or bad result signature
    Closed --> [*]
```

## 10. Chunking and reassembly

`chunk::split` and `chunk::Reassembler`: every message is cut to fit one ATT
write or notification.

```mermaid
flowchart LR
    M["message (max 8192 bytes)"] --> S["split(msg, mtu)<br/>payload = mtu - 4"]
    S --> C1["0x40 START + bytes"]
    S --> C2["0x00 + bytes"]
    S --> C3["0x80 FINAL + bytes"]
    C1 --> R["Reassembler::push"]
    C2 --> R
    C3 --> R
    R --> OUT["whole message"]
    R -. "reserved bits, empty chunk,<br/>continuation without START,<br/>over 8192 bytes" .-> ERR["protocol error"]
```

A single-chunk message has header `0xC0`. A START chunk discards any partial
message.

## 11. Site profiles

`profile::encrypt` / `decrypt` (used by the factory tool and the configurator, stage 5).

```mermaid
flowchart LR
    subgraph IT["IT prepares (keymaker-factory)"]
        P["SiteProfile JSON<br/>ssid, security, psk, hidden, country"] --> V{"credentials valid?"}
        V -- yes --> PL{"passphrase >= 12 chars?"}
        PL -- yes --> K["key = PBKDF2-SHA256(passphrase, salt, 600k)<br/>SP 800-132 checks on"]
        K --> E["AES-256-GCM, AAD TETON-PROFILE-v1,<br/>IV made by the crypto module"]
        E --> ENV["TETONPROFILE1: base64(salt, iv, ct)"]
    end
    ENV -- "file (.tetonprofile)" --> IMP
    subgraph TECH["Technician imports (keymaker)"]
        IMP["decrypt(envelope, passphrase)"] --> W{"tag valid?"}
        W -- no --> BAD["wrong passphrase / damaged"]
        W -- yes --> CR["profile.credentials() into set_wifi"]
    end
```

## 12. Tests and CI

```mermaid
flowchart TB
    subgraph ref["Independent reference"]
        RFC["RFC 9383 test vector"] --> SP2["tests/vectors/spake2plus.py<br/>pure-Python SPAKE2+"]
        SP2 --> PY["tests/vectors/generate.py<br/>+ Python cryptography"]
        PY --> VEC["handshake_v1.json<br/>56 pinned values"]
    end
    subgraph gtest["ctest (GoogleTest, 114 tests + 2 on D-Bus, 3 Python end-to-end)"]
        TV["test_vectors.cpp<br/>11 tests: byte-for-byte vs reference"]
        TS["test_session.cpp<br/>35 tests: normal flow + attacks"]
        TG["test_compute.cpp + test_compute_files.cpp<br/>32 tests: agent core and its files"]
        TEN["test_engine.cpp<br/>9 tests: keymaker engine vs the real agent"]
        TRC["test_receipts.cpp<br/>12 tests: verify, tamper, duplicates,<br/>CSV, safe writes, terminal escaping"]
        TF["test_factory.cpp<br/>4 tests: personalize, load, handshake"]
        TCLI["Cli.EndToEnd<br/>keymaker binary: JSON mode, factory,<br/>--loop, verify-receipts, export-csv, no secrets"]
        TGUI["Gui.Driver<br/>keymaker-gui JobDriver vs the real<br/>keymaker + agent, no display"]
        TD["test_status_service.cpp<br/>2 tests under dbus-run-session"]
        TPY["Compute.PythonConfiguratorOverSim<br/>tests/hw/provision.py vs the real agent<br/>(tests/sim/sim_compute.cpp)"]
        TP["test_spake2plus.cpp<br/>7 tests: RFC 9383 vector, hostile shares"]
        TE["test_e2e.cpp<br/>2 tests: real sockets, 2 threads, air capture"]
        TB["test_base64.cpp<br/>2 tests: strict decoding"]
    end
    VEC --> TV
    RFC --> TP
    FIX["tests/fixtures<br/>rogue, wrong-id, CA-flag,<br/>critical-extension certs"] --> TS
    subgraph ci[".github/workflows/ci.yml (Ubuntu 24.04)"]
        J1["vectors: openssl verify + generate.py --check"]
        J2["format: clang-format --Werror"]
        J3["asan-ubsan: amd64 + arm64"]
        J4["tsan: amd64"]
        J5["release: amd64 + arm64<br/>+ check-hardening.sh"]
        J6["tidy: clang-tidy, findings are errors"]
        J7["fuzz: 9 targets x 60 s"]
        J8["compute-deb: Ubuntu 24.04 + Debian 13,<br/>amd64 + arm64: teton-compute + keymaker .deb, SBOMs,<br/>desktop-file-validate"]
        J9["arch-package: archlinux container,<br/>makepkg (all tests), install, SBOM"]
    end
    subgraph cq[".github/workflows/codeql.yml (pushes, pull requests, weekly)"]
        Q1["CodeQL security-extended:<br/>C/C++ (release build, no tests),<br/>Python (GUI, scripts), workflows"]
    end
    subgraph rel[".github/workflows/release.yml (v* tag, pushed by the owner)"]
        R1["version: tag = vX.Y.Z = project version<br/>= PKGBUILD pkgver"]
        R2["ci.yml as a reusable workflow<br/>(every job above)"]
        R3["publish: SHA256SUMS,<br/>Sigstore build-provenance attestations,<br/>draft GitHub Release"]
        R1 --> R2 --> R3
    end
    J8 --> R3
    J9 --> R3
    ref --> J1
    gtest --> J3
    gtest --> J4
    gtest --> J5
```

Every build-and-test job also greps the air captures for the demo password and
uploads them as artifacts (evidence that nothing secret crossed the air in clear).

## 13. Safety tooling

```mermaid
flowchart LR
    SRC["C++23 sources"] --> W["Compiler warnings<br/>-Wall -Wextra -Wconversion ...<br/>-Wunsafe-buffer-usage<br/>all errors"]
    W --> P{"CMake preset"}
    P --> A["asan-ubsan<br/>AddressSanitizer +<br/>UndefinedBehaviorSanitizer"]
    P --> T["tsan<br/>ThreadSanitizer"]
    P --> R["release<br/>FORTIFY=3, stack protector,<br/>stack-clash, CET / BTI,<br/>PIE, RELRO, zero-init"]
    P --> Y["tidy<br/>clang-tidy"]
    P --> F["fuzz<br/>libFuzzer + ASan + UBSan"]
    R --> H["scripts/check-hardening.sh<br/>reads the ELF and checks each flag"]
```

Defined in `cmake/KeymakerSafety.cmake` and applied to every target with
`keymaker_apply_safety(target)`. Third-party headers are included as SYSTEM, so
the strict warnings only apply to Keymaker code.

## 14. Fuzzing

```mermaid
flowchart TB
    VEC["handshake_v1.json"] --> SEED["fuzz/make_seeds.py<br/>seed corpora"]
    SEED --> T1["fuzz_chunk<br/>reassembler + split round trip"]
    SEED --> T2["fuzz_text<br/>base64, label QR, setup code,<br/>record padding round trip"]
    SEED --> T3["fuzz_messages<br/>every JSON parser"]
    SEED --> T4["fuzz_cert<br/>verify_device_cert on any DER"]
    SEED --> T5["fuzz_profile<br/>envelope + plaintext behind the AEAD"]
    SEED --> T6["fuzz_device_raw<br/>fresh DeviceSession"]
    SEED --> T7["fuzz_device_session<br/>harness does a real handshake,<br/>then seals each input as a record"]
    SEED --> T8["fuzz_configurator<br/>replays the reference handshake,<br/>then seals inputs as device records"]
    SEED --> T9["fuzz_receipt<br/>parse, verify, CSV row<br/>is one RFC 4180 record"]
```

Encryption normally stops a fuzzer at the first record. Two harnesses play the
honest peer (SPAKE2+, key schedule, AES-GCM) and encrypt the fuzz input, so the
parsers behind the encryption (`set_wifi`, results, signatures) get fuzzed too.
Targets also check properties, not just crashes: whatever is accepted must
round-trip (base64, labels, result bodies, profiles, chunking).

## 15. Memory safety rules in the code

| Rule | Where |
|---|---|
| Secrets never live in `std::string` (its small-string buffer cannot be wiped) | `Secret`, `SecureBytes`, `SecretArray<N>` in `bytes.hpp` |
| Every OpenSSL object has an owner | `ossl.hpp`: `std::unique_ptr` with the matching `*_free` |
| Raw pointer + length only at the C boundary, fenced | `#pragma clang unsafe_buffer_usage begin/end` in `bytes.hpp`, `cert.cpp`, `device.cpp`, `fuzz/common.hpp` |
| Peer input never aborts or throws | `Result<T>`; the JSON parser runs with exceptions off and a SAX pre-check (depth ≤ 8, no duplicate keys) |
| Errors never echo input | parse errors name the field, never its value (tested) |
| Sessions keep their identity alive | `std::shared_ptr<const DeviceIdentity>` |
| Fail closed | the SPAKE2+ attempt is written to disk before confirmV is sent; a failed write closes the session |
| No IV chosen by Keymaker | AES-GCM IVs come from the crypto module's DRBG (`aead::seal`); the explicit-IV path exists only for test vectors and fuzzing |

## 16. Compute agent (stage 3)

`compute::Agent` (`compute/src/agent.cpp`) is sans-IO like the sessions: the
daemon (`compute/glib/main.cpp`) turns BlueZ, NetworkManager and D-Bus events
into calls on it and carries out the `Action`s it returns. Full design:
`docs/COMPUTE.md`.

```mermaid
stateDiagram-v2
    [*] --> Unprovisioned : start(), no state file
    [*] --> Provisioned : start(), state.json says so (Bluetooth stays off)
    [*] --> Refused : start(), damaged state.json
    Refused --> [*] : exit (fail closed, no advertising)
    state Unprovisioned {
        [*] --> Advertising : setup window opens (start, Reset, OpenSetupWindow)
        Advertising --> Session : on_connected (advertising off)
        Session --> Advertising : session ends, window still open
        Session --> Pending : session ends after a signed success, no finish
        Pending --> Session : configurator reconnects (get_result, then finish)
        Pending --> Advertising : fail-safe (5 min) ends: roll back the connection
        Advertising --> Closed : window ends (15 min): advertising and Bluetooth off
        Session --> Closed : session ends after the window ended
        Closed --> Advertising : OpenSetupWindow() or Reset()
        note right of Session
            a second central is refused at pairing,
            gets ATT errors on writes, INFO says busy,
            and is never notified (PROTOCOL 2.3)
        end note
    }
    Unprovisioned --> Provisioned : finish after a signed success received in that session (Bluetooth off)
    Provisioned --> Offline : Keymaker's connection down for the retry window (24 h)
    Offline --> Provisioned : connection up again
    Provisioned --> Unprovisioned : Reset() (attempt counter kept)
    Offline --> Unprovisioned : Reset()
```

```mermaid
sequenceDiagram
    participant BZ as bluetoothd
    participant D as daemon (glib/)
    participant A as Agent
    participant S as DeviceSession
    participant NM as NetworkManager
    BZ->>D: WriteValue(chunk, device, mtu)
    D->>A: on_write(conn, chunk, mtu, now)
    A->>A: Reassembler.push
    A->>S: handle(message, attempts, unix_s)
    S-->>A: SendEvent / RequestEvent(set_wifi) / CloseEvent
    A-->>D: Notify(chunks of status "connecting"), ApplyWifi(creds)
    D->>BZ: PropertiesChanged(TX Value) per chunk
    D->>NM: country (netlink), add_and_activate("Keymaker Wi-Fi")
    NM-->>D: device state ACTIVATED (or FAILED + reason)
    D->>A: on_wifi_result(outcome)
    A->>S: reply_result(body + boot_id, uptime)
    A-->>D: Notify(signed result), Publish(status)
    Note over A: provisioned only once the success result was sent;<br/>finish or disconnect then turns Bluetooth off
```

Timers: the agent reports `next_deadline_ms()`; the daemon keeps exactly one
GLib timeout armed for it and calls `on_timer()`.


## 17. Configurator: one job (stage 4)

`cli::Engine::run` (`cli/src/engine.cpp`) drives one compute through
`ConfiguratorSession`; the front end (wizard or JSON mode) only shows events
and answers questions. Full design: `docs/CONFIGURATOR.md`.

```mermaid
flowchart TD
    S([run job]) --> F{"Radio::find<br/>Teton-ID advertising?"}
    F -- no --> NF[/"failed: not_found<br/>(setup window hint)"/]
    F -- yes --> O["open_session: connect, pair,<br/>INFO busy?, SPAKE2+ + certificate"]
    O -- error --> E[/"failed: auth_failed / locked_out /<br/>wrong_device / not_genuine / busy / link_lost"/]
    O -- authenticated --> P["pick_network: scan,<br/>job SSID or Ui::choose_network"]
    P --> J["join: Ui::password, set_wifi,<br/>signed result"]
    J -- failure --> R{"Ui::retry?"}
    R -- yes --> J
    R -- no --> WF[/"failed: wrong_password, ..."/]
    J -- signed ok --> FI["finish, wait for bye"]
    FI -- bye --> OK[/"succeeded, confirmed<br/>receipt saved"/]
    FI -- no bye --> RC{"find again:<br/>still advertising?"}
    RC -- no --> PC[/"succeeded, NOT confirmed<br/>(bye lost after commit)"/]
    RC -- yes --> G["handshake again,<br/>get_result, finish"]
    G -- bye --> OK
    G -- no_result --> RB[/"failed: rolled_back"/]
```

```mermaid
sequenceDiagram
    participant T as technician / script
    participant K as keymaker (Ui)
    participant E as Engine
    participant R as BluezRadio
    participant G as Teton compute
    T->>K: label (typed, scanned, or JSON on stdin)
    K->>E: run(job)
    E->>R: find, connect, Pair (our agent: this device only)
    R->>G: BLE
    E->>G: M1 ... M4 (ConfiguratorSession)
    G-->>E: auth_ok
    E->>K: Authenticated, choose_network?, password?
    K-->>E: SSID, Secret
    E->>G: set_wifi (sealed)
    G-->>E: signed result
    E->>G: finish
    G-->>E: bye (compute commits)
    E->>K: Outcome (receipt, confirmed)
    K->>T: "online" + receipt file / {"event":"succeeded"}
```

## 18. Batches and receipt audit (stage 5)

```mermaid
flowchart TB
    S([keymaker --loop]) --> A["load the CA (trust anchor)"]
    A --> R["make the radio once<br/>(BlueZ or --sim)"]
    R --> L{"next label"}
    L -- "Enter / stop / end of input" --> SUM[/"summary: online, unconfirmed, failed<br/>exit 0, 3 or 1"/]
    L -- label --> J["make_job from the options<br/>(--ssid, --security, ...)"]
    J --> E["Engine::run<br/>(NetworkSeen when the SSID is in the scan)"]
    E -- online --> RC["save receipt (O_EXCL)"]
    E -- failure --> F[/"failed, shown"/]
    RC --> L
    F --> L
```

```mermaid
flowchart LR
    D[("receipts/*.json")] --> P["parse_receipt<br/>(≤ 64 KiB, base64 fields,<br/>32-byte TH)"]
    P -- bad --> X["verified = no<br/>problem = why"]
    P --> V["configurator::verify_receipt<br/>at received_at:<br/>cert → CA, names the ID,<br/>sig over TH ‖ body"]
    V -- bad --> X
    V --> OK{"body.ok?"}
    OK -- no --> X
    OK -- yes --> Y["verified = yes<br/>+ cert serial"]
    X --> O1["verify-receipts: FAIL line, exit 1"]
    Y --> O2["verify-receipts: ok line"]
    X --> C["export-csv row<br/>(RFC 4180, formulas defused)"]
    Y --> C
```

## 19. Technician GUI and releases (stage 6)

```mermaid
sequenceDiagram
    participant T as technician
    participant W as keymaker-gui (GTK window)
    participant D as JobDriver (no GTK)
    participant K as keymaker --json
    participant G as Teton compute
    T->>W: label (hidden field), network, Start
    W->>K: start (Gio.Subprocess, no secret in argv)
    K-->>D: need_label
    D->>K: {"answer":"label"} on stdin (field cleared)
    K->>G: BLE, handshake (all in keymaker)
    K-->>D: scanning / found / authenticated / choose_network / need_password
    D->>W: progress, ask_network, ask_password
    W-->>D: SSID, password (field cleared)
    D->>K: answers on stdin
    K-->>D: succeeded (receipt or receipt_error) / failed
    D->>W: finished
    W->>T: one compute: Close (Try again on failure)<br/>batch: Next compute / Done, tally
```

```mermaid
flowchart LR
    TAG(["owner pushes vX.Y.Z"]) --> V{"tag = v + CMake version<br/>= PKGBUILD pkgver?"}
    V -- no --> STOP[/"release stops"/]
    V -- yes --> CI["ci.yml (reusable):<br/>full safety gate"]
    CI --> DEB["12 x .deb + SBOM<br/>(Ubuntu 24.04, Debian 13; amd64, arm64)"]
    CI --> ARCH["Arch package + SBOM<br/>(makepkg, all tests)"]
    DEB --> PUB["publish: count files, SHA256SUMS,<br/>Sigstore build provenance"]
    ARCH --> PUB
    PUB --> DRAFT[/"draft GitHub Release<br/>(owner reviews, publishes)"/]
```


## 20. Risk-register fixes (2026-11-30)

Enrollment (R18): the key stays on the compute; the factory signs a request
and prints the device label and the removable setup card (R16, R11).

```mermaid
sequenceDiagram
    participant C as compute (keymaker-compute enroll)
    participant S as factory station (keymaker factory personalize --csr)
    participant P as printer
    C->>C: key: generate into device.key,<br/>or load a TPM / token key (device.key.uri)
    C->>S: certificate request (PKCS#10, Teton-ID, signed by the key)
    S->>S: verify the request's signature, P-256, device ID
    S->>S: issue device.crt (CA:FALSE, digitalSignature, clientAuth)<br/>draw the 10-digit code, derive verifier.json
    S->>P: device-label.txt (ID only) and setup-card.txt (ID + code)
    S->>C: device.crt, verifier.json
    S->>S: delete the directory (no copy of the code)
    C->>C: at start: key belongs to certificate? else refuse
```

802.1X EAP-TLS (R17) is designed, not built: PROTOCOL §17.
