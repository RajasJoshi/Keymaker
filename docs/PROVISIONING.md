# Provisioning, end to end, and how it scales

This document follows one Teton gateway from the factory to an audited
install, explains how the Wi-Fi credentials stay encrypted on the way, and
looks at what changes when you do it for hundreds or thousands of gateways.

`docs/PROTOCOL.md` is the normative spec and `docs/CODE_WALKTHROUGH.md`
explains the code. This document is the operational view.

## What exists today

| Step | Where it lives | Status |
|---|---|---|
| Handshake, encrypted channel, requests, signed result | `keymaker_core` (Stage 2) | done, tested, running over the simulated radio |
| BLE peripheral (BlueZ), NetworkManager, attempt-counter file, status interface, `.deb` | gateway agent (Stage 3, `docs/GATEWAY.md`) | done, verified on two Raspberry Pi 5s |
| CLI configurator, `factory personalize` | Stage 4 (`docs/CONFIGURATOR.md`) | done, verified on two Raspberry Pi 5s |
| CSV export, `verify-receipts`, `--loop` | Stage 5 (`docs/CONFIGURATOR.md` §9) | built and tested in the simulator; two-Pi hardware test pending |
| Site profiles in the CLI | `docs/CONFIGURATOR.md` §9.1 | designed, left out of the demo (owner's decision 2026-11-29); format and crypto in the core |

Timing figures marked *estimate* are to be measured on a Raspberry Pi 5 in
Stage 3.

---

## 1. The lifecycle

```mermaid
flowchart TD
    F["Factory personalization<br/>key, certificate, code, label"]
    S["Site profile prepared<br/>IT encrypts Wi-Fi once"]
    D["Technician scans label<br/>CLI finds Teton-3F9A2C"]
    H["Handshake M1 to M4<br/>certificate plus setup code"]
    W["Wi-Fi sent and joined<br/>encrypted, then signed result"]
    A["Finish and audit<br/>BLE off, receipt kept"]
    F --> S --> D --> H --> W --> A
    W -- "wrong Wi-Fi password: retry in the same session" --> W
```

### 1.1 Factory personalization (Stage 4: `keymaker factory personalize`)

Usage and output files: `docs/CONFIGURATOR.md` §6.

For each gateway:

* a device ID, six uppercase hex characters, for example `3F9A2C`;
* a fresh P-256 key pair, and a certificate for `Teton-3F9A2C` signed by the
  Teton CA (CA:FALSE, digitalSignature);
* a random 10-digit setup code, drawn uniformly from a CSPRNG;
* the SPAKE2+ record `(w0, L)` derived from the code and the device ID.

`keymaker factory personalize` generates all of it on the factory station
(owner's decision 2026-11-29) and writes one identity directory per gateway,
which is copied to the gateway's `/var/lib/keymaker/identity/`; the station
deletes its copy of the private key afterwards. The simpler alternative to
generating the key on the gateway and signing a CSR, at the price that the
factory station handles every private key for a moment: it must be an
offline, access-controlled machine. Device IDs are allocated (a counter or
registry), never drawn at random, so two gateways never share one.

The gateway stores the key, the certificate and the record under
`/var/lib/keymaker/` (mode 0600). **It never stores the code.** The code exists
only on the label, printed as a QR code:

```
TETON:1;ID=3F9A2C;CODE=4821390756;
```

with the code also printed for people as `48213-90756`.

From this point, holding the label is what authorises someone to provision
that box.

### 1.2 Site profile (designed, not in the demo: CONFIGURATOR §9.1)

Once per site, IT puts the SSID, password, security type and country into a
profile and encrypts it with a passphrase:

```
TETONPROFILE1:base64( salt ‖ iv ‖ ciphertext ‖ tag )
key = PBKDF2-HMAC-SHA256(passphrase, salt, 600 000 iterations), AES-256-GCM
```

Technicians receive the file, and the passphrase through a different channel.
They never need to see or type the Wi-Fi password.

### 1.3 The gateway powers on, unprovisioned (Stage 3)

With no network configured, the agent:

* advertises the Keymaker service UUID, with scan-response name `Teton-3F9A2C`;
* exposes a readable INFO characteristic:
  `{"device_id":"3F9A2C","state":"unprovisioned","v":1}`;
* accepts **one** configurator at a time. During a session it stops
  advertising; a second laptop that connects anyway is refused at pairing (or
  gets an error on its writes and `"state":"busy"` from INFO) and is
  disconnected, without disturbing the session (PROTOCOL §2.3).

Every characteristic requires an encrypted link: the connection is encrypted
at the Bluetooth level with LE Secure Connections (Just Works, no bonds kept),
which the CLI sets up automatically with its own pairing agent, so no dialog
appears. That layer stops passive listeners; it does not prove who is at the
other end, so all authentication is in the application protocol (section 2).

### 1.4 The technician starts the CLI (Stage 4)

1. Types the Wi-Fi password when asked (with a site profile, designed but
   not in the demo, it would unlock the profile instead).
2. Scans the label with a USB 2D barcode scanner (which types like a keyboard)
   or types the ID and code.
3. The CLI derives `(w0, w1)` from the code (scrypt with 128 MiB of memory:
   about 0.3 s measured on a laptop). The gateway never runs this step.
4. It scans for exactly `Teton-3F9A2C` with the Keymaker service UUID,
   connects, pairs (LE Secure Connections, Just Works), requests ATT MTU
   517 and subscribes to TX notifications. The laptop uses a rotating private
   Bluetooth address, so technicians cannot be tracked between sites.

### 1.5 The handshake (Stage 2, done)

| # | From | Content | What the receiver checks |
|---|---|---|---|
| M1 | configurator | SPAKE2+ share X | gateway: not locked out; X is a valid point |
| M2 | gateway | share Y, device certificate | configurator: certificate chains to the CA, is valid now, names `Teton-3F9A2C`, matches the label, is not revoked |
| M3 | gateway | signature over TH2, confirmV | configurator: signature by the certificate's key; confirmV proves the gateway holds this code's record |
| M4 | configurator | confirmP | gateway: confirmP proves the configurator knows the code |
| — | gateway | encrypted `auth_ok` | the channel is open |

Before sending M2 and M3, the gateway **writes the attempt counter to disk**.
If the write fails, it sends nothing. A correct M4 resets the counter.

The configurator sends M4 only after all three of its checks pass. A gateway
therefore receives Wi-Fi credentials only if it has **both** a CA-signed key
for the label's ID **and** the SPAKE2+ record for the label's code.

### 1.6 Wi-Fi (core done; NetworkManager in Stage 3)

1. `scan` → `networks`: what the gateway can see, so the technician can check
   that the SSID is in range from where the gateway is mounted.
2. `set_wifi` with the profile's credentials, encrypted (section 2).
3. The gateway validates them again and hands them to NetworkManager:
   `wpa2` → `wpa-psk`, `wpa3` → `sae`, `wpa2/wpa3` → `sae` if the adapter
   supports it, else `wpa-psk`. A country code sets the regulatory domain
   first.
4. `status: connecting`, then a **signed result**:
   * success: SSID, IP address, router address, whether the router answers,
     boot ID, uptime;
   * failure: `wrong_password`, `network_not_found`, `no_ip`, `timeout`,
     `unsupported_security` or `device_error`.
5. A failure can be retried in the same session without a new handshake.

### 1.7 Finish (core done; BLE shutdown in Stage 3)

`finish` → `bye`. If the gateway is now provisioned, it removes its GATT
service, stops advertising and turns the Bluetooth adapter off.

| Gateway state | BLE | Wi-Fi |
|---|---|---|
| `unprovisioned` | advertising | not configured |
| `provisioned` | off | connected, reconnects automatically |
| `offline` | off | lost for more than the retry window (default 24 h) |

Only `keymaker-gateway reset` returns to `unprovisioned`. It deletes the Wi-Fi
profile and provisioning state and keeps the device identity, so the same label
works again.

The gateway's own application can read these states, start its services
once the gateway is provisioned, and trigger the same reset, through the
agent's status interface: D-Bus, a state file and a systemd target
(`docs/ARCHITECTURE.md` §3).

### 1.8 Receipts and audit (Stage 5)

Each session yields a receipt: the signed result body, the signature, the
session's transcript hash and the device certificate. The signature covers the
transcript hash, so a result cannot be copied into another session.

* `keymaker export-csv` exports receipts to CSV, adding the configurator's
  timestamp (the gateway has no trusted clock); every row is verified first and
  says so (CONFIGURATOR §9.4).
* `keymaker verify-receipts` re-checks every certificate and signature offline,
  with only the CA certificate (CONFIGURATOR §9.3). This is how you prove that a batch of gateways
  was installed and joined the right network.

### 1.9 When something goes wrong

| Situation | What happens |
|---|---|
| Mistyped setup code | "wrong code, N attempts left". From the 5th failed attempt the gateway locks: 30 s, then doubling, capped at 1 h. A backwards clock does not shorten it |
| Connected to the wrong gateway | stops at the certificate check (`WrongDevice`); nothing derived from the code is used |
| Fake gateway, any certificate | receives M1 only; it cannot produce confirmV, so it never sees credentials |
| Wrong Wi-Fi password | signed `wrong_password`; correct it and retry in the same session |
| Walked out of range | session ends, gateway stays unprovisioned. During the handshake this costs one attempt; after it, nothing |
| Session left open | handshake must finish within 30 s; idle limit 120 s; whole session 10 min |
| Attempt counter cannot be saved | even the right code is refused; the gateway sends no confirmation |

---

## 2. How the Wi-Fi credentials stay encrypted over BLE

There are two independent layers, so an attacker has to break both:

| Layer | What it is | What it protects against |
|---|---|---|
| Bluetooth link | LE Secure Connections, Just Works, 16-byte key, no bonds (PROTOCOL §2.5) | Passive listeners: after pairing, every packet is AES-CCM encrypted, including the handshake and the certificate |
| Keymaker | SPAKE2+ with the device certificate, then AES-256-GCM records (PROTOCOL §4–§5) | Passive listeners **and** a man in the middle, fake gateways, replay, tampering. End to end: the credentials are encrypted before they reach the radio and decrypted only inside the gateway's agent |

Just Works cannot detect a man in the middle, so the Bluetooth layer alone
would not be enough. The rest of this section is about the Keymaker layer,
which stays secure even if the Bluetooth layer were broken.

```mermaid
sequenceDiagram
    participant C as Configurator
    participant Air as BLE air
    participant G as Gateway
    Note over C,G: BLE link encrypted first (LE Secure Connections, Just Works)
    Note over C,G: SPAKE2+ handshake M1 to M4: both derive K_shared, nobody else can
    Note over C,G: k_c2d, k_d2c = HKDF(K_shared, "TETON-PROV-v1|keys|" + TH)
    C->>C: set_wifi JSON in wiped memory, padded to 256 bytes
    C->>C: AES-256-GCM with k_c2d, fresh random IV, AAD = label, C2D, n, TH
    C->>Air: {"t":"enc","n":2,"iv":"...","ct":"..."} split into chunks
    Air->>G: chunks reassembled
    G->>G: check n, then decrypt and verify the tag with k_c2d, then unpad
    G->>G: parse into Secret, validate, hand to NetworkManager
```

### 2.1 The key: only the two real ends can compute it

SPAKE2+ ends with both sides holding `K_shared`. On the air there are only the
two shares, `X = x·P + w0·M` and `Y = y·P + w0·N`. Computing the shared point
`Z = x·y·P` needs one of the random scalars `x` or `y`, which never leave
their machines. That is the elliptic-curve Diffie–Hellman problem.

* **A passive eavesdropper** cannot compute the key even if they later learn
  the setup code: `x` and `y` are fresh per session and destroyed after it
  (forward secrecy).
* **A fake gateway** without the record cannot produce confirmV, so the
  configurator stops before sending M4 and never sends credentials.
* **A man in the middle** changing the shares breaks the gateway's signature
  over the transcript and the confirmation values.

### 2.2 From the shared key to record keys

```
k_c2d ‖ k_d2c = HKDF-SHA256(K_shared, info = "TETON-PROV-v1|keys|" ‖ TH, 64 bytes)
```

`TH` is the hash of all four handshake messages exactly as sent, so the keys
belong to this handshake and no other. Each direction has its own key.

### 2.3 Sealing `set_wifi`

1. `inner_set_wifi()` builds
   `{"t":"set_wifi","ssid":…,"psk":…,"security":…,…}` in wiped memory
   (`SecureBytes`).
2. It is padded: `u16be(length) ‖ message ‖ zeros`, up to the next multiple of
   256 bytes, so the size of the record does not reveal how long the SSID or
   password is.
3. `SecureChannel::seal()` encrypts it with AES-256-GCM:
   * key `k_c2d`;
   * a **96-bit IV generated by OpenSSL for every record**, so no counter bug
     can repeat an IV;
   * associated data (authenticated, not encrypted):
     `"TETON-PROV-v1" ‖ "|record|" ‖ "C2D\0" ‖ u64be(n) ‖ TH`;
   * a 16-byte authentication tag appended to the ciphertext.
4. The plaintext buffer is wiped.
5. The record goes out as JSON, and only then is it split into BLE chunks, so
   **every chunk on the air is ciphertext**. On real hardware those chunks are
   then encrypted again by the Bluetooth link.

From the Stage 2 air capture (simulated link, MTU 23, so without the Bluetooth
encryption), the configurator's messages after the handshake are:

```
{"t":"enc","n":1,"iv":"29TZ+1FNLkVbyhuN","ct":"I46r0+CCN68RS6K1pwtF…"}   413 bytes  scan
{"t":"enc","n":2,"iv":"ttP9i2so2x4KDc+z","ct":"5fcHfpDZVAhnaAdehKo4…"}   413 bytes  set_wifi (wrong password)
{"t":"enc","n":3,"iv":"kvhVtP03stFVvhkJ","ct":"tS3nSvjzNZswhJzZ4Kul…"}   413 bytes  set_wifi (retry)
{"t":"enc","n":4,"iv":"C7XKmHKquj3D23xI","ct":"caCrHix/VkAsqNQaDGM4…"}   413 bytes  finish
```

The SSID, the password and the setup code appear nowhere, and every record is
the same size: a scan request, the wrong password and the right password are
indistinguishable. CI checks the capture files for the demo password and code
on every run.

### 2.4 Opening it on the gateway

1. **Counter first:** `n` must be exactly one more than the last accepted
   record, and at most 1000. Replays, reordering and drops fail here.
2. **Decrypt and verify:** AES-GCM recomputes the tag over the ciphertext and
   the associated data. Any changed bit, a different direction, a different
   counter or a different session's TH makes the tag fail. Then the session
   closes, and no plaintext is ever returned.
3. **Unpad strictly:** whole blocks, length in range, zero padding, less than
   one block of it.
4. The plaintext is held in wiped memory, parsed straight into a `Secret`
   (the JSON copy is overwritten on every path), validated, and passed to
   NetworkManager.

### 2.5 What each attack gets

| Attacker does | Result |
|---|---|
| Records the whole session | Bluetooth ciphertext; even if that were broken, Keymaker ciphertext. Cannot derive either key, now or after learning the code |
| Relays as a man in the middle (Just Works allows it) | sees only Keymaker ciphertext; any change breaks the signature, confirmations or tags |
| Flips bits in a record | tag check fails; session closes |
| Replays record 2 later in the session | wrong counter; rejected |
| Replays it in a new session | different TH, so different keys and AAD; tag fails |
| Reflects a configurator record back to the configurator | wrong key and wrong direction tag; tag fails |
| Runs a fake gateway | stops at the certificate or confirmV; credentials never sent |

### 2.6 What is visible

* **Lengths, only coarsely.** Records are padded to 256-byte blocks. Every
  WPA2 `set_wifi` (SSID up to 32 bytes, passphrase up to 63 characters or 64
  hex digits) and every WPA3 passphrase of up to 128 ASCII characters fits in
  one block. Only unusual content (more than 71 characters JSON must escape,
  control characters in the SSID, a long non-ASCII WPA3 passphrase) moves a
  record to the next block, and that reveals only that it is longer.
* **Metadata:** that a provisioning session happened, when, how many records,
  and the gateway's ID (it is in the advertised name).

The full threat table, including man in the middle, tracking and denial of
service, is PROTOCOL §15.

### 2.7 After the radio

Once handed over, the password is stored by NetworkManager in its connection
file, which only root can read, like any other saved Wi-Fi network. The
gateway's own agent keeps no copy. Protecting it at rest beyond that (for
example a TPM-sealed store) is outside v1.

---

## 3. How it scales

### 3.1 One gateway

| Part | Time | Basis |
|---|---|---|
| Protocol computation, both sides | about 0.3 s | measured: full run over the simulated link |
| BLE pairing (LE Secure Connections) | about 1 s | *estimate*: one ECDH exchange in the controllers |
| BLE transfer at MTU 23 | about 4–10 s | *estimate*: 99 acknowledged writes (1,941 bytes) + 243 notifications (4,812 bytes); padding roughly doubled the traffic |
| BLE transfer at MTU 517 | under 1 s | *estimate*: about 17 chunks in total |
| Wi-Fi association and DHCP | several seconds, up to about 15 s | *estimate*: depends on the network |

Keymaker's part is roughly 10–20 s per gateway, most of it joining Wi-Fi. The
real limit is human: mounting, powering, scanning the label.

### 3.2 Many gateways in one room

* Every unprovisioned gateway advertises at once, but the label names the exact
  ID. If the wrong one is reached anyway, the certificate check refuses it.
* Lockout counters are per gateway: a mistyped code on one box does not affect
  its neighbours.
* `--loop` (Stage 5) provisions one gateway after another with the profile
  unlocked once: scan label, provision, next.

### 3.3 Many technicians

There is no server, no shared database and no network involved, so there is
nothing to coordinate. Each laptop carries the CA certificate and the site
profile. Throughput grows linearly with headcount. Two technicians cannot both
provision one gateway: the second is refused and told the gateway is busy.

### 3.4 Many sites

One profile per site. The main v1 limit: **changing a site's Wi-Fi password.**
Provisioned gateways have BLE off, so each one needs `keymaker-gateway reset`
and re-provisioning. Remote reconfiguration is out of scope for v1, and at
hundreds of gateways per site it is the first thing worth adding.

### 3.5 Manufacturing

* Per-device cost is small: one key pair, one certificate signature, one
  scrypt derivation (about 0.3 s and 128 MiB, PROTOCOL §4.1).
* **ID space:** 6 hex characters is 16.7 million devices. Beyond that, the
  label and protocol version change.
* **The code exists only on the label.** A lost label means the gateway cannot
  be provisioned, unless the factory keeps a copy of the codes. A stored copy
  is convenient, but it is also a database worth stealing. This is a policy
  decision to make before production.
* **The CA key** is public in the demo. Production keeps it in an HSM at the
  factory.

### 3.6 Security at scale

The blast radius stays at one device:

* **Stealing one gateway's record** puts only that gateway's code at risk, by
  brute force: 10^10 codes, each guess a 128 MiB scrypt run, roughly a month
  of one high-end GPU per device (PROTOCOL §14). The salt includes the device
  ID, so nothing can be precomputed across the fleet.
* **A leaked CA key** lets an attacker mint certificates, but still yields no
  credentials: confirmV needs the gateway's record.
* **The site-profile passphrase** is the one secret shared by every technician
  at a site. More technicians means more holders, and rotating it means
  re-encrypting and redistributing the profile.
* **Revocation** is a denylist shipped with the configurator. There is no
  online revocation check (no internet), so updates travel with the
  configurator. Fine for thousands of entries.
* **Anyone holding a label** can point that gateway at a network of their
  choice. Technician authorisation is out of scope for v1.

### 3.7 Audit

Receipts are self-contained and verified offline, so auditing 200 or 20,000
installs is the same operation at a different size.
