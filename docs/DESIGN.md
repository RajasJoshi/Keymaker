# Architecture writeup

Keymaker gives a new Teton compute its Wi-Fi credentials: offline, with no
cloud and no shared network at the start, with no plaintext credentials over
the air, and usable by someone who is not a developer. This document explains
the design choices, the data flow and the security considerations, and
answers three questions: why this communication channel, how credentials are
protected in transit, and what changes for 200 devices in a hospital wing.
Details live in the documents it points to.

---

## 1. The system in one picture

```mermaid
flowchart LR
    subgraph factory["Factory"]
        F["keymaker factory personalize<br/>signs the compute's certificate request,<br/>draws a 10-digit setup code"]
    end
    subgraph site["Hospital site"]
        T["Technician<br/>keymaker / keymaker-gui<br/>(laptop or Pi)"]
        C["Teton compute<br/>keymaker-compute<br/>(Raspberry Pi 5)"]
        W(["Wi-Fi network"])
        A["Compute application<br/>(status over D-Bus)"]
    end
    F -- "certificate + SPAKE2+ record (never the code),<br/>device label (ID only)" --> C
    F -- "removable setup card (the code)" --> T
    T <-- "Bluetooth Low Energy:<br/>SPAKE2+ handshake, encrypted records" --> C
    C -- "joins with the credentials" --> W
    C -- "signed result" --> T
    C -- "state, LastResult" --> A
```

1. **At the factory** each compute gets its own key pair (made on the
   compute), a certificate for `Teton-<ID>`, and a random 10-digit setup code.
   The compute stores only a SPAKE2+ record derived from the code. The code is
   printed on a removable **setup card**; the label on the compute shows only
   its ID.
2. **On site** the unprovisioned compute advertises over BLE for 15 minutes
   after power-on. The technician scans the setup card; `keymaker` finds that
   compute, runs a SPAKE2+ handshake with the code, checks the compute's
   certificate, and sends the Wi-Fi credentials inside an encrypted record.
3. **The compute** hands them to NetworkManager, joins, and returns a **result
   signed with its device key**. Only when the technician's device has
   verified that result and sent `finish` does the compute commit; otherwise
   it rolls back after 5 minutes. It then turns Bluetooth off.
4. **The technician** keeps the signed result as a receipt, verifiable later
   with only the CA certificate. The compute's own application learns the new
   state over D-Bus, a state file and a systemd target.

**Code structure.** One C++23 core library (`keymaker_core`) implements the
protocol and does no I/O at all: bytes, time and an attempt store go in;
bytes and events come out. The compute agent and the configurator are thin
programs around it that move bytes over BlueZ, NetworkManager and D-Bus. This
"sans-IO" split is what makes every attack testable without a radio
(`docs/ARCHITECTURE.md`, `docs/PROTOCOL.md`).

---

## 2. Why Bluetooth Low Energy, and what it trades off

### 2.1 The options

| Channel | Why not (or why) |
|---|---|
| **Bluetooth Low Energy** as the transport, with Keymaker's own protocol on top (chosen) | in every Pi 5 and laptop; needs no network, no cable and no opening the device; short range; does not touch the hospital's Wi-Fi |
| BLE alone, trusting Bluetooth pairing | a headless compute can only pair "Just Works": encrypted, but not protected against a man in the middle, and no proof of which device is on the other end (§2.2) |
| Matter commissioning | the closest relative (BLE, SPAKE2+, device certificate, fail-safe); but a whole smart-home stack with certification, and phone or hub commissioners (§2.2) |
| Wi-Fi Easy Connect (DPP) | the standard for this job, but support in the Pi 5's Wi-Fi driver is a patch under review and NetworkManager does not offer it; legacy mode still delivers a shared password (§2.2) |
| Wi-Fi Aware (NAN) | Linux support is new and limited to a few drivers; mainly an Android feature (§2.2) |
| Compute hosts its own Wi-Fi access point (SoftAP) | the laptop must leave its own network; a second access point in a hospital is something IT rightly blocks; the Wi-Fi radio has to switch roles; the setup network still needs a secret, and a WPA2 handshake can be cracked offline (§2.2) |
| QR code with the Wi-Fi password, read by the device | needs a camera on the device; puts the site password on paper and in any photo of it |
| USB or serial cable | needs physical access to ports, which a care-room device should not expose (SECURITY_MODEL R19); one cable per device does not scale |
| NFC | extra hardware on every compute and laptop; very short range |
| Ethernet, then cloud claiming | needs a network first, and the brief excludes cloud |
| WPS | broken by design (offline PIN attacks) |

### 2.2 Why not the standard alternatives

The requirements decide it: offline, no cloud, no shared network at the
start, no plaintext over the air, a Raspberry Pi 5 and an ordinary laptop as
the hardware, a technician tool rather than a phone app. BLE is the one
channel that every device here has and that needs nothing from the site. What BLE lacks is authentication, and that is
exactly the part Matter and DPP standardise; Keymaker borrows their ideas
without their ecosystems or hardware requirements.

**BLE alone (trusting Bluetooth's own security).**
* A compute with no display or keypad can only pair "Just Works": encrypted,
  but not authenticated, so a man in the middle can pair with both sides.
* A passkey printed on the label is static: one overheard pairing reveals it.
  Numeric comparison needs a display.
* BlueZ's "Secure Connections only" mode admits only authenticated pairing,
  so the compute cannot refuse legacy pairing, whose recordings can be
  decrypted (SECURITY_MODEL R22).
* Bluetooth cannot prove that the device is a genuine Teton compute, or the
  one on the setup card.

Keymaker keeps BLE link encryption as an extra layer, but authenticates and
encrypts in its own protocol (§3): even a fully broken link shows only padded
ciphertext.

**Matter commissioning.** Matter runs over BLE with SPAKE2+ (PASE), a device
attestation certificate and a fail-safe that rolls back; Keymaker's setup
window, commit on `finish` with rollback and `get_result` follow it. Matter
itself was not used because:
* it is a whole smart-home stack (data model, fabrics, operational
  certificates, CASE); the compute needs a Wi-Fi network, then runs its own
  application;
* production use needs CSA membership, a vendor ID, attestation certificates
  from an approved authority and product certification;
* commissioners are phones and smart-home hubs; Keymaker needs an offline
  technician tool on a laptop;
* the reference SDK is a heavy dependency for a headless Linux agent;
* its setup passcode is 8 digits (about 27 bits) stretched with PBKDF2; Keymaker uses 10
  digits (about 33 bits) stretched with scrypt.

**Wi-Fi Easy Connect (DPP).** DPP is designed for this job: an authenticated
key exchange bootstrapped from a QR code. It was not used because:
* DPP support for the Pi 5's Wi-Fi driver (brcmfmac) was still a kernel patch
  under review in July 2026, and NetworkManager (checked: 1.58), which the
  compute uses, does not offer DPP;
* configurators are usually phones or access points; and the mode that
  removes the shared password (Connectors) needs access points that support
  DPP, which cannot be assumed. Legacy mode works with any access point, but
  hands over the same shared password Keymaker does;
* it delivers network credentials only: no signed result, no check against
  the Teton CA, no setup window and no rollback.

**Wi-Fi Aware (NAN).** Device-to-device Wi-Fi discovery and data. Linux
support is new: it is still being added to the kernel and wpa_supplicant, for
a few drivers, so neither the Pi 5 nor the technician's laptop can be assumed
to have it. It is mainly an Android feature. Pairing in Wi-Fi Aware would not
prove that the device is a genuine Teton compute, so a protocol like
Keymaker's would sit on top anyway.

**SoftAP (the compute runs its own access point).**
* A second access point in a hospital is flagged by wireless intrusion
  detection and forbidden by IT.
* The laptop has to leave its own network, and the compute's single radio has
  to switch between access point and client.
* The setup network needs a secret. Open, everything is plaintext. With
  WPA2-PSK, a recorded handshake lets an attacker test guesses offline, and a
  10-digit code is only 10^10 guesses. SPAKE2+ is a PAKE: a recording gives
  nothing to test guesses against, so every guess needs a live connection, which
  the attempt counter limits.

**When to reconsider.** DPP, if a future compute's radio and the sites'
access points support it. Matter, if the product joins a smart-home ecosystem.

### 2.3 Keymaker, DPP and SoftAP side by side

DPP is the closest standard to Keymaker, and the most zero-trust-shaped part
of Wi-Fi. SoftAP is the most common approach in consumer devices. All three
start from something printed and end with the compute on Wi-Fi; the parts in
between differ.

**How DPP works.** A configurator reads the device's public bootstrapping key
from its QR code. *Authentication:* a three-message exchange proves the device
holds the matching private key and derives a session key. *Configuration:* the
configurator hands over either a legacy Wi-Fi password, a **Connector** (the
device's own network key with a group and a role, signed by the configurator),
or enterprise credentials (DPP release 2). *Network introduction* (Connectors
only): the device and the access point exchange Connectors signed by the same
configurator and derive the Wi-Fi key from them, so there is no shared site
password.

**How SoftAP works.** The unprovisioned device runs its own Wi-Fi access
point (for example `Teton-3F9A2C`), open or protected by a WPA2 password
printed on its label. The technician's laptop or phone leaves its own network,
joins that access point and opens a local web page or API on the device,
usually plain HTTP, sometimes HTTPS with a self-signed certificate. It posts
the site's SSID and password; the device stops the access point and switches
its radio to client mode to join the site network.

| | Keymaker | DPP | SoftAP |
|---|---|---|---|
| Printed on the card | device ID and a 10-digit setup code | the device's public bootstrapping key | the setup network's name and password (nothing, if open) |
| Stored on the device | private key, Teton certificate, a SPAKE2+ record derived from the code (not the code) | bootstrapping private key | the setup-network password itself, in a form the access point can use |
| Radio | BLE, encrypted with LE Secure Connections; Wi-Fi untouched until the join | Wi-Fi action frames before the device joins a network | the device's Wi-Fi as an access point; the laptop leaves its own network |
| Implemented by | Keymaker's own core on BlueZ, with reference vectors and fuzzing | wpa_supplicant / hostapd, plus DPP support in the Wi-Fi driver and firmware (for the Pi 5's driver, a patch under review) | hostapd or a NetworkManager hotspot, plus each vendor's own web server or API |
| Device proves it is genuine | certificate chained to the Teton CA naming the card's ID, plus the SPAKE2+ record | holds the private key for the QR's public key; no manufacturer check | nothing, unless a TLS certificate is added on top; anyone can run an access point with the same name |
| Configurator proves it is allowed | knows the code (SPAKE2+ confirmation) | knows the QR's public key; mutual authentication needs the device to scan the configurator's code, and a compute has no camera | knows the setup password; anyone in range, if open |
| Guessing | nothing to test offline from a recording; one online guess per connection with a persistent lockout; a stolen record can be brute-forced (about a GPU-month, R1) | nothing to guess: the key is 256-bit | a recorded WPA2 handshake lets anyone test passwords offline, with no lockout: a 10-digit password falls quickly on one GPU. WPA3-SAE prevents that, but needs SAE in access-point mode on the device and on every client |
| Credentials delivered | SSID and password (WPA2, WPA3, open), encrypted and padded | legacy password, per-device Connector, or enterprise credentials | whatever the page posts, protected only by the setup network's encryption (and TLS, if added) |
| Feedback and audit | live network scan, the reason a join failed, retry in the same session, a signed result kept as a receipt checkable offline | release 2 can report whether the connection worked; no scan, no signed receipt | the radio leaves access-point mode to join, so the laptop loses the connection; a failure shows only if the device brings its access point back; no receipt |
| Configurator | the `keymaker` CLI or GUI on any Linux laptop | some Android phones, or wpa_supplicant on a laptop whose Wi-Fi driver supports DPP | any device with Wi-Fi and a browser |
| On the site | invisible to the site's Wi-Fi | Wi-Fi frames on the site's channels | an extra access point, which hospital wireless intrusion detection flags as rogue |

**Against zero trust.**

| Tenet | DPP, legacy password | DPP with Connectors or enterprise | SoftAP | Keymaker |
|---|---|---|---|---|
| Per-device identity | yes (the QR pins the key) | yes | no (at most a per-device setup password) | yes (certificate and record per device) |
| No shared network secret | no | yes | no; often the same setup password across a product line | no for WPA-Personal (R17); designed for 802.1X |
| Central policy, least privilege | — | Connectors carry group and role | — | site network rules (`COMPUTE.md` §5.6) |
| Refuse one device | — | on the network side, by its key | — | on the network side only with 802.1X |
| Who may onboard | the QR holder | the QR holder | whoever knows the setup password; anyone in range, if open | the setup-card holder (R2; technician certificates designed) |
| Checking the device later | none | none | none | `keymaker-compute-audit` locally; no remote attestation |

So DPP is zero trust in **how a device gets onto the network**, and only with
Connectors or enterprise credentials, which most deployments and phone
configurators do not use. It does nothing for who may onboard, and nothing for
the device later in its life. SoftAP meets none of the tenets by itself: the
device is not authenticated, so an attacker's access point with the same name
(an evil twin of the setup network) collects the site password from whoever
joins it, and a recording of the setup network can be cracked at leisure. It
wins only on convenience (any browser) and pays for it with a rogue access
point on the site. Keymaker is stronger than both on proving the device is a
genuine Teton compute, on feedback and audit, and on running today on any Pi
and laptop with any access point. DPP is stronger in having no
brute-forceable secret and in per-device network keys.

**What Keymaker can take from DPP without its radio.** Credentials are just
data inside `set_wifi`, so the Keymaker channel can carry DPP's network-access
model: per-device passphrases (works today where the site's Wi-Fi supports
them), DPP Connectors for sites whose access points run DPP network access
(the compute's Wi-Fi driver would need DPP key-management support), or an
802.1X certificate for the compute's own key (`PROTOCOL.md` §17). A
high-entropy secret on the card, replacing the 10-digit code rather than
sitting beside it, would remove R1 (`SECURITY_MODEL.md` §17). These are
recorded as treatments in `SECURITY_MODEL.md` (R1, R17); only per-device
passphrases work today. From SoftAP, nothing is taken:
its one advantage, a browser as the configurator, needs the device
authentication and offline-guessing protection that Keymaker's own protocol
provides, so it would end up as Keymaker over a worse radio.

### 2.4 What BLE costs, and how the design pays for it

| Trade-off | Consequence | How Keymaker handles it |
|---|---|---|
| **No authenticated pairing.** A headless compute has no display or keypad, so BLE pairing is "Just Works": encrypted but not protected against a man in the middle | link encryption alone cannot be trusted | the application protocol authenticates both sides itself (SPAKE2+ with the setup code, plus the compute's certificate) and encrypts every record again (§3); the link layer is defence in depth, not the foundation |
| **The compute cannot refuse legacy pairing.** BlueZ's "Secure Connections only" mode admits only authenticated pairing, which Just Works is not | a central that pairs the old way gets a link a recording can decrypt | Keymaker's configurator always uses LE Secure Connections; and because of §3, even a decrypted link shows only padded ciphertext (SECURITY_MODEL R22) |
| **Range of about 10 m, more with a good antenna** | an attacker in the car park can try | one code guess per connection, a persistent lockout (30 s doubling to 1 h), only during the 15-minute setup window; 10^10 codes |
| **Small packets and low throughput** | messages are split into chunks; padding doubles traffic | a provisioning session is about 2 KB each way; under a second of transfer at the usual MTU |
| **Bluetooth stacks differ** | BlueZ needed several settings (bondable while unprovisioned, LE only, no MIDI plugin, delayed power-off) | all in the compute package's own bluetoothd configuration, verified on Raspberry Pi 5 hardware |
| **Advertising is visible** | anyone nearby can see that an unprovisioned compute exists and its ID | the ID says nothing about a room or a person; a provisioned compute's Bluetooth is off |

---

## 3. How credentials are protected in transit

The Wi-Fi password crosses the air **twice encrypted**, only to a compute that
has proved it is the genuine one named on the setup card. Against an active
attacker the Bluetooth layer may not hold (§2.4); Keymaker's own layer is designed
to protect the password by itself.

```mermaid
sequenceDiagram
    participant K as keymaker (technician)
    participant C as compute
    Note over K,C: BLE link: LE Secure Connections, 16-byte key (layer 1)
    K->>C: M1: SPAKE2+ share X
    C->>K: M2: share Y, device certificate
    C->>K: M3: signature over the transcript, confirmV (proves the compute holds this code's record)
    Note over K: certificate chains to the pinned CA, names Teton-ID from the card,<br/>not revoked, signature and confirmV valid
    K->>C: M4: confirmP (proves the technician knows the code)
    Note over K,C: both derive per-direction keys from the SPAKE2+ secret and the whole transcript
    K->>C: set_wifi {ssid, password} as an AES-256-GCM record (layer 2)
    C->>K: result, signed with the device key over the transcript
    K->>C: finish (commit), then Bluetooth off
```

1. **Mutual authentication without a guessable exchange.** SPAKE2+
   (RFC 9383) lets both sides prove they know the 10-digit setup code without
   sending it or anything that lets a recording test a guess. The compute
   stores only a record derived with scrypt (128 MiB per guess), never the
   code.
2. **The compute proves it is genuine.** Its certificate must chain to the
   pinned Teton CA and name the ID on the card, and it signs the handshake
   transcript. A fake compute fails here and receives nothing but the first
   message.
3. **Credentials only after both checks.** The configurator seals `set_wifi`
   only once the certificate, the signature and the SPAKE2+ confirmation have
   all been verified.
4. **Encrypted records.** AES-256-GCM with keys derived from the SPAKE2+
   secret and bound to the full transcript, one key per direction, a fresh
   random IV per record, a strict counter in the authenticated data (no
   replay, reordering or reflection), and plaintext padded to 256-byte blocks
   so the password's length does not show.
5. **Forward secrecy.** Fresh SPAKE2+ scalars and a fresh BLE pairing every
   session; a recording stays unreadable even if the code, the record or the
   device key leaks later.
6. **No copies along the way.** The password lives only in memory that is
   wiped after use, never in a log, an error message, a command-line argument
   or the environment. On the compute it goes straight into NetworkManager.
   Tests search every byte that crossed the simulated air, every journal line
   and every published status for it.

What an attacker gets: with a radio, nothing usable; with a fake compute,
nothing but M1; with a stolen setup card, the ability to provision that one
compute; with a stolen compute, its own identity and the site's Wi-Fi password
on a WPA-Personal network (which is why the Teton network must be isolated,
§4.2). The full threat model is `docs/SECURITY_MODEL.md`.

---

## 4. 200 devices at once, run by a non-technical facilities team

### 4.1 What already works at that scale

* **No coordination needed.** No server, no shared database, no network until
  each compute joins. Throughput grows with the number of people provisioning.
* **Per-device secrets.** A wrong code on one compute does not affect its
  neighbours; a compromised compute exposes nothing about the others.
* **No mix-ups.** Each setup card names its compute's ID; the certificate
  check refuses any other compute, even one in the next bed.
* **Batch mode and receipts.** `--loop` and the GUI's batch mode handle one
  compute after another with a running tally; every result is a signed
  receipt, and `export-csv` turns a day's work into a verified handover sheet.
* **Time per compute.** Keymaker's part is about 10–20 s (most of it the
  compute joining Wi-Fi); one person is limited by walking, mounting and
  scanning, not by the protocol.

### 4.2 What has to change

| Area | Today | For 200 computes and a facilities team |
|---|---|---|
| **Who sees the Wi-Fi password** | the technician types it (`--ssid` skips only the network choice) | facilities staff must never handle it. Either a **site profile** prepared by IT (an encrypted file with the network settings, unlocked once per session; format and crypto exist in the core, the CLI side is designed in `docs/CONFIGURATOR.md` §8.1), or better **802.1X EAP-TLS**: each compute joins with its own certificate and there is no shared password at all (designed in `docs/PROTOCOL.md` §17) |
| **The network** | WPA-Personal, any SSID | a dedicated, isolated SSID or VLAN for Teton devices, with DHCP sized for 200 leases and access points sized for 200 clients; with 802.1X, a RADIUS server that trusts the Teton CA and allows the expected device IDs (`docs/COMPUTE.md` §5.6) |
| **The operator interface** | wizard or GUI with network choice | a single-purpose **kiosk mode**: the network fixed by the site profile, one action ("scan the card"), a large green or red result in plain words, a tally of done / failed / to retry, and nothing else on screen |
| **Throughput** | one compute at a time per laptop | several stations in parallel already works; to go further, one station could drive several computes at once (BlueZ allows several LE connections; the engine runs one job per process, so the GUI would run several jobs side by side) |
| **The 15-minute setup window** | opens at power-on | at 200 units, power them on room by room just before provisioning, or **provision on a bench in a staging area** before mounting (faster, and setup cards never enter patient rooms); the window length is configurable (1–60 min) |
| **Knowing where each compute is** | receipts record the device ID | a room or asset code entered with each card scan and kept in the receipt and CSV (never a patient name, SECURITY_MODEL R20), so IT can map device IDs to rooms |
| **Who is allowed** | holding the setup card is enough | **technician certificates**: each operator authenticates with a short-lived certificate, and every receipt records who provisioned the compute (designed in `docs/PROTOCOL.md` §16) |
| **Setup cards** | one per compute, taken away after use | a process for 200 cards: keep each card with its compute until provisioned, then collect and destroy; a lost card means re-personalising that compute, because no copy of any code is kept |
| **Collecting the results** | receipts on each laptop | gather the receipts from every station into one folder and run `verify-receipts` / `export-csv` once; ideally hand them to fleet management, which confirms each compute is actually online |
| **Retries and failures** | plain-language messages, lockout, rollback | a "needs attention" list from the tally (wrong code, no Wi-Fi, unconfirmed), handed to IT rather than retried by facilities |
| **Changing the Wi-Fi later** | each compute needs a local reset and re-provisioning | at 200 units this must be **remote, authenticated reconfiguration through fleet management** (SECURITY_MODEL R4, R9); with 802.1X a password change does not touch the computes at all |

### 4.3 What does not change

The protocol, the per-device security, the receipts and the offline
operation stay the same; every change above is in the operator interface,
the credential handling around the protocol, and the site's network. The
blast radius of any one failure (a stolen card, a compromised compute, a
mistyped code) stays one compute.

---

## 5. Security considerations, in short

* **Threat model:** brief physical access by anyone in a care room, capable
  attackers with radios, supply-chain manipulation, fleet effects, and
  privacy. Keymaker holds no personal or clinical data.
* **Defence in layers:** physical (no button, no code on the installed
  device) → BLE link → SPAKE2+ with certificates → encrypted records →
  application checks (credentials only after authentication, commit only on
  confirmation) → implementation (memory-safe C++ discipline, sanitizers,
  fuzzing, static analysis) → life cycle (Bluetooth off once provisioned) →
  supply chain (attested releases, SBOMs).
* **What remains for production:** a production CA in an HSM, the compute's
  key in a TPM, encrypted storage and signed boot, technician certificates,
  and 802.1X or an isolated network. All are listed with their status in
  `docs/SECURITY_MODEL.md` §11; `docs/COMPLIANCE.md` maps them to GDPR, HIPAA,
  SOC 2 and Cyber Essentials.

**Further reading:** `docs/PROTOCOL.md` (the wire specification),
`docs/SECURITY_MODEL.md` (threats, goals, tests, risks),
`docs/PROVISIONING.md` (the operational flow and scaling), `docs/GUIDE.md`
(setup, usage, testing).
