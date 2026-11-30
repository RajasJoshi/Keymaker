# Compute agent (`keymaker-compute`)

> **Renamed 2026-11-30 (owner's decision):** the device was called the
> *gateway* until then: package `teton-gateway`, daemon `keymaker-gateway`,
> `/etc/keymaker/gateway.conf`, this file `GATEWAY.md`. The hardware test
> records below ran with those names. Wire fields keep their names: the
> signed result's `gateway` and `gateway_reachable` are the network's router.
> On a Pi with the old package, `sudo apt install ./teton-compute_*.deb`
> replaces it and keeps the identity and attempt counter; `/etc/keymaker/gateway.conf`
> is left behind and can be deleted.

> **Status: Stage 3 design, approved by the owner on 2026-11-28** (§14 lists
> the decisions). `docs/PROTOCOL.md` stays the normative spec for bytes on the
> wire; this document says how the compute implements it on Linux. Items
> marked "to verify on the Pis" are settled by the hardware tests in §12.

The compute agent is the program on each compute (Raspberry Pi 5 on Raspberry
Pi OS 13 / Debian 13, or Ubuntu 24.04) that:

1. advertises over Bluetooth Low Energy while the compute is unprovisioned;
2. runs one provisioning session at a time with the protocol core;
3. hands the received Wi-Fi credentials to NetworkManager and reports the
   signed result;
4. turns Bluetooth off once the compute is provisioned;
5. tells the compute's own application what state it is in
   (`docs/ARCHITECTURE.md` §3).

All protocol logic stays in `keymaker_core`. The agent moves bytes, keeps
time, stores state and talks to the system services.

---

## 1. Decisions taken (2026-11-28)

| Topic | Decision | Why |
|---|---|---|
| D-Bus library | **GDBus** (GLib) for BlueZ, NetworkManager and the agent's own status service | libnm already requires GLib and its main loop. sdbus-c++ is 1.4 on Ubuntu 24.04 and 2.1 on Debian 13, with incompatible APIs. GDBus is the same on both (GLib 2.80 / 2.84) and gives one library and one event loop |
| Process user | Dedicated **`keymaker`** system user, no root | Only the NetworkManager and BlueZ actions it needs are allowed, through polkit and D-Bus policy (§9) |
| Real-BLE testing before the CLI exists | A test-only **Python client** (`bleak`) that reuses the Python reference | Proves "compute joins Wi-Fi over real BLE" at the end of Stage 3 without pulling Stage 4 forward (§12) |
| Test hardware | Two Raspberry Pi 5s: one compute, one running the test client | |

---

## 2. Shape of the program

One process, one thread, one GLib main loop. The design repeats the core's
sans-IO rule one level up: a **compute agent core** with no GLib and no I/O
decides everything; thin **adapters** connect it to BlueZ, NetworkManager, the
file system and D-Bus.

```mermaid
flowchart LR
    subgraph proc["keymaker-compute (one process, GLib main loop)"]
        A["Agent core<br/>(sans-IO, no GLib)<br/>lifecycle, sessions, timers"]
        C["keymaker_core<br/>DeviceSession, chunking"]
        B["BlueZ adapter<br/>GATT app, advertisement,<br/>pairing agent (GDBus)"]
        N["NetworkManager adapter<br/>libnm"]
        S["Status service<br/>com.example.Keymaker1 (GDBus)"]
        F["State files<br/>attempt counter, provisioning state"]
        A --> C
        B <--> A
        N <--> A
        A --> S
        A <--> F
    end
    BZ["bluetoothd"] <--> B
    NM["NetworkManager"] <--> N
    APP["Compute application"] --> S
```

```
compute/
  include/keymaker/compute/   agent core API (no GLib)
  src/                        agent core, attempt-counter and state files (POSIX I/O)
  glib/                       BlueZ, NetworkManager and status-service adapters, main()
packaging/compute/            systemd units, sysusers, D-Bus policy, polkit rule, bluetoothd config, maintainer scripts
packaging/CMakeLists.txt      CPack: teton-compute and keymaker .deb packages
tests/hw/                     demo-identity installer and Python BLE test client (test-only, not packaged)
```

* **Agent core** (`keymaker_compute` library) is a state machine like the
  sessions in the core: events go in (`connected`, `chunk written`,
  `disconnected`, `timer`, `wifi result`, `reset requested`), actions come out
  (`notify chunk`, `disconnect`, `start/stop advertising`, `scan`,
  `apply credentials`, `power Bluetooth off`, `publish state`). It is unit
  tested with fakes and with the simulated link, exactly like Stage 2.
* **Adapters** translate D-Bus calls and signals into those events and carry
  out the actions. GLib's C API is used only here, wrapped in small RAII
  types (`GObjectPtr`, `GVariantPtr`, `GErrorPtr`), the same way `ossl.hpp`
  wraps OpenSSL. Pointer/length interop stays inside
  `#pragma clang unsafe_buffer_usage` fences with a comment, as in the core.

---

## 3. Lifecycle

The device states are those of PROTOCOL §9. The agent adds whether a session
is running, which is not a protocol state.

| State | Bluetooth | Advertising | Wi-Fi | Leaves when |
|---|---|---|---|---|
| `unprovisioned` | on while the setup window is open, off when it closes | yes while the window is open, unless a session is running | none of Keymaker's, or a **pending** connection during the fail-safe | the configurator sends `finish` after a signed success it received in that session (from `set_wifi`, or from `get_result` after reconnecting) |
| `provisioned` | **off** (adapter powered down) | no | Keymaker's connection, auto-reconnecting | the connection has been down for longer than the retry window (24 h, configurable) → `offline`; `Reset()` → `unprovisioned` |
| `offline` | off | no | still configured, still retrying | it connects again → `provisioned`; `Reset()` → `unprovisioned` |

* The state is stored in `/var/lib/keymaker/state.json` (§7) and survives
  reboots. At start the agent reads it: `unprovisioned` starts BLE;
  `provisioned` / `offline` keep the adapter off.
* **Setup window (PROTOCOL §2.1, Stage 4).** An unprovisioned compute accepts
  setup for 15 minutes (`setup_window_minutes` in `compute.conf`, 1–60) after
  start, after `Reset()` and after `OpenSetupWindow()` / `keymaker-compute
  open-window`. When it closes, advertising stops and Bluetooth is powered
  off; a central that connects anyway is disconnected. A running session is
  not cut short: the window closes when it ends. The property
  `SetupWindowOpen` and the state file show it.
* **Commit on `finish` (PROTOCOL §7.4, Stage 4).** "Provisioned" requires the
  configurator's `finish` after a signed success it received, so the
  technician always has a receipt and the compute never stays on a network
  nobody confirmed. A success without `finish` is **pending**: the connection
  stays up, the compute stays unprovisioned and advertising (the window is
  kept open at least that long), and after the 5-minute fail-safe it **rolls
  back** (deletes the connection and clears `LastResult`, so the status never shows a success for a network the compute no longer has; journal `rolled_back`). The pending
  connection's UUID is persisted (`pending_uuid`), so a reboot during the
  fail-safe deletes it at start. A configurator that reconnects sends
  `get_result` (PROTOCOL §7.6), which re-signs the last result for the new
  session, then `finish`; a new `set_wifi` replaces the pending connection.
* Per PROTOCOL §9, only `Reset()` (or `keymaker-compute reset`, which calls it)
  returns to `unprovisioned`. It deletes the NetworkManager connection
  Keymaker created and the provisioning state, and keeps the identity. It also
  keeps the attempt counter, so a reset cannot be used to get free guesses
  (§14 Q5).

### Session timers (PROTOCOL §2.3, §12)

| Timer | Value | On expiry |
|---|---|---|
| Handshake | 30 s from connection to `auth_ok` | disconnect |
| Idle | 120 s without a write | disconnect |
| Session | 10 min from connection | disconnect |
| Wi-Fi connect | 45 s per `set_wifi` | signed result `timeout` |
| Setup window | 15 min from start, `Reset()` or `OpenSetupWindow()` (1–60, configurable) | advertising off, Bluetooth off (only when no session runs) |
| Commit fail-safe | 5 min after a session ended with an unacknowledged success | roll back the pending connection |

Timers run on the monotonic clock. The attempt counter uses the wall clock,
guarded by `last_seen` as in the core.

---

## 4. Bluetooth on BlueZ

### 4.1 GATT service and advertisement

* The agent exports the service of PROTOCOL §2.2 as a GATT application under
  `/com/example/keymaker/gatt` and registers it with
  `org.bluez.GattManager1.RegisterApplication`:

  | Characteristic | BlueZ flags | Agent behaviour |
  |---|---|---|
  | RX `…0002` | `encrypt-write` | `WriteValue(value, options)`: `options["device"]` says who wrote, `options["mtu"]` the negotiated MTU. Chunks go to the reassembler of the session owner |
  | TX `…0003` | `encrypt-notify` | Notifications are sent by setting `Value` (a `PropertiesChanged` signal). Chunk payloads are at most MTU − 4 bytes |
  | INFO `…0004` | `encrypt-read` | `ReadValue` returns `{"device_id":…,"state":…,"v":1}` |

* Advertising uses `org.bluez.LEAdvertisingManager1.RegisterAdvertisement`:
  type `peripheral`, the service UUID, and the local name `Teton-<ID>` in the
  scan response. The advertisement is unregistered while a session runs and
  whenever the state is not `unprovisioned`.
* Connections and disconnections are tracked through `org.bluez.Device1`'s
  `Connected` property: from `PropertiesChanged`, and from `InterfacesAdded`
  for a device BlueZ has not seen before. Since no device is kept between
  sessions, every configurator arrives that way: BlueZ publishes the new
  object with `Connected = true` already set and sends no `PropertiesChanged`
  for it (found in the Stage 3 hardware test). The agent disconnects a device with
  `Device1.Disconnect()` and, after every disconnection, removes it with
  `Adapter1.RemoveDevice()` so no pairing data stays behind (§4.2).
* After `bye`, when provisioned: unregister the advertisement at once; 1.5 s
  later unregister the GATT application, remove every device
  (`Adapter1.RemoveDevice()`, so no bond survives) and set
  `Adapter1.Powered = false`. The delay lets the reply to the `finish` write
  and the `bye` notification reach the configurator; BlueZ refuses
  `RemoveDevice()` once the adapter is off, so removal comes first (both found
  in the Stage 3 provisioning run).

### 4.2 Link security (PROTOCOL §2.5)

`bluetoothd` reads its security settings from one global file. The package
must not edit `/etc/bluetooth/main.conf` (it belongs to the `bluez` package),
so it ships a systemd drop-in for `bluetooth.service` that starts
`bluetoothd -f /usr/share/teton-compute/bluetooth-main.conf`, a short file with
only the settings below; every other option keeps BlueZ's built-in default.
Removing the package removes the drop-in. This makes the compute's
whole Bluetooth stack follow these rules, which is intended on a dedicated
compute.

| Rule (PROTOCOL §2.5) | How the compute enforces it | How it is checked |
|---|---|---|
| No MIDI plugin | the drop-in starts `bluetoothd --noplugin=midi`. Otherwise bluetoothd connects as a MIDI client to a configurator that offers a BLE MIDI service (desktop PipeWire does); the read needs encryption, so the compute sends a security request that collides with the configurator's pairing, and the link drops (Stage 3 hardware test) | pairing succeeds with PipeWire running on the configurator |
| LE only | `[General] ControllerMode = le`: no classic Bluetooth, so an LE pairing derives no BR/EDR link key and bluetoothd makes no classic connection attempts (both seen in the Stage 3 hardware test before this setting) | `btmon`: no `New Link Key` or `Create Connection` during a session |
| LE Secure Connections, Just Works | `[General] SecureConnections = on`. Not `only`: Secure Connections Only mode admits only authenticated pairing, and the kernel disconnects a Just Works link right after encryption starts (`Authentication Failure`). The Stage 3 hardware test hit this only after a reboot: bluetoothd sets the mode on a fresh adapter and does not move between `on` and `only` on a restart. The compute therefore cannot refuse legacy pairing (PROTOCOL §15) | Stage 7 `btmon` trace shows `SC` in both pairing PDUs; provisioning still works after a reboot of the compute |
| Just Works, compute `NoInputNoOutput` | The agent registers an `org.bluez.Agent1` with capability `NoInputNoOutput` as the default agent. Its `RequestAuthorization` accepts a pairing only while no session is running (it also refuses a second configurator, §4.3) | test client pairs with no prompt on either Pi |
| 16-byte encryption key | `[GATT] KeySize = 16`: attribute access on a shorter key is refused | Stage 7 `btmon` trace shows the key size |
| No bond kept | `Adapter1.Pairable = true` with `PairableTimeout = 0` while unprovisioned (the Stage 3 hardware test showed Linux refuses pairing from a central that asks to bond when the compute is not bondable, and BlueZ asks to bond by default; §14 Q4). The agent's `RequestAuthorization` admits only the current session's configurator. `Adapter1.RemoveDevice()` after every disconnection deletes the device and its keys, and at startup the agent removes any paired or bonded device a crash left behind (`removed_leftover_bond` in the journal). `[General] JustWorksRepairing = never` | Pi test: pairing succeeds with a default (bondable) configurator; after the session `bluetoothctl devices Paired` on the compute lists nothing |
| Encrypted characteristics | `encrypt-*` flags (§4.1) | test client: reading INFO before pairing must fail |

### 4.3 Only one configurator at a time (PROTOCOL §2.3)

PROTOCOL §2.3 says a second connection "receives `error/busy`". BlueZ's D-Bus
GATT server cannot send that: a notification set through `Value` goes to
**every** subscribed client, so a `busy` message for the second configurator
would also reach the one in session and break its reassembly. The compute can
answer the second client individually only through ATT errors and reads.

PROTOCOL §2.3 was changed accordingly (§14 Q1):

1. While a session runs, the compute does not advertise, so new
   configurators do not find it.
2. A second central that connects anyway is refused at pairing
   (`RequestAuthorization` rejects it) and disconnected.
3. If it is already paired, its writes to RX fail with an ATT error
   (`org.bluez.Error.InProgress`, sent to that client only) and it is
   disconnected; a read of INFO returns `"state":"busy"`.

The configurator (Stage 4) reports "This compute is being set up by someone
else" when pairing is refused, a write fails with that error, or INFO says
`busy`.

---

## 5. Wi-Fi through NetworkManager (libnm)

### 5.1 Scan

`nm_device_wifi_request_scan_async()`, then the access-point list:
SSID, strength (0–100), security mapped to PROTOCOL §7.1. Hidden networks and
other `Teton-*` names are omitted, as the spec says.

### 5.2 Applying credentials

1. Map `security` (PROTOCOL §7.2): `wpa2` → `wpa-psk`; `wpa3` → `sae`;
   `wpa2/wpa3` → `wpa-psk`; `open` → no security. libnm has no "supports
   SAE" flag, but for a `wpa-psk` profile NetworkManager itself also offers
   SAE when the driver and `wpa_supplicant` support it, which is exactly
   PROTOCOL's "`sae` if the adapter supports it, else `wpa-psk`". **To verify
   on the Pis** with a WPA2/WPA3 transition network.
2. Build one system connection, `connection.id = "Keymaker Wi-Fi"`,
   `autoconnect = yes`, `wifi.hidden` from the request, the password with
   `psk-flags = 0` (stored by NetworkManager in its root-only connection
   file, PROVISIONING §2.7). The password goes from the `Secret` straight into
   the libnm setting and the `Secret` is destroyed; the agent keeps no copy.
3. `nm_client_add_and_activate_connection2()`; record the connection's UUID
   in the provisioning state. A retry in the same session replaces the
   connection Keymaker made; connections Keymaker did not create are never
   touched (ARCHITECTURE §3.4).
4. Send `status: connecting`, then wait for the device to reach `ACTIVATED`
   or fail, at most 45 s.

**802.1X EAP-TLS** is designed, not built (PROTOCOL §17, R17; owner's decision
2026-11-30): `enterprise` networks get `unsupported_security`.

### 5.3 The signed result

| NetworkManager outcome | `reason` (PROTOCOL §7.3) |
|---|---|
| `ACTIVATED` with an IPv4 address | success: `ip`, `compute` |
| state reason `NO_SECRETS`, `SUPPLICANT_DISCONNECT` during association | `wrong_password` |
| `SSID_NOT_FOUND` | `network_not_found` |
| `IP_CONFIG_UNAVAILABLE`, DHCP failures | `no_ip` |
| no outcome within 45 s | `timeout` |
| SAE requested but not supported, enterprise or WEP | `unsupported_security` |
| anything else | `device_error` |

`gateway_reachable` comes from one ICMP echo to the router through an
unprivileged ICMP socket (`SOCK_DGRAM`, `IPPROTO_ICMP`; systemd's default
`net.ipv4.ping_group_range` allows it). No raw sockets, no capability.
`boot_id` comes from `/proc/sys/kernel/random/boot_id`, `uptime_s` from
`CLOCK_BOOTTIME`.

### 5.4 Country code

PROTOCOL §7.2 says the country sets the regulatory domain before connecting.
NetworkManager has no setting for it; it needs `NL80211_CMD_REQ_SET_REG`,
which requires `CAP_NET_ADMIN`. The regulatory domain also resets at boot, so
the agent would store the country and re-apply it at start. See §14 Q3.

### 5.5 Offline detection

In `provisioned`, the agent watches Keymaker's connection. If it stays down
for longer than the retry window (24 h, configurable in
`/etc/keymaker/compute.conf`), the state becomes `offline`. NetworkManager
keeps retrying; reconnecting returns to `provisioned`.

### 5.6 Site network requirements (R17)

What a site must provide before computes are installed, written for its IT
team (SECURITY_MODEL G14):

1. **WPA2/WPA3-Personal on a dedicated SSID or VLAN** for Teton
   devices, isolated from clinical and staff systems (client isolation, no
   route to internal networks beyond what the compute application needs).
   Every compute on it holds the same password (NetworkManager's root-only
   file), so the network must be worth no more than one compute.
2. **Per-device passphrases where the Wi-Fi offers them** (vendors call it
   identity PSK, PPSK or DPSK): the technician types each compute's own
   passphrase; nothing in Keymaker changes.
3. Never a WEP, open or shared staff network.
4. **Later: 802.1X EAP-TLS** (designed, PROTOCOL §17): each compute would join
   with its own, revocable certificate and hold no shared secret.

---

## 6. Sessions inside the agent core

* One `DeviceSession` and one `chunk::Reassembler` per connection, created
  when the session owner's first write arrives, destroyed at disconnection.
* Every reassembled message goes to `DeviceSession::handle(bytes, store, now)`.
  `SendEvent` → chunk with the connection's MTU and notify; `CloseEvent` →
  disconnect after the queued notifications (the daemon waits 500 ms before
  `Device1.Disconnect`, so they reach the central first); `RequestEvent` → scan / apply /
  finish through the adapters, answered with `reply_networks`, `reply_status`,
  `reply_result`, `reply_bye`.
* A request that arrives while another one is in progress (a second
  `set_wifi` while connecting) gets `reply_error("bad_request", …)`.
* Chunk framing errors end the session (PROTOCOL §2.4).

---

## 7. Files and persistent state

| Path | Owner, mode | Content | Written by |
|---|---|---|---|
| `/var/lib/keymaker/identity/device-id` | `keymaker`, 0600 | `3F9A2C` | `keymaker-compute enroll` or the factory; the demo identity from `teton-compute`'s postinst |
| `/var/lib/keymaker/identity/device.crt`, `device.key` | `keymaker`, 0600 | PEM certificate and PKCS#8 key; the key is written by `keymaker-compute enroll` (R18), or by the factory in the demo flow | enroll, then factory (certificate) |
| `/var/lib/keymaker/identity/device.key.uri` | `keymaker`, 0600 | instead of `device.key`: an OpenSSL store URI for a key in a TPM or token, e.g. `handle:0x81000001` (tpm2-openssl) or `pkcs11:token=…;object=…` (R5) | `enroll --key-uri` |
| `/var/lib/keymaker/identity/verifier.json` | `keymaker`, 0600 | SPAKE2+ record `{"v":1,"w0":…,"L":…}` (never the code) | same |
| `/var/lib/keymaker/attempts.json` | `keymaker`, 0600 | `{"v":1,"failures":…,"locked_until":…,"last_seen":…}` | agent |
| `/var/lib/keymaker/state.json` | `keymaker`, 0600 | `{"v":1,"state":…,"connection_uuid":…,"country":…,"pending_uuid":…,"last_result":…}` | agent |
| `/run/keymaker/state.json` | `keymaker:keymaker`, 0640 | status for the compute application (ARCHITECTURE §3.2) | agent |
| `/etc/keymaker/compute.conf` | root, 0644 | retry window, setup window, adapter and Wi-Fi interface names | administrator |

The state and runtime directories come from systemd (`StateDirectory=`,
`RuntimeDirectory=`, as `STATE_DIRECTORY` / `RUNTIME_DIRECTORY`); the agent uses
them only when they are absolute paths without `..`, else `/var/lib/keymaker`
and `/run/keymaker` (and logs `config_error`).

* **Atomic, durable writes:** write `name.tmp`, `fsync`, `rename`, `fsync` the
  directory. The attempt counter is saved this way before M3 goes out
  (PROTOCOL §6).
* **Fail closed on a damaged counter file.** Today `AttemptStore::load()`
  cannot report an error. Stage 3 changes it to return `Result<AttemptState>`;
  `DeviceSession` treats a load error exactly like a save error: it sends
  nothing derived from the record and closes (§13). A missing file means a
  factory-new counter; an unreadable or invalid one blocks every session and
  is logged until an administrator fixes or removes it.
* Identity files are read once at start; a missing or invalid identity is a
  fatal start-up error (logged, no advertising).

### 7.1 Secrets at rest, and what physical access gives away

The threat model assumes someone may get brief access to a compute, and that a
capable attacker with tools and time cannot be ruled out (SECURITY_MODEL.md §4, §11). In
the demo every secret is a plain file on the SD card, protected only by file
modes, so **whoever can read the card, or get root, gets all of the
following**:

| Item | Where | Protected by (demo) | What an attacker gains | Blast radius |
|---|---|---|---|---|
| Device private key | `identity/device.key` | `keymaker` user, 0600 | can sign results and receipts as this compute, and pass the certificate check as it | this compute |
| SPAKE2+ record (w0, L) | `identity/verifier.json` | `keymaker` user, 0600 | can play this compute's side of SPAKE2+, and test setup-code guesses offline: one 128 MiB scrypt run each, about a GPU-month for all 10^10 codes (PROTOCOL §14) | this compute |
| Site Wi-Fi password | NetworkManager's connection file, `/etc/NetworkManager/system-connections/` (the agent passes it with `NM_SETTING_SECRET_FLAG_NONE`, so NetworkManager keeps it itself, in plain text) | root, 0600 | **the site's Wi-Fi**: every compute at the site uses the same password (R17) | the whole site network |
| Attempt counter | `attempts.json` | `keymaker` user, 0600 | an older copy can be put back to undo a lockout (only useful together with root, which already gives the record) | this compute |
| Device ID, certificate | `identity/` | 0600 (not secret) | nothing: both are public, sent in every session | — |
| State | `state.json`, `/run/keymaker/state.json` | 0600 / 0640 | the compute's state and connection UUID: no secrets | — |

**Never stored on the compute:** the setup code (only its SPAKE2+ record),
anything about the person or room it serves, the technician's identity, site
profiles, other computes' keys. A fully compromised compute gives away its own
identity and the site's Wi-Fi password, nothing about anyone in the room and
nothing that unlocks another compute (apart from the Wi-Fi network, R17).

The configurator stores no secret either: receipts are signed results with
the device certificate, the CA certificate is public, and the setup code and
Wi-Fi password exist only in memory (`SecureBytes`) for the job's duration
(CONFIGURATOR.md).

**Production (designed, not built):** physical access must not be enough to
copy any of the above. In order of value:

1. **Device key in hardware**: a TPM 2.0 or a secure element (for example
   Microchip ATECC608B or NXP SE050) generates the key and signs inside the
   chip, so it can never be copied, only used while the compute runs. The key
   is generated on the device and only a certificate request leaves it (R18).
   The Raspberry Pi 5 has neither on board; an SPI TPM module or a secure
   element on I²C adds one.
2. **The SPAKE2+ record sealed to the device**: the SPAKE2+ arithmetic needs
   w0 and L as numbers, which a secure element cannot compute with, so the
   record is encrypted by the TPM, bound to the measured boot state, and only
   decrypted into memory by the agent.
3. **Encrypted storage**: the data partition (identity, NetworkManager's
   connection files, the attempt counter) encrypted with a key sealed in the
   TPM (`systemd-cryptenroll --tpm2-device`), together with signed boot, so a
   removed SD card or a modified OS image reveals nothing. This protects data
   at rest; it does not help against someone who gets root on a running
   compute.
4. **A rollback-proof attempt counter**: a TPM monotonic counter (NV index)
   next to the file, so restoring an old `attempts.json` cannot undo a lockout.
5. **No easy way in**: serial console and USB/network boot disabled, no
   button that reopens provisioning (R4), an enclosure that cannot be opened
   without tools and shows when it has been.

**Built so far (2026-11-30):** item 1 in software: `device.key.uri` lets the
agent use a key held by any OpenSSL provider (tpm2-openssl, pkcs11-provider),
loaded through `OSSL_STORE` without ever prompting, and checked against the
certificate at start; `keymaker-compute enroll --key-uri URI` makes the
certificate request with it. Creating the TPM key itself is the platform's
job (for example `tpm2_createprimary` / `tpm2_create` / `tpm2_evictcontrol`
to a persistent handle). Items 2 to 5 are platform work; §7.2 checks them.

None of this changes the protocol: the agent reads the same key, record and
counter through a different store.

### 7.2 Hardening checklist and `keymaker-compute-audit` (R19)

`sudo keymaker-compute-audit` (in `teton-compute`) checks this compute and
changes nothing. Each line is `ok`, `WARN` (weaker than production) or `RISK`
(must be fixed before deployment); exit 1 when there is any `RISK`.

| Check | `RISK` / `WARN` when | Production fix |
|---|---|---|
| Device key | a file (WARN), missing (RISK) | a TPM or secure element key (§7.1, `enroll --key-uri`) |
| Identity permissions | anything but 0700 / 0600, owner `keymaker` | reinstall the identity |
| Demo identity | `Teton-3F9A2C` installed | `keymaker factory personalize` |
| TPM | none present (WARN) | an SPI TPM module or secure element |
| Encrypted storage | `/var/lib/keymaker` not on a `crypt` device | LUKS with the key sealed in the TPM (`systemd-cryptenroll --tpm2-device`) |
| Serial console / login | `console=serial0…` on the kernel line, or a `serial-getty` running | remove from `cmdline.txt`, mask `serial-getty@` |
| Boot order (Raspberry Pi) | `BOOT_ORDER` allows USB or network boot | SD (or NVMe) only, `rpi-eeprom-config --edit` |
| Signed boot (Raspberry Pi) | `SIGNED_BOOT` not set (WARN) | Raspberry Pi secure boot with a customer key |
| SSH | password login allowed (WARN) | keys only, or no SSH |
| Wi-Fi | a shared WPA-Personal password (WARN) | an isolated SSID or VLAN (§5.6); later 802.1X EAP-TLS (PROTOCOL §17) |

The enclosure (storage and ports reachable only with tools, tamper-evident)
is physical and outside what software can check.

---

## 8. Status interface for the compute application

As designed in ARCHITECTURE §3, implemented with GDBus:

* service `com.example.Keymaker1` (demo name) on the system bus, object
  `/com/example/Keymaker1`, properties `State`, `DeviceId`, `SessionActive`,
  `SetupWindowOpen`, `LastResult`, `Version`; standard `PropertiesChanged`;
  methods `Reset()` and `OpenSetupWindow()`;
* `/run/keymaker/state.json`, replaced atomically on every change;
* `keymaker-provisioned.target`, started through systemd's D-Bus API when the
  compute becomes provisioned and at boot if it already is;
* journal fields `KEYMAKER_EVENT` on every entry, `KEYMAKER_STATE` (the
  lifecycle state) on every agent entry, `KEYMAKER_OUTCOME` on results:
  `journalctl KEYMAKER_EVENT=result` lists every provisioning outcome.

`Reset()` and `OpenSetupWindow()` are allowed for root and the
`keymaker-admin` group (D-Bus policy), and the agent checks the caller's user ID again
(`GetConnectionUnixUser`). Status reads are allowed for root and the
`keymaker` group.

---

## 9. Privileges and sandboxing

The service runs as user `keymaker` (created with `systemd-sysusers`), which
needs exactly:

| Access | Granted by |
|---|---|
| BlueZ on the system bus (`org.bluez`) | membership of the `bluetooth` group, which BlueZ's D-Bus policy allows |
| NetworkManager: add/modify/delete system connections, control the Wi-Fi device, request scans | a polkit rule for user `keymaker` only, limited to `org.freedesktop.NetworkManager.settings.modify.system`, `.network-control`, `.wifi.scan`, `.enable-disable-wifi` |
| Starting `keymaker-provisioned.target` | a polkit rule for `org.freedesktop.systemd1.manage-units` limited to that one unit |
| Owning `com.example.Keymaker1` | the package's D-Bus policy file |
| Setting the regulatory domain (only if Q3 keeps the country code) | `AmbientCapabilities=CAP_NET_ADMIN` |

systemd sandboxing on top: `ProtectSystem=strict`, `ProtectHome=yes`,
`PrivateTmp=yes`, `NoNewPrivileges=yes`, `StateDirectory=keymaker`,
`RuntimeDirectory=keymaker`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
AF_NETLINK`, `SystemCallFilter=@system-service`, `MemoryDenyWriteExecute=yes`,
`CapabilityBoundingSet=` (empty, or `CAP_NET_ADMIN` only for Q3).

---

**When bluetoothd or NetworkManager restarts**, it forgets the GATT
application, advertisement, pairing agent and device handles the agent
registered. The unit has `PartOf=bluetooth.service NetworkManager.service`,
so a restart of either restarts the agent; and if either leaves the system
bus without a restart (a crash), the agent exits with an error and
`Restart=on-failure` brings it back. Either way it registers everything again
from its persisted state.

**If the status name cannot be taken at startup** (the D-Bus policy is not
loaded yet, or a second agent runs), the agent exits with an error before
registering anything with bluetoothd, and systemd retries five seconds later.
It never runs without its status service. `postinst` reloads the D-Bus
configuration before starting the agent, because dpkg runs the dbus reload
trigger only after `postinst`; the first Pi install hit exactly that race.

## 10. Command line

| Command | Does |
|---|---|
| `keymaker-compute run` | the daemon (started by systemd) |
| `keymaker-compute status` | prints the state through the D-Bus service; needs root or the `keymaker` or `keymaker-admin` group (`sudo usermod -aG keymaker-admin pi`, then log in again). Anyone else gets "not allowed" |
| `keymaker-compute reset` | calls `Reset()`; needs root or `keymaker-admin` |
| `keymaker-compute open-window` | calls `OpenSetupWindow()`: opens the setup window of an unprovisioned compute; needs root or `keymaker-admin` |
| `keymaker-compute enroll --device-id ID [--key-uri URI] [--out FILE]` | R18: makes this compute's key (a new file key, or the given TPM / token key), writes `device-id` and `device.key` or `device.key.uri`, prints the certificate request for `keymaker factory personalize --csr`; refuses if an identity exists |
| `keymaker-compute-audit` | §7.2: read-only hardening report; exit 1 on any `RISK` |

---

## 11. Logging

Journal only, through `sd_journal_send` with the structured fields above.
Never logged: the password, the setup code, anything from the identity files,
record contents. Logged: state changes, session start and end with the
reason, the result `reason`, attempt counter changes, lockouts.

---

## 12. Testing

| Level | What | Where |
|---|---|---|
| Agent core | `tests/unit/test_compute.cpp` (25 tests): lifecycle, one-session rule (second central refused without a notification), timers, overlapping requests, Wi-Fi timeout, offline and back, reset keeps the attempt counter, damaged state file; Stage 4: commit only on `finish`, rollback after the fail-safe and after a reboot, reconnect with `get_result` then `finish`, `finish` without a fetched result does not commit, `no_result`, a new `set_wifi` replaces the pending connection, the setup window closes after 15 minutes, a session is not cut short, `OpenSetupWindow` only while unprovisioned, a pending result keeps the window open; driven by a real `ConfiguratorSession` through real chunking, with BlueZ and NetworkManager played by the test | CI, every sanitizer preset |
| Files | `tests/unit/test_compute_files.cpp` (7 tests): atomic writes and modes, damaged and missing counter / state files fail closed, identity loading, key readable by others refused | CI, every sanitizer preset |
| Core | `CorrectCodeIsRefusedWhenTheAttemptCounterCannotBeRead` | CI |
| Status service | `tests/unit/test_status_service.cpp` (2 tests) on a private bus under `dbus-run-session`: properties (including `SetupWindowOpen`), state file mode, `Reset()` and `OpenSetupWindow()` refused for a normal user and allowed for root | CI (not under TSan: GDBus's worker thread is in uninstrumented GLib) |
| Python client vs C++ agent | `Compute.PythonConfiguratorOverSim`: `tests/hw/provision.py` (the hardware test client, on the Python reference) provisions the real agent in `tests/sim/sim_compute.cpp` over the simulated link: handshake, scan, wrong then right password, signed results verified, bye, provisioned | CI, every preset with python3-cryptography |
| Packages | build both `.deb` packages in Ubuntu 24.04 and Debian 13 containers; install `teton-compute` (user and groups, files in place, demo identity installed 0600 for `keymaker`, an existing identity left alone, unit file valid) and `keymaker` (the installed `keymaker-provision` provisions the agent over the simulated link); remove both | CI builds and inspects them; install and remove in the containers used during development |
| BlueZ and NetworkManager adapters | real hardware only | two Pis (§12.1) |

The Python client reuses `tests/vectors/spake2plus.py` and the record code in
`tests/vectors/generate.py`, so it is a second, independent implementation of
the configurator side talking to the C++ compute over a real radio. The
`keymaker` package installs it as `keymaker-provision` (§13.1). The
`teton-compute` package installs a common demo identity, so the compute is
ready to provision straight after installation; `keymaker factory personalize`
makes a unique identity with its own code (CONFIGURATOR.md §6).

### 12.1 Hardware test on two Pis

Pi A is the Teton compute, Pi B the Keymaker provisioning device. Both on
Raspberry Pi OS 13; neither needs a copy of this repository. You need a Wi-Fi
network Pi A can reach. Both packages come from the CI artifact
`keymaker-packages-debian13-arm64` of the run for your commit.

On **Pi A** (compute):

```bash
sudo apt install ./teton-compute_0.2.0~debian13_arm64.deb       # also installs the demo identity
systemctl status keymaker-compute                               # active (running)
keymaker-compute status                                        # State 'unprovisioned' (as root or keymaker group)
journalctl -u keymaker-compute -f                              # leave running
```

Optional dry run first, on any Linux machine with a build: `ctest -R
PythonConfiguratorOverSim` runs the same client against the real agent over
the simulated link, so a problem in the client shows up before the Pis.

On **Pi B** (provisioning device):

> **BLE MIDI on desktop images.** Desktop PipeWire offers a BLE MIDI
> service, and bluetoothd's MIDI plugin connects to every MIDI service it
> meets. On the compute that plugin's encrypted read collided with the
> configurator's pairing (Stage 3 hardware test: first the INFO read was never
> sent, later the link dropped mid-pairing). The compute's bluetoothd now runs
> with `--noplugin=midi` (§4.2), so stopping PipeWire on Pi B should no longer
> be needed; if pairing still fails, `systemctl --user stop pipewire.socket
> pipewire wireplumber` on Pi B rules it out.

```bash
sudo apt install ./keymaker_0.2.0~debian13_all.deb              # pulls in python3-bleak, python3-dbus-fast, python3-cryptography
keymaker-provision --label 'TETON:1;ID=3F9A2C;CODE=4821390756;' \
    --ssid <your network> --security wpa2 --country GB --wrong-password-first
```

Expected: the client prints each step and ends with `OK: Teton-3F9A2C joined
<network> with IP …`; Pi A's journal shows the session and the result; then
on Pi A `keymaker-compute status` says `provisioned`, `bluetoothctl show`
says `Powered: no`, and `nmcli connection show` lists "Keymaker Wi-Fi".

Then check, and report:

1. **Wrong setup code:** run the client with `CODE=0000000000` (ten digits;
   an 8-digit code is refused by the client before it connects): "the setup code
   does not match"; repeat five times, the sixth gets `locked_out`.
2. **Second configurator:** while a session runs, start a second client (or
   `bluetoothctl connect`) from another device: it is refused, the first
   session completes.
3. **Bonding (§14 Q4, answered):** pairing succeeds with Pi B left at its
   default (bondable), and after the session `bluetoothctl devices Paired`
   lists nothing on either Pi. The first test, with the compute not bondable,
   failed with `AuthenticationFailed`.
4. **WPA2/WPA3 transition network:** whether `--security wpa2/wpa3` joins it
   with SAE (`nmcli -f 802-11-wireless-security connection show "Keymaker Wi-Fi"`).
5. **Reset:** `sudo keymaker-compute reset` on Pi A: advertising again,
   "Keymaker Wi-Fi" deleted, and `/var/lib/keymaker/attempts.json` unchanged.

---

## 13. Changes to existing code and documents

| Change | Where |
|---|---|
| `AttemptStore::load()` returns `Result<AttemptState>`; a load error fails closed like a save error (done) | `core/include/keymaker/device.hpp`, `core/src/device.cpp`, tests |
| Busy handling (§4.3) (done) | `docs/PROTOCOL.md` §2.3 and the pre-release note, `compute/src/agent.cpp` |
| Binding decision: GDBus instead of sdbus-c++ (done) | `CLAUDE.md` |
| `compute/`: agent core (builds everywhere) and the daemon, which needs gio ≥ 2.80, libnm ≥ 1.46 and libsystemd ≥ 255 through pkg-config (`-DKEYMAKER_COMPUTE_DAEMON=OFF` to skip) (done) | `CMakeLists.txt`, `compute/CMakeLists.txt` |
| CI installs `pkgconf libglib2.0-dev libnm-dev libsystemd-dev`; hardening check on the daemon; new `compute-deb` job (done) | `.github/workflows/ci.yml` |
| `.deb` packages and SBOMs (§13.1) (done) | `packaging/`, `scripts/make-sbom.py` |
| Code flow diagrams for the agent (done) | `docs/CODE_FLOW.md` |

### 13.1 Packages and SBOM

Two packages, one per device (owner's decision, 2026-11-28), built from the
same tree with CPack's DEB generator (one component each):

| Package | Device | Architecture | Contents |
|---|---|---|---|
| `teton-compute` | the Teton compute | amd64, arm64 | the agent and everything below, plus the common demo identity |
| `keymaker` | the provisioning device | `amd64`, `arm64` (per distribution); also an Arch Linux package (x86_64, `packaging/arch/PKGBUILD`) | `keymaker`, the C++ configurator (wizard, JSON mode, `--loop`, `verify-receipts`, `export-csv`, `factory personalize`; `docs/CONFIGURATOR.md`), `keymaker-gui` (GTK 4 technician GUI, CONFIGURATOR §10) with two menu entries, and `keymaker-provision`, the Python hardware-test client with its own BlueZ agent, the Python reference it imports, the demo CA; depends on `bluez`, the shared libraries found by `dpkg-shlibdeps`, `python3`, `python3-cryptography`, `python3-bleak`, `python3-dbus-fast`, recommends `python3-gi`, `gir1.2-gtk-4.0` (docs/RELEASE.md) |

**Demo identity (`teton-compute`).** The package carries one identity that is
the same on every compute: device ID `3F9A2C`, the public vector certificate
and key from `tests/vectors/`, and the SPAKE2+ record for setup code
`48213-90756` (taken from the reference vectors at build time, so nothing is
derived on the compute). They sit in `/usr/share/teton-compute/demo-identity/`
readable by root only, and `postinst` copies them to
`/var/lib/keymaker/identity/` (0600, owner `keymaker`) only if no identity is
there yet, so it never overwrites one. Removing the package leaves
`/var/lib/keymaker/` alone. Two computes with the demo identity would both
advertise `Teton-3F9A2C`, so provision one at a time.

**In production every compute is unique.** The factory generates a key pair,
a certificate for the compute's own ID and a random setup code per device,
and writes them, with the SPAKE2+ record, to `/var/lib/keymaker/identity/`
(`keymaker factory personalize`, Stage 4; PROVISIONING.md §1.1). A production
`teton-compute` package ships no identity: a shared key would let anyone with
one compute impersonate all of them, and a shared code would let anyone with
one label provision every compute.

`teton-compute` in detail:

* Dependencies from `dpkg-shlibdeps`.
* **One package per distribution and architecture:** Ubuntu 24.04 and
  Debian 13, each amd64 and arm64. A package built on Debian 13 does not run
  on Ubuntu 24.04 (newer glibc). Each C library also decides what the kernel
  enforces: Debian 13 arm64 builds get BTI/PAC, Ubuntu 24.04 x86 builds get
  CET, the other two combinations only have the instructions in Keymaker's
  code (CODE_WALKTHROUGH §16.2, §19). The Debian 13 builds run
  in a `debian:trixie` container on the GitHub runners.
* Contents: `/usr/bin/keymaker-compute`, the systemd service and target, the
  sysusers entry (user `keymaker`, group `keymaker-admin`, `keymaker` in
  `bluetooth`), the D-Bus policy, the polkit rule, the `bluetooth.service`
  drop-in and `bluetooth-main.conf` (in `/usr/share/teton-compute/`),
  `/etc/keymaker/compute.conf` (a conffile), the demo identity, and this document. The state and runtime directories come from
  systemd's `StateDirectory=` / `RuntimeDirectory=`.
* The service has `ConditionPathExists=/var/lib/keymaker/identity/device-id`:
  without an identity (a production install before personalisation), it
  does not start (no restart loop).
* The program, service, user and paths inside the package keep their
  `keymaker` names (`keymaker-compute`, user `keymaker`, `/var/lib/keymaker`):
  they are Keymaker's agent running on the Teton compute.
* SBOM: SPDX 3.0.1 JSON-LD from `scripts/make-sbom.py` (an `SpdxDocument` with one build `software_Sbom`; `dependsOn` with runtime or build scope, `hasOptionalDependency`, package URLs, the package SHA-256 and declared licence), validated in CI with `spdx3-validate`, run on the build machine
  so it records the exact versions of the linked and compiled-in libraries,
  plus the package's SHA-256; uploaded next to each `.deb` as a workflow
  artifact. The `keymaker` package's SBOM lists its runtime dependencies only
  (nothing is compiled in). Release builds are attested with Sigstore build
  provenance and listed in `SHA256SUMS` (Stage 6, `docs/RELEASE.md`).

---

## 14. Design decisions (owner, 2026-11-28: all as recommended)

| # | Question | Decision |
|---|---|---|
| Q1 | Replace "second connection receives `error/busy`" with §4.3 (no advertising during a session, pairing refused, ATT error and INFO `busy`)? This changes PROTOCOL §2.3 | Yes: the current wording cannot be implemented on BlueZ without disturbing the active session |
| Q2 | Ship the `bluetooth.service` drop-in that makes `bluetoothd` use Keymaker's config (Secure Connections on, key size 16) for the whole compute? | Yes: it is a dedicated compute, and the alternative is editing a file owned by the `bluez` package |
| Q3 | Keep the country code? It needs `CAP_NET_ADMIN` and netlink code (libnl or raw generic netlink), and re-applying at boot | Keep it, with raw generic netlink (no new library), only `NL80211_CMD_REQ_SET_REG` |
| Q4 | If the kernel refuses pairing from a central that asks to bond while the compute is not bondable: allow bonding during a session and remove the pairing at every disconnection? | Yes, as the fallback. **Settled by the Pi test (2026-11-29):** the kernel refuses (`AuthenticationFailed` on the configurator), so the compute is bondable while unprovisioned, removes every bond at disconnection and at startup, and the test client removes the compute after each session (PROTOCOL §2.5) |
| Q5 | Should `Reset()` keep the attempt counter? | Keep it: otherwise reset plus five guesses, repeated, bypasses the lockout for anyone who can call `Reset()` |
| Q6 | Build packages for both Ubuntu 24.04 and Debian 13 (four `.deb` files)? | Yes (§13.1) |

### 14.1 Two-Pi hardware test results (2026-11-29)

Two Raspberry Pi 5s on Raspberry Pi OS 13, packages from CI, a real
WPA3-Personal network.

| Check | Result |
|---|---|
| Wrong setup code ×5, then a sixth try | "setup code does not match" five times (certificate verified each time), then `locked_out` with `retry_after` |
| WPA3-Personal (SAE) | Joined: NetworkManager used `key_mgmt SAE FT-SAE`, `ieee80211w 2` (PMF required) |
| Wrong Wi-Fi password, then the right one | Signed `wrong_password` (SAE shows it as an association failure, mapped correctly), retry in the same session, signed `ok` with IP and reachable router |
| Finish | `bye` received; Bluetooth off afterwards |
| No bond kept (Q4) | `bluetoothctl devices Paired` empty on both Pis after the session |
| Reset | "Keymaker Wi-Fi" deleted, back to `unprovisioned`, attempt counter kept |
| After a compute reboot | Provisioning still works (needs `SecureConnections = on`, see below) |
| MTU | Client uses the negotiated 517 |

Found and fixed during the test (each in PROTOCOL.md, code and docs):

| Problem | Cause | Fix |
|---|---|---|
| Pairing refused | Linux refuses a bonding request on a non-bondable peripheral | Bondable while unprovisioned; bonds removed at disconnection and startup (Q4) |
| Pairing waited for a click | The configurator desktop's agent (DisplayYesNo) handled the confirmation | The client registers its own NoInputNoOutput agent |
| Status name not owned | The dpkg D-Bus trigger runs after postinst | postinst reloads D-Bus; the daemon fails fast |
| Compute never saw the connection | A new device arrives in `InterfacesAdded`, already connected | Watch `InterfacesAdded` too |
| Certificate in M2 corrupted | An ATT value is at most 512 bytes; BlueZ truncates silently | Chunks capped at 512 bytes (PROTOCOL §2.4) |
| INFO read stalled, later the link dropped mid-pairing | bluetoothd's MIDI plugin on the compute read the configurator's PipeWire MIDI service and sent a security request | `bluetoothd --noplugin=midi` |
| `finish` failed, bond left behind | Bluetooth powered off inside the write handler; `RemoveDevice` refused on a powered-off adapter | Power-off 1.5 s after `bye`, every device removed first |
| Every Just Works link dropped after a reboot | Secure Connections Only mode admits only authenticated pairing; bluetoothd applies `only` only on a fresh adapter | `SecureConnections = on` (owner's decision, option A; PROTOCOL §2.5, §15) |
| Advertising never resumed after some resets | Re-registering a registered GATT app gave `AlreadyExists`, taken as failure | Skip registration when already registered |

Still open: the reset-twice-then-reboot recheck on the final build, and the
full check on Arch.
