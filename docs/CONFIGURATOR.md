# The configurator: `keymaker` (Stage 4)

`keymaker` is the program a technician runs on a laptop or Raspberry Pi to give
a Teton gateway its Wi-Fi network. It is the provisioning-device side of
PROTOCOL.md, built on the same `keymaker_core` as the gateway. The front-end
design is in ARCHITECTURE.md §2; this document describes how it is built.

| Part | Where | Job |
|---|---|---|
| Provisioning engine | `cli/src/engine.cpp` | one complete job: find, connect, pair, handshake, network, `set_wifi`, signed result, `finish`; reconnect and confirm when the link drops |
| Message catalogue | `cli/src/catalogue.cpp` | every failure code → the technician's text; receipts |
| Radios | `cli/include/keymaker/cli/radio.hpp` | `BluezRadio` (`cli/bluez/`, GDBus) on a real adapter, `SimRadio` on the simulated link |
| Program | `cli/main.cpp` | the wizard, `--json`, `factory personalize` |
| Factory | `core/src/factory.cpp` | a complete identity per gateway (certificate issuing needs OpenSSL, so it lives in the core) |

---

## 1. Using it

```
$ keymaker
keymaker: Wi-Fi setup for Teton gateways
Scan the gateway label, or type ID and code (3F9A2C 12345-67890):
  Looking for Teton-3F9A2C ... found
  Checking it is a genuine Teton gateway ... ok

  The gateway can see:
    1) Shrirang  (strong, wpa3)
    2) Shrirang2G  (fair, wpa2)
  Join which network? [1-2, Enter to cancel]  1
  Wi-Fi password for Shrirang:
  Connecting to Shrirang ...

✔ Teton-3F9A2C is online on Shrirang, IP 192.168.0.22.
  Receipt saved: /home/pi/.local/share/keymaker/receipts/3F9A2C-1795950345.json
```

* The label is typed or scanned (a USB 2D barcode scanner types the
  `TETON:1;ID=…;CODE=…;` text) without echo, because it holds the setup code.
* `--ssid`, `--security`, `--country`, `--hidden` skip the questions they
  answer. A site profile replaces them in Stage 5.
* **Secrets are never arguments or environment variables**: other local users
  can read both through `/proc`. There is no `--label` or `--psk`; the test
  suite checks that they are refused.

| Option | Meaning |
|---|---|
| `--json` | JSON mode (§3) |
| `--ssid SSID`, `--security wpa2\|wpa3\|wpa2/wpa3\|open`, `--country CC`, `--hidden` | the network, if known in advance; otherwise chosen from what the gateway sees |
| `--receipts DIR` | where receipts go (default `$XDG_DATA_HOME/keymaker/receipts`, else `~/.local/share/keymaker/receipts`) |
| `--ca FILE` | trust anchor (default the installed demo CA) |
| `--adapter hciN` | Bluetooth adapter (default the first) |
| `--sim PORT` | use simulated gateways on these localhost ports instead of Bluetooth (tests, demos) |

Exit codes: **0** the gateway is online and confirmed; **1** failed; **2**
usage; **3** joined but not confirmed (§2.3).

## 2. The engine

`Engine::run(job, ui)` (`cli/src/engine.cpp`) is ARCHITECTURE §2.1's
provisioning engine. It never prints, and no event carries a secret.

### 2.1 One job

1. `Radio::find`: wait up to 20 s for `Teton-<ID>` advertising the Keymaker
   service. Not found → `not_found`, whose text tells the technician about the
   15-minute setup window (PROTOCOL §2.1).
2. `open_session`: connect, pair, read INFO (`busy` → stop, PROTOCOL §2.3),
   then the handshake through `ConfiguratorSession` (scrypt runs here). The
   certificate, signature and SPAKE2+ checks are the core's; the engine only
   turns their errors into catalogue codes.
3. `pick_network`: `scan`; the job's SSID, or `Ui::choose_network`. The
   security type comes from the scan unless given.
4. `join`: `Ui::password`, `set_wifi`, wait (status updates skipped) for the
   signed result. A failure (`wrong_password`, `network_not_found`, …) is shown
   with `WifiFailed`, and `Ui::retry` decides whether to try again in the same
   session.
5. `finish`, then wait 10 s for `bye`: the gateway commits only on `finish`
   (PROTOCOL §7.4), so `bye` is the confirmation.

### 2.2 Events and questions

| Event | Carries |
|---|---|
| `Scanning` / `Found` | device ID; signal strength |
| `Authenticating` / `Authenticated` | device ID once the gateway proved it is genuine and holds the label's code |
| `Connecting` | SSID |
| `WifiFailed` | the failure (code, SSID); `retry` follows |
| `Reconnecting` | the link dropped before `bye` |

| Question (`Ui`) | Answer |
|---|---|
| `choose_network(networks)` | an SSID, or nothing to cancel |
| `password(ssid)` | a `Secret`, or nothing to cancel |
| `retry(failure)` | yes / no |

The result is an `Outcome`: success with the verified receipt, whether it was
**confirmed**, or a `Failure` with its code.

### 2.3 When the link drops (PROTOCOL §7.4, §7.6)

If `bye` does not arrive, the engine does not report plain success:

1. `Reconnecting`, then look for the gateway again.
2. **Still advertising** → it holds a pending join: connect, handshake again
   (the right code clears the attempt counter), `get_result`, which re-signs
   the result for the new session, then `finish`. `bye` → confirmed, with the
   new receipt. `no_result` → `rolled_back`.
3. **No longer advertising** → it most likely committed and only the `bye` was
   lost: success, **not confirmed** (exit code 3), and the wizard says so.
4. Three attempts fail → `unconfirmed`: the gateway rolls back after its
   5-minute fail-safe unless keymaker reaches it.

The engine tests run both cases against the real agent (§6).

## 3. JSON mode (ARCHITECTURE §2.3)

`keymaker --json` speaks JSON Lines: one event per line on stdout, one answer
per line on stdin, every line with `"v":1`. It is how scripts drive the
configurator and the seam a GUI plugs into later.

```
→ {"v":1,"event":"need_label"}
← {"v":1,"answer":"label","label":"TETON:1;ID=3F9A2C;CODE=4821390756;"}
→ {"v":1,"event":"scanning","device_id":"3F9A2C"}
→ {"v":1,"event":"found","device_id":"3F9A2C","rssi":-58}
→ {"v":1,"event":"authenticating"}
→ {"v":1,"event":"authenticated","device_id":"3F9A2C"}
→ {"v":1,"event":"choose_network","networks":[{"ssid":"Shrirang","signal":82,"security":"wpa3"}]}
← {"v":1,"answer":"network","ssid":"Shrirang"}
→ {"v":1,"event":"need_password","ssid":"Shrirang"}
← {"v":1,"answer":"password","psk":"…"}
→ {"v":1,"event":"connecting","ssid":"Shrirang"}
→ {"v":1,"event":"wifi_failed","code":"wrong_password","message":"The Wi-Fi password for \"Shrirang\" was rejected.","ssid":"Shrirang"}
→ {"v":1,"event":"need_retry","code":"wrong_password",…}
← {"v":1,"answer":"retry","retry":true}
→ {"v":1,"event":"succeeded","device_id":"3F9A2C","ssid":"Shrirang","ip":"192.168.0.22","confirmed":true,"receipt":"…/3F9A2C-1795950345.json"}
```

| Event | Fields |
|---|---|
| `need_label` | answer `label` |
| `scanning`, `found`, `authenticating`, `authenticated`, `connecting`, `reconnecting` | as in §2.2 |
| `choose_network` | `networks` (`ssid`, `signal` 0–100, `security`); answer `network` with `ssid`, anything else cancels |
| `need_password` | `ssid`; answer `password` with `psk` |
| `wifi_failed`, `need_retry` | `code`, `message`, `ssid`; after `need_retry` answer `retry` with `retry: true/false` |
| `succeeded` | `device_id`, `ssid`, `ip`, `confirmed`, `receipt` (path) |
| `failed` | `code`, `message`, and `attempts_left` / `retry_after` when known |

**Driving it from a shell:** keep the password off the command line, where
it would land in the shell history and briefly in `/proc`:

```bash
read -rs PSK
printf '%s\n' '{"v":1,"answer":"label","label":"TETON:1;ID=3F9A2C;CODE=4821390756;"}' \
  "{\"v\":1,\"answer\":\"password\",\"psk\":\"$PSK\"}" | keymaker --json --ssid Shrirang --security wpa3
unset PSK
```

A real script reads the password from a protected file or a secret store and
writes the answer line itself.

**No secrets in events.** The code and the passwords arrive only on stdin and
never appear on stdout; the program wipes its copies of answer lines after
parsing. The end-to-end test checks the whole stdout and the receipt for the
code and both passwords (§6).

## 4. The message catalogue and receipts

`cli/src/catalogue.cpp` holds one table: every failure code and the text the
technician reads, with `{id}`, `{ssid}`, tries left and minutes filled in. The
wizard and JSON mode both use it, so they say the same thing; a test checks
that every code has text with no unfilled placeholder.

| Code | Text (abridged) |
|---|---|
| `not_found` | not advertising; it accepts setup for 15 minutes after power-on |
| `busy` | being set up by someone else |
| `auth_failed` | wrong setup code, N tries left |
| `locked_out` | too many wrong codes; a new try in M minutes |
| `wrong_device` / `not_genuine` | not the gateway on the label / could not prove it is genuine: report it |
| `wrong_password`, `network_not_found`, `no_ip`, `timeout`, `unsupported_security`, `invalid_credentials` | the Wi-Fi outcome, naming the SSID |
| `rolled_back` / `unconfirmed` | the confirmation did not arrive in time (PROTOCOL §7.4) |
| `connect_failed`, `link_lost`, `protocol`, `version`, `cancelled` | radio and protocol trouble |

**Receipts.** Every success writes `<receipts>/<ID>-<unix time>.json` (never
overwriting one): the signed result body, the signature, the transcript hash
and the device certificate, base64. That is everything `verify_receipt`
needs to check it again offline; `keymaker verify-receipts` (Stage 5) does
that for a whole directory. A receipt holds no secret.

## 5. Bluetooth on BlueZ (`cli/bluez/bluez_radio.cpp`)

* **A private D-Bus connection and main context.** The radio opens its own
  connection to the system bus and pushes its own `GMainContext`. Signals and
  calls to our agent are dispatched only while the radio waits, on the same
  thread, so there is no locking.
* **Every call to bluetoothd is asynchronous.** bluetoothd calls back into our
  pairing agent during `Pair`, which a synchronous call would deadlock.
* **find:** `SetDiscoveryFilter` (LE, the Keymaker service UUID), then
  `StartDiscovery`, then poll for `Teton-<ID>` with an RSSI. A cached device
  with no RSSI is not advertising now.
* **connect:**
  - register our pairing agent;
  - `Device1.Connect`, and wait for `ServicesResolved`;
  - `Device1.Pair` (Just Works);
  - find the RX, TX and INFO characteristics, and take the MTU BlueZ
    negotiated (usually 517) from the RX characteristic;
  - `StartNotify` on TX.
* **Our pairing agent** (`NoInputNoOutput`) is the default agent only while a
  connection is open:
  - it accepts Just Works confirmation **only for the gateway being
    provisioned**;
  - it refuses `AuthorizeService`, every PIN and passkey request, and every
    other device.
  
  The Stage 3 Python client accepted any device during its session; this
  closes that gap.
* **No bond kept:** closing the connection stops notifications, disconnects
  and calls `Adapter1.RemoveDevice` (PROTOCOL §2.5).
* **Private addresses** (PROTOCOL §2.5, "configurators SHOULD use resolvable
  private addresses") are a setting of the technician's bluetoothd, not of a
  program: set `Privacy = device` in `/etc/bluetooth/main.conf` on technician
  machines. The `keymaker` package does not change the system's Bluetooth
  configuration, unlike `teton-gateway` on a dedicated gateway.
* **Not verified yet:** that the link used LE Secure Connections (PROTOCOL
  §15). The key type is visible only to root (the kernel's management
  interface); it stays a Stage 7 item, with the `btmon` evidence.

## 6. Factory personalization (`keymaker factory personalize`)

```
keymaker factory personalize --ca-cert ca.crt --ca-key ca.key --counter ids.txt --out identities/
```

Per PROVISIONING §1.1 and the owner's decision of 2026-11-29 (the factory
generates everything), for each gateway it writes `identities/<ID>/`:

| File | Mode | Content |
|---|---|---|
| `device-id` | 0600 | the allocated ID |
| `device.crt` | 0644 | certificate for `Teton-<ID>`, the profile `cert.cpp` checks (CA:FALSE, digitalSignature, clientAuth, P-256), random 63-bit serial, 10 years |
| `device.key` | 0600 | the P-256 key, PKCS#8, written from OpenSSL's secure heap |
| `verifier.json` | 0600 | the SPAKE2+ record `(w0, L)`: never the code |
| `label.txt` | 0600 | the label text `TETON:1;ID=…;CODE=…;` and `12345-67890` |

* **IDs are allocated, never random:** `--counter FILE` holds the next ID,
  incremented under an exclusive `flock`, so stations sharing the file never
  hand out the same ID (random 6-hex IDs collide after about 4 800 units).
  `--device-id` gives one explicitly.
* **The code is drawn uniformly from the OS CSPRNG** (`SetupCode::random`,
  rejection sampling) and appears only in `label.txt`: never on stdout.
* The command prints where to copy what: the four identity files to the
  gateway's `/var/lib/keymaker/identity/` (owner `keymaker`, 0600), and the
  label for printing. **Then delete the directory from the station.**
* The CA key must match the CA certificate, and the certificate must be a CA;
  both are checked before anything is generated.

## 7. Tests

| Test | What |
|---|---|
| `tests/unit/test_engine.cpp` (9) | the engine against the **real gateway agent** on its own thread behind a simulated radio: happy path with a verifiable receipt (no password or code in it), wrong code, lockout, not found, wrong password then retry, choosing a network, link lost before `finish` (reconnect, `get_result`, `finish`), `bye` lost after commit (success, not confirmed), every catalogue code has text |
| `tests/unit/test_factory.cpp` (4) | codes are 10 uniform digits; a personalized identity loads through the gateway's `load_identity`, passes `verify_device_cert` for its ID only, and completes a real SPAKE2+ handshake with its own label's code (and not with another); two identities share nothing; bad input refused |
| `Cli.EndToEnd` (`tests/cli/run_cli_e2e.py`) | the `keymaker` binary: JSON mode against `keymaker_sim_gateway` (wrong password retried, receipt written, **no secret anywhere on stdout or in the receipt**); `factory personalize` with a counter, the sim gateway loading that identity, `keymaker --json` provisioning it with the code from `label.txt`; secret-carrying arguments refused |
| BlueZ radio | real hardware only: the two-Pi run (§8) |

## 8. Hardware test (two Pis)

On Pi B, with the new `keymaker` package:

```bash
keymaker                                   # wizard: scan or type the label, pick the network
keymaker --ssid Shrirang --security wpa3   # network given: only the label and password asked
```

Check:

1. The wizard reaches "✔ … is online" and saves a receipt; Pi A logs
   `state provisioned`.
2. `bluetoothctl devices Paired` is empty on both Pis afterwards.
3. A wrong code shows "Wrong setup code, N tries left".
4. After 15 idle minutes on Pi A, `keymaker` reports `not_found` with the
   setup-window hint; `sudo keymaker-gateway open-window` makes it work again.
5. `--json` from a script behaves like §3.
6. On a test gateway: `keymaker factory personalize` an identity, install it
   on Pi A (§6), restart `keymaker-gateway`, and provision with the new
   `label.txt`.

### 8.1 Results (2026-11-29)

All checks passed on two Raspberry Pi 5s (Raspberry Pi OS 13), packages from
CI, WPA3-Personal network. The BlueZ radio worked on its first hardware run.

| Check | Result |
|---|---|
| Wizard | scan, pairing, genuine-gateway check, network list (signal and security), WPA3 join, `✔ … is online`, receipt saved |
| Network given (`--ssid --security --country`) | only the label and password asked; a wrong password is reported and retried |
| Wrong setup code | `✘ Wrong setup code…` (the configurator detects the mismatch from the gateway's SPAKE2+ confirmation) |
| No bond kept | `bluetoothctl devices Paired` empty on both Pis afterwards |
| Setup window closed | `not_found` with the 15-minute hint; `keymaker-gateway open-window` makes it work again |
| JSON mode | full event sequence, `confirmed: true`, exit 0, no code or password in the events |
| Factory identity | `factory personalize` output installed on the gateway, provisioned with its own `label.txt` |
| Reboot during the fail-safe | `rolled_back reboot before finish`, connection deleted |

Lesson from the run: the label is typed without echo, so a typo shows up
only as a refused format or a wrong code (which counts as an attempt). Echoing
the parsed device ID back would help; not done yet.
