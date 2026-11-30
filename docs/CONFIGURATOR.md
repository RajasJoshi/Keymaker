# The configurator: `keymaker` (Stages 4 and 5)

`keymaker` is the program a technician runs on a laptop or Raspberry Pi to give
a Teton compute its Wi-Fi network. It is the provisioning-device side of
PROTOCOL.md, built on the same `keymaker_core` as the compute. The front-end
design is in ARCHITECTURE.md §2; this document describes how it is built.

| Part | Where | Job |
|---|---|---|
| Provisioning engine | `cli/src/engine.cpp` | one complete job: find, connect, pair, handshake, network, `set_wifi`, signed result, `finish`; reconnect and confirm when the link drops |
| Message catalogue | `cli/src/catalogue.cpp` | every failure code → the technician's text |
| Receipts | `cli/src/receipts.cpp` | write, read, verify and export receipts (§4, §9.3, §9.4) |
| Radios | `cli/include/keymaker/cli/radio.hpp` | `BluezRadio` (`cli/bluez/`, GDBus) on a real adapter, `SimRadio` on the simulated link |
| Program | `cli/main.cpp` | the wizard, `--json`, `--loop`, `verify-receipts`, `export-csv`, `factory personalize` |
| Factory | `core/src/factory.cpp` | a complete identity per compute (certificate issuing needs OpenSSL, so it lives in the core) |

---

## 1. Using it

```
$ keymaker
keymaker: Wi-Fi setup for Teton computes
Scan the setup card, or type ID and code (3F9A2C 12345-67890):
  Looking for Teton-3F9A2C ... found
  Checking it is a genuine Teton compute ... ok

  The compute can see:
    1) Shrirang  (strong, wpa3)
    2) Shrirang2G  (fair, wpa2)
  Join which network? [1-2, Enter to cancel]  1
  Wi-Fi password for Shrirang:
  Connecting to Shrirang ...

✔ Teton-3F9A2C is online on Shrirang, IP 192.168.0.22.
  Receipt saved: /home/pi/.local/share/keymaker/receipts/3F9A2C-1795950345.json
```

* The **setup card** is typed or scanned (a USB 2D barcode scanner types the
  `TETON:1;ID=…;CODE=…;` text) without echo, because it holds the setup code.
  The label on the compute carries only its ID (PROTOCOL §10, R16); scanning
  it gives "this is the device label (ID only): scan the setup card".
* `--ssid`, `--security`, `--country`, `--hidden` skip the questions they
  answer. Site profiles, which would replace them and the password, are
  designed but not built (§9.1).
* **Secrets are never arguments or environment variables**: other local users
  can read both through `/proc`. There is no `--label` or `--psk`; the test
  suite checks that they are refused.

| Option | Meaning |
|---|---|
| `--json` | JSON mode (§3) |
| `--ssid SSID`, `--security wpa2\|wpa3\|wpa2/wpa3\|open`, `--country CC`, `--hidden` | the network, if known in advance; otherwise chosen from what the compute sees |
| `--receipts DIR` | where receipts go (default `$XDG_DATA_HOME/keymaker/receipts` when that is an absolute path without `..`, as the XDG Base Directory spec requires, else `~/.local/share/keymaker/receipts` with the home directory from the password database, not `$HOME`) |
| `--ca FILE` | trust anchor (default the installed demo CA) |
| `--adapter hciN` | Bluetooth adapter (default the first) |
| `--sim PORT` | use simulated computes on these localhost ports instead of Bluetooth (tests, demos) |
| `--loop` | provision one compute after another (§9.2) |

Other commands: `keymaker verify-receipts` (§9.3), `keymaker export-csv` (§9.4), `keymaker factory
personalize` (§6).

On a desktop, **Keymaker** in the applications menu opens the GUI (§10) and
**Keymaker (terminal)** this wizard, both for one compute; their **Several
computes (batch)** action starts batch mode (RELEASE.md §5).

Exit codes: **0** the compute is online and confirmed; **1** failed; **2**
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
5. `finish`, then wait 10 s for `bye`: the compute commits only on `finish`
   (PROTOCOL §7.4), so `bye` is the confirmation.

### 2.2 Events and questions

| Event | Carries |
|---|---|
| `Scanning` / `Found` | device ID; signal strength |
| `Authenticating` / `Authenticated` | device ID once the compute proved it is genuine and holds the label's code |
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

1. `Reconnecting`, then look for the compute again.
2. **Still advertising** → it holds a pending join: connect, handshake again
   (the right code clears the attempt counter), `get_result`, which re-signs
   the result for the new session, then `finish`. `bye` → confirmed, with the
   new receipt. `no_result` → `rolled_back`.
3. **No longer advertising** → it most likely committed and only the `bye` was
   lost: success, **not confirmed** (exit code 3), and the wizard says so.
4. Three attempts fail → `unconfirmed`: the compute rolls back after its
   5-minute fail-safe unless keymaker reaches it.

The engine tests run both cases against the real agent (§6).

## 3. JSON mode (ARCHITECTURE §2.3)

`keymaker --json` speaks JSON Lines: one event per line on stdout, one answer
per line on stdin, every line with `"v":1`. It is how scripts drive the
configurator and the seam `keymaker-gui` (§10) plugs into.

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
| `not_found` | not advertising; it accepts setup for 15 minutes after power-on, or after its administrator runs `keymaker-compute open-window` (there is no setup button, R4) |
| `busy` | being set up by someone else |
| `auth_failed` | wrong setup code, N tries left |
| `locked_out` | too many wrong codes; a new try in M minutes |
| `wrong_device` / `not_genuine` | not the compute on the label / could not prove it is genuine: report it |
| `wrong_password`, `network_not_found`, `no_ip`, `timeout`, `unsupported_security`, `invalid_credentials` | the Wi-Fi outcome, naming the SSID |
| `rolled_back` / `unconfirmed` | the confirmation did not arrive in time (PROTOCOL §7.4) |
| `connect_failed`, `link_lost`, `protocol`, `version`, `cancelled` | radio and protocol trouble |

**Receipts.** Every success writes `<receipts>/<ID>-<unix time>.json`
(`…-2.json` and so on when that second already has one; never overwriting a
file). The receipt is written to a hidden temporary file, fsynced, then given
its name with `RENAME_NOREPLACE` and the directory fsynced, so an audit never
sees a half-written receipt and a power cut cannot lose one already reported
as saved. If it cannot be saved, the job still reports the compute online,
adds `receipt_error` in JSON mode, and exits 1: the compute works, but the
handover has no proof for it. It contains the signed result body, the signature, the transcript hash
and the device certificate, base64. That is everything `verify_receipt`
needs to check it again offline; `keymaker verify-receipts` (§9.3) does
that for a whole directory, and `keymaker export-csv` (§9.4) turns them into a
handover sheet. A receipt holds no secret.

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
  - it accepts Just Works confirmation **only for the compute being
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
  configuration, unlike `teton-compute` on a dedicated compute.
* **Not verified yet:** that the link used LE Secure Connections (PROTOCOL
  §15). The key type is visible only to root (the kernel's management
  interface); it stays a Stage 7 item, with the `btmon` evidence.

## 6. Factory personalization (`keymaker factory personalize`)

```
# Production (R18): the compute makes its own key; the station signs its request.
compute$ sudo keymaker-compute enroll --device-id 7C21E0 --out 7C21E0.csr    # or --key-uri handle:0x81000001
station$ keymaker factory personalize --ca-cert ca.crt --ca-key ca.key --csr 7C21E0.csr --out identities/
# Demo flow: the station generates the key as well.
station$ keymaker factory personalize --ca-cert ca.crt --ca-key ca.key --counter ids.txt --out identities/
```

In the demo, `keymaker-demo-factory` installs the demo CA key, so the station
command is `--ca-cert /usr/share/keymaker/teton-demo-root-ca.crt --ca-key
/usr/share/keymaker/demo-factory/teton-demo-root-ca.key` (RELEASE.md §2.1).

`--csr` checks the request's own signature (proof that the compute holds the
key), that the key is P-256 and that its subject names a valid device ID, and
never sees a private key (PROVISIONING §1.1). For each compute it writes
`identities/<ID>/`:

| File | Mode | Content |
|---|---|---|
| `device-id` | 0600 | the allocated ID |
| `device.crt` | 0644 | certificate for `Teton-<ID>`, the profile `cert.cpp` checks (CA:FALSE, digitalSignature, clientAuth, P-256), random 63-bit serial, 10 years; `clientAuth` would also make it the compute's 802.1X client certificate (PROTOCOL §17) |
| `device.key` | 0600 | demo flow only: the P-256 key, PKCS#8, written from OpenSSL's secure heap. Not written with `--csr` |
| `verifier.json` | 0600 | the SPAKE2+ record `(w0, L)`: never the code |
| `device-label.txt` | 0644 | the **device label**, stays on the compute: `TETON:1;ID=…;` and `Teton-<ID>`, no code (R16) |
| `setup-card.txt` | 0600 | the **removable setup card**: `TETON:1;ID=…;CODE=…;` and `12345-67890`; printed once, then deleted (R11) |

* **IDs are allocated, never random:** `--counter FILE` holds the next ID,
  incremented under an exclusive `flock`, so stations sharing the file never
  hand out the same ID (random 6-hex IDs collide after about 4 800 units).
  `--device-id` gives one explicitly.
* **The code is drawn uniformly from the OS CSPRNG** (`SetupCode::random`,
  rejection sampling) and appears only in `setup-card.txt`: never on stdout.
* The command prints where to copy what: the identity files to the compute's
  `/var/lib/keymaker/identity/` (owner `keymaker`, 0600; with `--csr`, only
  `device.crt` and `verifier.json`, since the key and ID are already there),
  the device label and the setup card for printing. **Then delete the
  directory from the station: Keymaker keeps no copy of any code** (owner's
  decision 2026-11-30, R11). A lost card means re-personalising the compute.
* On start the compute checks that its key belongs to its certificate, so a
  certificate copied to the wrong compute is caught there.
* The CA key must match the CA certificate, and the certificate must be a CA;
  both are checked before anything is generated.

## 7. Tests

| Test | What |
|---|---|
| `tests/unit/test_engine.cpp` (9) | the engine against the **real compute agent** on its own thread behind a simulated radio: happy path with a verifiable receipt (no password or code in it), wrong code, lockout, not found, wrong password then retry, choosing a network, link lost before `finish` (reconnect, `get_result`, `finish`), `bye` lost after commit (success, not confirmed), every catalogue code has text; a given network is reported as seen |
| `tests/unit/test_factory.cpp` (4) | codes are 10 uniform digits; a personalized identity loads through the compute's `load_identity`, passes `verify_device_cert` for its ID only, and completes a real SPAKE2+ handshake with its own label's code (and not with another); two identities share nothing; bad input refused |
| `tests/unit/test_receipts.cpp` (10) | receipts: verify offline; any edit detected; checked at `received_at`; CSV quoting (§9.6) |
| `Cli.EndToEnd` (`tests/cli/run_cli_e2e.py`) | the `keymaker` binary: JSON mode against `keymaker_sim_compute` (wrong password retried, receipt written, **no secret anywhere on stdout or in the receipt**); `factory personalize` with a counter, the sim compute loading that identity, `keymaker --json` provisioning it with the code from `label.txt`; secret-carrying arguments refused; Stage 5 `--loop`, `verify-receipts`, `export-csv` (§9.6) |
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
   setup-window hint; `sudo keymaker-compute open-window` makes it work again.
5. `--json` from a script behaves like §3.
6. On a test compute: `keymaker factory personalize` an identity, install it
   on Pi A (§6), restart `keymaker-compute`, and provision with the new
   `label.txt`.

### 8.1 Results (2026-11-29)

All checks passed on two Raspberry Pi 5s (Raspberry Pi OS 13), packages from
CI, WPA3-Personal network. The BlueZ radio worked on its first hardware run.

| Check | Result |
|---|---|
| Wizard | scan, pairing, genuine-compute check, network list (signal and security), WPA3 join, `✔ … is online`, receipt saved |
| Network given (`--ssid --security --country`) | only the label and password asked; a wrong password is reported and retried |
| Wrong setup code | `✘ Wrong setup code…` (the configurator detects the mismatch from the compute's SPAKE2+ confirmation) |
| No bond kept | `bluetoothctl devices Paired` empty on both Pis afterwards |
| Setup window closed | `not_found` with the 15-minute hint; `keymaker-compute open-window` makes it work again |
| JSON mode | full event sequence, `confirmed: true`, exit 0, no code or password in the events |
| Factory identity | `factory personalize` output installed on the compute, provisioned with its own `label.txt` |
| Reboot during the fail-safe | `rolled_back reboot before finish`, connection deleted |

Lesson from the run: the label is typed without echo, so a typo shows up
only as a refused format or a wrong code (which counts as an attempt). Echoing
the parsed device ID back would help; not done yet.

## 9. Batches and receipt audit (Stage 5)

Stage 5 adds what a technician needs on a site with many computes: set them
up one after another, then check the results and hand them over. No bytes on
the wire change; all of it is in the configurator.

| Command | What it does |
|---|---|
| `keymaker --loop` | after each compute, ask for the next label; Enter stops and prints a summary |
| `keymaker verify-receipts` | re-check every receipt offline with only the CA certificate |
| `keymaker export-csv` | one CSV row per receipt, verified, with the configurator's timestamp |

### 9.1 Site profiles (designed, not implemented)

**Owner's decision 2026-11-29: kept out of the code to keep the demo simple
to test.** The envelope format and its crypto stay in the core
(`core/src/profile.cpp`, PROTOCOL §11, with test vectors and `fuzz_profile`);
only the configurator side below is not built. When it is added:

* `keymaker profile create FILE` (IT): asks the profile name, SSID,
  security, country, hidden, the Wi-Fi password twice and a passphrase of at
  least 12 characters twice, all secrets without echo. `profile::encrypt`
  refuses credentials `set_wifi` would refuse, so a broken profile is caught
  at IT's desk. The file is written with `O_EXCL` and mode 0600.
* `keymaker profile show FILE`: unlocks it and shows everything except the
  password.
* `keymaker --profile FILE`: the passphrase is typed once per run (three
  tries; JSON mode: a `need_passphrase` event, answer `passphrase`, failure
  code `bad_passphrase`). The job takes SSID, security, country and hidden
  from the profile, and the password goes straight into `set_wifi`: the
  engine never asks `Ui::password`. Not combinable with `--ssid` and friends.
* With a profile, `wrong_password` and `invalid_credentials` are not retried
  (the same password cannot succeed twice) and the text says "Ask IT to check
  the profile" (ARCHITECTURE §2.1); failures that depend on where the compute
  is (`network_not_found`, `timeout`, `no_ip`) can still be retried. Failure
  events carry `"from_profile":true`.

### 9.2 Batches: `--loop`

```
$ keymaker --ssid Wing4-Clinical --security wpa3 --loop
keymaker: Wi-Fi setup for Teton computes
Scan the setup card, or type ID and code (3F9A2C 12345-67890):
  Looking for Teton-3F9A2C ... found
  Checking it is a genuine Teton compute ... ok
  The compute can see Wing4-Clinical (strong signal).
  Wi-Fi password for Wing4-Clinical:
  Connecting to Wing4-Clinical ...
✔ Teton-3F9A2C is online on Wing4-Clinical, IP 10.4.0.37.
  Receipt saved: …/3F9A2C-1795950345.json
Scan the next setup card, or press Enter to stop:
…
Done: 11 online, 0 joined without confirmation, 1 failed.
```

* The trust anchor, the radio and the engine are set up once and reused for
  every compute. The Wi-Fi password is asked for each compute (a site profile
  would remove that, §9.1).
* When the network is given in advance (`--ssid`) and the compute's scan
  shows it, the wizard prints that and its signal (`NetworkSeen`) instead of
  asking which network to join.
* A failed compute does not stop the batch: the failure is shown and the next
  label is asked for. Rescanning the same label retries it.
* Exit code of a batch: **0** every compute online and confirmed, **1** at
  least one failed or had no saved receipt, **3** none failed but at least
  one joined without confirmation, **1** when no label was scanned at all.
* In JSON mode the batch ends on `stop` or the end of input. Any other
  answer to `need_label` is reported (`invalid_answer`, or the JSON error
  event for a line that is not JSON) and ends the batch with exit 1, so a
  confused script never looks like a clean stop.

### 9.3 Receipt audit: `verify-receipts`

```
$ keymaker verify-receipts
ok    Teton-3F9A2C  Wing4-Clinical  10.4.0.37   2026-11-30T09:12:25Z  3F9A2C-1795950345.json
FAIL  4D21B7-1795950410.json: device signature invalid
1 of 2 receipts failed.
```

For each `*.json` in the receipts directory (`--receipts DIR`, default as
for provisioning), sorted by name:

1. Parse the receipt (§4) and decode its base64 fields. A receipt that is not
   valid JSON, has a missing field, or has a transcript hash of the wrong
   length fails here.
2. `configurator::verify_receipt` (core): the certificate chains to the CA
   (`--ca FILE`), names `Teton-<device_id>` and has the device profile; the
   signature over
   `"TETON-PROV-v1|result|" ‖ TH ‖ body` (PROTOCOL §7.3) verifies with the
   certificate's key; the body parses and names the same device.
3. The body reports a success (`ok: true`). Only successes are saved, so
   anything else means the file was made some other way.
4. It is the first file with this signed result. A result is unique per
   session (the signature binds the transcript hash), so a second file with
   the same device ID and transcript hash is a copy, even under another name
   or with an edited `received_at`, and fails as `duplicate of <file>`. A
   handover sheet therefore counts every provisioning once.

Everything printed from a receipt goes through `terminal_safe`: control
characters become `\xNN` (`\u00NN` for UTF-8 C1 controls), so a crafted
receipt cannot send escape sequences to the auditor's terminal.

**Which time the certificate is checked at.** The receipt's `received_at`
(the configurator's clock when the result arrived), not today. A receipt
must stay valid after its certificate expires, because it records what
happened then. `received_at` is not signed: someone editing it could make a
result signed with an expired certificate look valid. That only matters if
the compute's key was used after expiry; since the signature also binds the
session's transcript hash, an edited `received_at` cannot move a result into
another session (PROTOCOL §15). This cannot be closed with a signature:
the compute has no trusted clock to sign a time with, and the configurator
has no key of its own (one on every technician laptop would prove little).
The CSV column says whose clock it is (`received_at_utc`, the
configurator's).

Exit code: **0** every receipt passed, **1** any failed, or the directory
held no receipts. `--json` prints one JSON line per receipt instead
(`file`, `ok`, `device_id`, `ssid`, `ip`, `received_at`, `error`) and a
final `{"event":"summary",…}` line.

### 9.4 CSV export: `export-csv`

`keymaker export-csv [--receipts DIR] [--ca FILE] [--out FILE]` writes one
row per receipt (to stdout by default, or to a new file opened with
`O_EXCL`). Every row is verified as in §9.3 first, and the result is a
column, so a handover sheet never presents an unverified receipt as good.

| Column | From |
|---|---|
| `device_id` | the signed body |
| `received_at_utc` | the receipt's `received_at`, ISO 8601 UTC: the configurator's clock (the compute has none) |
| `verified` | `yes` or `no` |
| `problem` | why verification failed, empty when it passed |
| `ssid`, `ip`, `router`, `router_reachable` | the signed body |
| `boot_id`, `uptime_s` | the signed body: which boot of the compute joined, and how long after power-on |
| `cert_serial` | the device certificate's serial (hex), for matching against a revocation list |
| `file` | the receipt's file name |

* **Exit code:** 0 when every receipt verified, 1 when any did not (the file
  is still written, with `verified=no` rows), or the directory cannot be read.
  Writing to an existing `--out` file is refused.
* **Control characters** in a field are written as `\xNN` first
  (`terminal_safe`): a handover sheet never needs them, and they could drive
  a terminal when the CSV goes to stdout. This also means no field can start
  with a line break that hides a formula on the next line.
* **RFC 4180 quoting:** fields with commas or quotes are quoted and quotes
  doubled.
* **Spreadsheet formula injection:** a field that starts with `=`, `+`, `-`
  or `@` gets a leading `'`, so a spreadsheet shows it as text instead of
  running it (OWASP "CSV injection"). An SSID is chosen by whoever runs the
  network, so it is outside our control.
* The export is written like a receipt (temporary file, `RENAME_NOREPLACE`,
  directory fsync), so it never replaces an existing file, even on a USB
  stick (FAT has no hard links but supports `RENAME_NOREPLACE`; `link()` is
  the fallback).
* Fields of an unverified receipt come from the unverified body when it
  parses (marked `verified=no`), so the sheet still shows what the file
  claims.

### 9.5 JSON mode additions

| Event | Fields |
|---|---|
| `network_seen` | `ssid`, `signal` (0–100) when the job's network is in the compute's scan |
| `need_label` (with `--loop`) | answer `label`, or `stop` to end the batch; end of input also ends it |
| `summary` (with `--loop`) | `online`, `unconfirmed`, `no_receipt`, `failed` |
| `succeeded` | also `receipt_error` when the receipt could not be saved (exit 1) |
| `failed` with code `invalid_answer` (with `--loop`) | an answer to `need_label` that is neither `label` nor `stop`; the batch ends with exit 1 |

An option that needs a value (`--receipts`, `--ca`, `--adapter`, `--out`,
`--sim`) is refused with exit 2 when the value is missing; it never falls
back to the default.

### 9.6 Tests (Stage 5)

| Test | What |
|---|---|
| `tests/unit/test_receipts.cpp` (12) | a receipt verifies; a changed body, signature, transcript hash, certificate or device ID fails; checked at `received_at`, not now; a foreign CA fails; CSV quoting, escaping and formula neutralising; directory order and unreadable files; same-second receipts both kept, nothing overwritten, no temporary file left; a copied receipt is a duplicate; terminal output escapes control characters |
| `tests/unit/test_engine.cpp` | a network given in advance is reported as seen (`NetworkSeen`) |
| `Cli.EndToEnd` | `--loop --json` provisioning two computes in one run with a summary, `verify-receipts` passing and then failing on an edited and a copied receipt, `export-csv` rows to a file and to stdout, options without values refused, an unexpected JSON answer failing the batch, an unsaved receipt reported, and no password or code on any output |
| `fuzz_receipt` | receipt files: parse, verify, CSV row; before fuzzing, the reference receipt built from the vectors must verify |

### 9.7 Hardware test (two Pis)

1. On Pi B: `keymaker --ssid <SSID> --security <wpa2|wpa3> --loop`: label,
   password, online, "Scan the next setup card". Run `sudo keymaker-compute reset`
   on Pi A, scan the same label again: online again. Enter → summary, exit 0.
2. `keymaker verify-receipts` → all `ok`. Change one character in the
   `body` of a copy of a receipt → that file `FAIL`, exit 1.
3. `keymaker export-csv --out site.csv`, open it in a spreadsheet: one row
   per receipt, `verified = yes`.

#### 9.7.1 Results (2026-11-29)

All checks passed on two Raspberry Pi 5s (Raspberry Pi OS 13), packages from
CI (`debian13`, arm64), WPA3-Personal network, demo identity.

| Check | Result |
|---|---|
| `--loop` | label, "The compute can see …" with signal, WPA3 join, receipt, "Scan the next label"; `keymaker-compute reset` on the compute, same label again: online again; Enter → `Done: 2 online, 0 joined without confirmation, 0 failed.`, exit 0 |
| `verify-receipts` | every receipt `ok`, exit 0, including receipts written by the Stage 4 build |
| Edited receipt (body changed) | `FAIL zz-edited.json: device signature invalid`, `1 of 4 receipts failed.`, exit 1 |
| `export-csv` | with the edited receipt: written, `1 not verified`, exit 1; to an existing file: refused (`File exists`); only good receipts: exit 0. Opens in LibreOffice Calc with aligned columns and `verified = no` for the edited row |
| No bond kept | `bluetoothctl devices Paired` empty on both Pis |


## 10. The technician GUI: `keymaker-gui` (Stage 6)

Owner's decision 2026-11-29: a basic GUI ships now (ARCHITECTURE §2.4). It is
a separate program, `gui/keymaker_gui.py` (Python 3 + GTK 4 through PyGObject),
that runs `keymaker --json` and draws its events. It holds no protocol,
crypto or Bluetooth code: everything the compute sees comes from the same
`keymaker` binary as the wizard.

### 10.1 What the technician sees

One window, one page at a time (a `Gtk.Stack`), large text, keyboard and
barcode-scanner friendly:

| Page | Content |
|---|---|
| Start | **One compute** (default) or **Several computes (batch)**. Network (optional): SSID, security (automatic, wpa2, wpa3, wpa2/wpa3, open), country. **Setup card**: a hidden field (a scanner types the label and presses Enter, which starts the job). Its eye icon shows what was typed, which helps against typos (§8.1 lesson). Session tally: online / failed so far |
| Working | the steps (looking for the compute, checking it is genuine, connecting) ticked off as events arrive; a spinner; Cancel |
| Choose network | the networks the compute sees, with signal and security, when no SSID was given |
| Password | a hidden password field for the network |
| Wi-Fi failed | the catalogue text (for example "The Wi-Fi password for … was rejected"), **Try again** or **Stop** |
| Result | ✔ with compute ID, network, IP and the receipt path, or ✘ with the catalogue text. One compute: **Close** (and **Try again** after a failure). Batch: **Next compute** goes back to Start, keeping the network settings and clearing the label, or **Done**, with the session tally. An online compute whose receipt could not be saved (`receipt_error`) shows ⚠ with the reason, is counted separately in the tally, and is not offered Try again |

Each compute is one `keymaker --json` run in both modes; in batch mode the
window keeps the tally between runs. `--batch` (or the menu action
**Several computes (batch)**) starts in batch mode.

### 10.2 How it drives `keymaker`

* `JobDriver` (no GTK) turns event lines into calls on a small UI interface
  (`progress`, `ask_network`, `ask_password`, `ask_retry`, `finished`) and
  sends the answers back as JSON lines. The GTK window implements that
  interface; the tests implement it with a scripted fake.
* The process is started with `Gio.Subprocess` (stdin and stdout pipes,
  stderr merged into stdout) and read line by line asynchronously on the GTK
  main loop: no threads. Lines that are not JSON (a `keymaker` error message)
  are shown as text.
* **Secrets:** the label and the password go only to `keymaker`'s stdin,
  never into arguments, the environment or a log. The fields are cleared as
  soon as their answer is sent. Python cannot wipe its own string copies,
  so they live in the GUI process until they are garbage-collected; `keymaker`
  itself keeps them in wiped memory as before. This is the GUI's one weaker
  point compared with the CLI, and the reason it never stores anything.
* Cancel ends the `keymaker` process; the compute sees the link drop and
  rolls back as usual (PROTOCOL §7.4).
* Options: `--batch` (start in batch mode), `--sim PORT` (passed to
  `keymaker`: simulated computes instead of Bluetooth) and `--keymaker PATH`
  (which binary to run). Without `--keymaker` it uses `keymaker` from `PATH`,
  or, when that is missing, `build/release/cli/keymaker` next to the script,
  so it runs straight from a checkout:

  ```bash
  python3 gui/keymaker_gui.py            # after cmake --build --preset release
  ```

### 10.3 Packaging and launchers

* `/usr/bin/keymaker-gui` runs `/usr/share/keymaker/keymaker_gui.py` with
  `python3 -I`.
* The `keymaker` package **recommends** `python3-gi` and `gir1.2-gtk-4.0`
  (installed by default with `apt install`); the CLI works without them, and
  `keymaker-gui` says what to install if they are missing.
* Menu entries: **Keymaker** opens the GUI for one compute; **Keymaker
  (terminal)** opens the wizard in a terminal for one compute. Both have the
  action **Several computes (batch)** (right-click in most menus), which
  passes `--batch` to the GUI or `--loop` to the wizard (RELEASE.md §5).
* **Arch Linux:** the Arch package (RELEASE.md §6) depends on
  `python-gobject` and `gtk4`, so the GUI works after `makepkg -si`. Checked
  by building the package in an `archlinux` container, installing it, and
  driving the installed GUI under Xvfb against the real `keymaker` and the
  simulated compute (one compute with a wrong password then the right one; a
  wrong setup code; batch).

### 10.4 Tests

| Test | What |
|---|---|
| `Gui.Driver` (`tests/gui/run_gui_driver.py`) | `JobDriver` with a scripted UI against the real `keymaker --json` and `keymaker_sim_compute`: chooses a network, a wrong password then **Try again**, success with a receipt; then a wrong setup code ends in ✘ with the catalogue text. No GTK or display needed, so it runs in CI |
| GTK window | by hand on a desktop (§10.5); while developing, the installed window is also driven headless (Xvfb) on Debian 13 and Arch, page by page, with screenshots |

### 10.5 Hardware test (Pi B with desktop, or the Arch laptop)

1. Install the `keymaker` package (`.deb` on the Pi, `makepkg -si` on Arch);
   **Keymaker** appears in the menu.
2. Open it (**One compute** is selected), leave the network empty, scan or
   type the demo label, Enter. Pick the network, type the password: ✔ with
   the IP and receipt path, and only **Close**.
3. `sudo keymaker-compute reset` on Pi A. Open **Several computes (batch)**
   (menu action, or the switch). Same label, a wrong password → "rejected"
   text → Try again with the right one → ✔, **Next compute** and **Done**,
   tally 1 online. Reset Pi A again, **Next compute**, same label → tally
   2 online.
4. One compute mode, a wrong setup code → ✘ "Wrong setup code…", **Try
   again** and **Close**.
5. **Keymaker (terminal)** opens the wizard for one compute; its batch
   action runs `--loop`.
