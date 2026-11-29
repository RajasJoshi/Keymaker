# The configurator: `keymaker` (Stages 4 and 5)

`keymaker` is the program a technician runs on a laptop or Raspberry Pi to give
a Teton gateway its Wi-Fi network. It is the provisioning-device side of
PROTOCOL.md, built on the same `keymaker_core` as the gateway. The front-end
design is in ARCHITECTURE.md §2; this document describes how it is built.

| Part | Where | Job |
|---|---|---|
| Provisioning engine | `cli/src/engine.cpp` | one complete job: find, connect, pair, handshake, network, `set_wifi`, signed result, `finish`; reconnect and confirm when the link drops |
| Message catalogue | `cli/src/catalogue.cpp` | every failure code → the technician's text |
| Receipts | `cli/src/receipts.cpp` | write, read, verify and export receipts (§4, §9.3, §9.4) |
| Radios | `cli/include/keymaker/cli/radio.hpp` | `BluezRadio` (`cli/bluez/`, GDBus) on a real adapter, `SimRadio` on the simulated link |
| Program | `cli/main.cpp` | the wizard, `--json`, `--loop`, `verify-receipts`, `export-csv`, `factory personalize` |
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
  answer. Site profiles, which would replace them and the password, are
  designed but not built (§9.1).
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
| `--loop` | provision one gateway after another (§9.2) |

Other commands: `keymaker verify-receipts` (§9.3), `keymaker export-csv` (§9.4), `keymaker factory
personalize` (§6).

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
| `tests/unit/test_engine.cpp` (9) | the engine against the **real gateway agent** on its own thread behind a simulated radio: happy path with a verifiable receipt (no password or code in it), wrong code, lockout, not found, wrong password then retry, choosing a network, link lost before `finish` (reconnect, `get_result`, `finish`), `bye` lost after commit (success, not confirmed), every catalogue code has text; a given network is reported as seen |
| `tests/unit/test_factory.cpp` (4) | codes are 10 uniform digits; a personalized identity loads through the gateway's `load_identity`, passes `verify_device_cert` for its ID only, and completes a real SPAKE2+ handshake with its own label's code (and not with another); two identities share nothing; bad input refused |
| `tests/unit/test_receipts.cpp` (10) | receipts: verify offline; any edit detected; checked at `received_at`; CSV quoting (§9.6) |
| `Cli.EndToEnd` (`tests/cli/run_cli_e2e.py`) | the `keymaker` binary: JSON mode against `keymaker_sim_gateway` (wrong password retried, receipt written, **no secret anywhere on stdout or in the receipt**); `factory personalize` with a counter, the sim gateway loading that identity, `keymaker --json` provisioning it with the code from `label.txt`; secret-carrying arguments refused; Stage 5 `--loop`, `verify-receipts`, `export-csv` (§9.6) |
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

## 9. Batches and receipt audit (Stage 5)

Stage 5 adds what a technician needs on a site with many gateways: set them
up one after another, then check the results and hand them over. No bytes on
the wire change; all of it is in the configurator.

| Command | What it does |
|---|---|
| `keymaker --loop` | after each gateway, ask for the next label; Enter stops and prints a summary |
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
  the profile" (ARCHITECTURE §2.1); failures that depend on where the gateway
  is (`network_not_found`, `timeout`, `no_ip`) can still be retried. Failure
  events carry `"from_profile":true`.

### 9.2 Batches: `--loop`

```
$ keymaker --ssid Wing4-Clinical --security wpa3 --loop
keymaker: Wi-Fi setup for Teton gateways
Scan the gateway label, or type ID and code (3F9A2C 12345-67890):
  Looking for Teton-3F9A2C ... found
  Checking it is a genuine Teton gateway ... ok
  The gateway can see Wing4-Clinical (strong signal).
  Wi-Fi password for Wing4-Clinical:
  Connecting to Wing4-Clinical ...
✔ Teton-3F9A2C is online on Wing4-Clinical, IP 10.4.0.37.
  Receipt saved: …/3F9A2C-1795950345.json
Scan the next label, or press Enter to stop:
…
Done: 11 online, 0 joined without confirmation, 1 failed.
```

* The trust anchor, the radio and the engine are set up once and reused for
  every gateway. The Wi-Fi password is asked for each gateway (a site profile
  would remove that, §9.1).
* When the network is given in advance (`--ssid`) and the gateway's scan
  shows it, the wizard prints that and its signal (`NetworkSeen`) instead of
  asking which network to join.
* A failed gateway does not stop the batch: the failure is shown and the next
  label is asked for. Rescanning the same label retries it.
* Exit code of a batch: **0** every gateway online and confirmed, **1** at
  least one failed, **3** none failed but at least one joined without
  confirmation, **1** when no label was scanned at all.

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

**Which time the certificate is checked at.** The receipt's `received_at`
(the configurator's clock when the result arrived), not today. A receipt
must stay valid after its certificate expires, because it records what
happened then. `received_at` is not signed: someone editing it could make a
result signed with an expired certificate look valid. That only matters if
the gateway's key was used after expiry; since the signature also binds the
session's transcript hash, an edited `received_at` cannot move a result into
another session (PROTOCOL §15).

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
| `received_at_utc` | the receipt's `received_at`, ISO 8601 UTC: the configurator's clock (the gateway has none) |
| `verified` | `yes` or `no` |
| `problem` | why verification failed, empty when it passed |
| `ssid`, `ip`, `router`, `router_reachable` | the signed body |
| `boot_id`, `uptime_s` | the signed body: which boot of the gateway joined, and how long after power-on |
| `cert_serial` | the device certificate's serial (hex), for matching against a revocation list |
| `file` | the receipt's file name |

* **Exit code:** 0 when every receipt verified, 1 when any did not (the file
  is still written, with `verified=no` rows), or the directory cannot be read.
  Writing to an existing `--out` file is refused.
* **RFC 4180 quoting:** fields with commas, quotes or line breaks are quoted
  and quotes doubled.
* **Spreadsheet formula injection:** a field that starts with `=`, `+`, `-`,
  `@`, tab or carriage return gets a leading `'`, so a spreadsheet shows it
  as text instead of running it (OWASP "CSV injection"). An SSID is chosen by
  whoever runs the network, so it is outside our control.
* Fields of an unverified receipt come from the unverified body when it
  parses (marked `verified=no`), so the sheet still shows what the file
  claims.

### 9.5 JSON mode additions

| Event | Fields |
|---|---|
| `network_seen` | `ssid`, `signal` (0–100) when the job's network is in the gateway's scan |
| `need_label` (with `--loop`) | answer `label`, or `stop` to end the batch; end of input also ends it |
| `summary` (with `--loop`) | `online`, `unconfirmed`, `failed` |

### 9.6 Tests (Stage 5)

| Test | What |
|---|---|
| `tests/unit/test_receipts.cpp` | a receipt from the engine verifies; a changed body, signature, transcript hash, certificate or device ID fails; checked at `received_at`, not now; a foreign CA fails; CSV quoting and formula neutralising; directory order and unreadable files |
| `tests/unit/test_engine.cpp` | a network given in advance is reported as seen (`NetworkSeen`) |
| `Cli.EndToEnd` | `--loop --json` provisioning two gateways in one run with a summary, `verify-receipts` passing and then failing on an edited receipt, `export-csv` rows, and no password or code on any output |
| `fuzz_receipt` | receipt files: parse, verify, CSV row |

### 9.7 Hardware test (two Pis)

1. On Pi B: `keymaker --ssid <SSID> --security <wpa2|wpa3> --loop`: label,
   password, online, "Scan the next label". Run `sudo keymaker-gateway reset`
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
| `--loop` | label, "The gateway can see …" with signal, WPA3 join, receipt, "Scan the next label"; `keymaker-gateway reset` on the gateway, same label again: online again; Enter → `Done: 2 online, 0 joined without confirmation, 0 failed.`, exit 0 |
| `verify-receipts` | every receipt `ok`, exit 0, including receipts written by the Stage 4 build |
| Edited receipt (body changed) | `FAIL zz-edited.json: device signature invalid`, `1 of 4 receipts failed.`, exit 1 |
| `export-csv` | with the edited receipt: written, `1 not verified`, exit 1; to an existing file: refused (`File exists`); only good receipts: exit 0. Opens in LibreOffice Calc with aligned columns and `verified = no` for the edited row |
| No bond kept | `bluetoothctl devices Paired` empty on both Pis |

