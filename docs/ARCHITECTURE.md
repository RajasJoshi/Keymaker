# Architecture: front ends and integration

This document describes how the pieces fit together once Stages 3 to 5 are
built:

* **One engine, several front ends.** The technician's command line, a GUI
  added later and scripts all share one tested code path.
* **Integration with the compute's own application**, the software the
  compute exists to run. It can see whether the compute is provisioned, react
  when it is, and send it back to provisioning. This is a demo: the compute
  application is a stand-in, and the interface below is generic, not tied to
  any real product.

It is a design document. Nothing here changes the wire protocol; that stays in
`docs/PROTOCOL.md`. Where this document names a stage, the work belongs to that
stage of the plan in the README.

---

## 1. The rule everything follows

`keymaker_core` is sans-IO: bytes go in, bytes and events come out (see
`docs/CODE_WALKTHROUGH.md` §1). The layers above it follow the same idea:

* **Logic** (what to do next, what a failure means) lives in a library that
  does no printing and owns no UI.
* **Front ends** (CLI, JSON mode, the GUI, the compute application) only show
  events and pass answers back.

A new front end therefore cannot weaken the protocol or skip a check: the
security-relevant code is the same for every caller.

```mermaid
flowchart TB
    subgraph Laptop["Technician laptop: keymaker"]
        W["CLI wizard<br/>(Stage 4)"]
        J["JSON mode<br/>(Stage 4)"]
        G["keymaker-gui<br/>(GTK 4, Stage 6)"]
        E["Provisioning engine<br/>events out, answers in"]
        CL["keymaker_link: BlueZ central<br/>(Stage 4)"]
        C1["keymaker_core: ConfiguratorSession"]
        W --> E
        J --> E
        G -. "drives JSON mode" .-> J
        E --> CL
        E --> C1
    end
    subgraph Compute["Teton compute: keymaker-compute"]
        A["Compute agent<br/>(Stage 3)"]
        PL["keymaker_link: BlueZ peripheral"]
        C2["keymaker_core: DeviceSession"]
        NM["NetworkManager (libnm)"]
        API["Status interface<br/>D-Bus, state file, systemd target"]
        T["Teton compute software"]
        A --> PL
        A --> C2
        A --> NM
        A --> API
        API --> T
    end
    CL <-. "BLE" .-> PL
```

---

## 2. The configurator side (`keymaker`)

### 2.1 Provisioning engine (Stage 4)

Implemented in `cli/` (Stage 4); how it is built, the final event and answer
names, exit codes and tests: `docs/CONFIGURATOR.md`.


A library inside the `keymaker` package that runs one complete job against one
compute: scan, connect, pair, handshake, network choice, `set_wifi`, signed
result, finish. It wraps `ConfiguratorSession` and a `CentralLink`, owns the
timeouts, and turns every outcome into an event:

| Event | Carries |
|---|---|
| `Scanning` | the device ID being looked for |
| `Found` | the device ID, signal strength |
| `Authenticating` | nothing |
| `ChooseNetwork` | networks the compute can see (SSID, signal, security); with the network given in advance (`--ssid`), it is shown with its signal (`NetworkSeen`) and nothing is asked (CONFIGURATOR §9.2) |
| `Connecting` | the SSID |
| `Succeeded` | the verified receipt (signed result, certificate, transcript hash) |
| `Failed` | a failure code and whether a retry in the same session is possible |

Answers go back through a small interface: the label (ID and code), the chosen
network, "retry" or "give up". The engine never prints anything and never
returns a secret in an event.

**Failure codes map to technician text in one table** (the message catalogue).
Each entry says what happened and what to do next, for example:

| Code | Text |
|---|---|
| `auth_failed` | Wrong code, 3 tries left. Check the label and scan it again. |
| `locked_out` | Too many wrong codes. This compute accepts a new try in 4 minutes. |
| `wrong_device` | This is not the compute on the label. Check you scanned the right one. |
| `network_not_found` | The compute cannot see "Wing4-Clinical" from where it is mounted. |
| `wrong_password` | The Wi-Fi password for "Wing4-Clinical" was rejected. |

Every front end uses this table, so the CLI, the JSON mode and the GUI
say the same thing.

### 2.2 CLI wizard (Stage 4, `--loop` in Stage 5)

Running `keymaker` with no arguments starts a guided session: one question at
a time, numbered choices, no flags to remember.

```
$ keymaker --ssid Wing4-Clinical --security wpa3 --loop
Scan the setup card, or type ID and code (3F9A2C 12345-67890):  ▌
  Looking for Teton-3F9A2C ... found
  Checking it is a genuine Teton compute ... ok
  The compute can see Wing4-Clinical (strong signal).
  Wi-Fi password for Wing4-Clinical:
  Connecting to Wing4-Clinical ...
✔ Teton-3F9A2C is online on Wing4-Clinical, IP 10.4.0.37.
  Receipt saved: …/3F9A2C-1795950345.json
Scan the next setup card, or press Enter to stop:  ▌
```

* The label is entered with a USB 2D barcode scanner (it types like a
  keyboard); typing the code is the fallback.
* The compute is chosen automatically: the label names the ID.
* The Wi-Fi password is typed without echo (or sent on stdin in JSON mode).
  A site profile, designed but not in the demo (CONFIGURATOR §9.1), would
  remove even that.
* Flags exist for scripts and power users, but nothing in the normal flow
  needs one.
* The `keymaker` package installs menu entries, so the technician does not
  have to open a shell: **Keymaker** opens the GUI (2.4), **Keymaker
  (terminal)** this wizard; both for one compute, with a **Several computes
  (batch)** action (RELEASE.md §5).

### 2.3 JSON mode (Stage 4)

`keymaker --json` exposes the engine as JSON Lines on stdin and stdout: one
event per line out, one answer per line in, with a version field and
documented exit codes. It is how scripts drive the configurator, and it is
the seam the GUI (2.4) plugs into.

```
→ {"v":1,"event":"found","device_id":"3F9A2C","rssi":-58}
→ {"v":1,"event":"choose_network","networks":[{"ssid":"Wing4-Clinical","signal":82,"security":"wpa2"}]}
← {"v":1,"answer":"network","ssid":"Wing4-Clinical"}
→ {"v":1,"event":"connecting","ssid":"Wing4-Clinical"}
→ {"v":1,"event":"succeeded","device_id":"3F9A2C","ip":"10.4.0.37","receipt":"receipts/3F9A2C.json"}
```

Rules:

* **No secrets in events.** The Wi-Fi password and the setup code never
  appear in output.
* **No secrets in arguments or environment variables**, which other local
  users can read through `/proc`. The setup code and the Wi-Fi password come
  in on stdin.
* **No network listener.** stdin and stdout only.

### 2.4 The GUI: `keymaker-gui` (Stage 6)

Owner's decision 2026-11-29: a basic technician GUI ships in Stage 6 instead
of after v1.0.0. It is a separate program (Python + GTK 4) that starts
`keymaker --json` for each compute and draws its events, so it adds no
protocol, crypto or BLE code of its own; the JSON mode (2.3) is the only
interface it uses. It covers provisioning and batches; receipt checking stays
in the CLI. Design: CONFIGURATOR.md §10.

---

## 3. The compute side: integration with the compute application

The compute runs two kinds of software: `keymaker-compute`, which only
provisions Wi-Fi, and the compute application, whatever the compute is for
(in the demo, a stand-in service). The agent is a separate systemd
service with a small, documented interface. The application never links the
provisioning code and never sees credentials.

### 3.1 Agent structure (Stage 3)

The agent follows the same split as the configurator: logic in a library,
inputs and outputs at the edge.

| Part | Job |
|---|---|
| Lifecycle | the states of PROTOCOL §9 (`unprovisioned`, `provisioned`, `offline`), when to advertise, when to turn BLE off |
| Session | `DeviceSession` from the core, one configurator at a time |
| Attempt store | the attempt counter file under `/var/lib/keymaker/` |
| Wi-Fi | applies credentials through NetworkManager (libnm), reports the result |
| Status interface | the three outputs below, for the compute application |

Lifecycle, attempt store and Wi-Fi sit behind interfaces, so the tests run
them against fakes and the simulated link, as Stage 2 does for the core.

### 3.2 What the compute application can use

Three outputs, from richest to simplest. Use whichever suits the consumer.

**D-Bus service on the system bus.** Bus name and object path
`com.example.Keymaker1` and `/com/example/Keymaker1`. These are demo names;
a real product would use a reverse domain it owns.

| Member | Kind | Meaning |
|---|---|---|
| `State` | property, string | `unprovisioned`, `provisioned` or `offline` (PROTOCOL §9) |
| `DeviceId` | property, string | `3F9A2C` |
| `SessionActive` | property, boolean | a configurator is connected right now |
| `LastResult` | property, dictionary | the fields of the last signed result body (PROTOCOL §7.3): `ok`, `ssid`, `ip`, `reason`, … |
| `Version` | property, string | agent version |
| `PropertiesChanged` | signal (standard) | sent whenever any property changes |
| `SetupWindowOpen` | property, boolean | the setup window is open (PROTOCOL §2.1): the compute is advertising and accepts a configurator (Stage 4) |
| `Reset()` | method | the same as `keymaker-compute reset`: deletes the Wi-Fi profile Keymaker created and the provisioning state, keeps the device identity, goes back to `unprovisioned` and opens the setup window |
| `OpenSetupWindow()` | method | opens the setup window for 15 minutes if the compute is unprovisioned, the same as `keymaker-compute open-window`; a button on a real product calls it (Stage 4). Privileged like `Reset()` |

**State file.** `/run/keymaker/state.json`, replaced atomically on every
change, for scripts and simple consumers:

```json
{"v":1,"state":"provisioned","device_id":"3F9A2C","session_active":false,
 "last_result":{"ok":true,"ssid":"Wing4-Clinical","ip":"10.4.0.37"}}
```

**systemd target.** The agent starts `keymaker-provisioned.target` when the
compute becomes provisioned, and at boot if it already is. A service
that should only run once the compute is online declares
`WantedBy=keymaker-provisioned.target` in its `[Install]` section. It needs
no Keymaker code at all.

The agent also logs to the journal with structured fields (`KEYMAKER_EVENT`,
`KEYMAKER_STATE` on every entry, `KEYMAKER_OUTCOME` on results), so `journalctl KEYMAKER_EVENT=result`
shows every provisioning outcome.

### 3.3 Typical uses

| The compute application wants to … | It uses |
|---|---|
| start its main services once the compute is online | the systemd target |
| show "ready to set up" or "online" on an LED or screen | `State`, `SetupWindowOpen` and `SessionActive` over D-Bus, or the state file |
| reopen setup from a physical button without wiping anything | `OpenSetupWindow()` |
| handle a physical reset button | `Reset()` |
| send a compute back to provisioning after a site's Wi-Fi changed | `Reset()`, called by a local admin or a management service |
| record the install in its own inventory | `LastResult` and `DeviceId` |

### 3.4 Security rules for the interface

* **No secrets.** No property, file, signal or log line contains the Wi-Fi
  password, the setup code, the SPAKE2+ record or the device key. The
  password lives only in NetworkManager's root-only connection file
  (PROVISIONING §2.7).
* **`Reset()` and `OpenSetupWindow()` are privileged.** Both reopen BLE
  provisioning, after which anyone holding the label can point an
  unprovisioned compute at a network. The D-Bus policy
  allows it only for root and members of the `keymaker-admin` group, and the
  agent checks the caller's user ID again itself. Reading the status is
  allowed for root and members of the `keymaker` group. The state file is
  `0640 root:keymaker`.
* **Keymaker touches only what it created.** It records the UUID of the
  NetworkManager connection it made and deletes or changes only that one.
  Connections that the compute application adds (Ethernet, other Wi-Fi) are never
  touched.
* **Local only.** The interface is the system bus and local files. There is
  no network listener and no remote reset in v1 (PROVISIONING §3.4).

### 3.5 Not planned for v1

* Linking the provisioning code into the application's own process. `keymaker_core` is
  sans-IO, so it is possible, but the embedding program would then own the
  BLE link security, the attempt counter and the timeouts. A separate agent
  keeps those in one audited place.
* Further D-Bus methods (pause advertising, change the retry window). They can
  be added when the application needs them, by extending the interface
  under the same versioned name.

---

## 4. Where each piece lands in the plan

| Stage | Adds |
|---|---|
| 3 | compute agent split into library and daemon; D-Bus status interface with `Reset()`; state file; `keymaker-provisioned.target`; structured journal fields; `COMPUTE.md` documents all of it |
| 4 | provisioning engine; message catalogue; CLI wizard (no-argument mode); JSON mode; compute setup window (`SetupWindowOpen`, `OpenSetupWindow()`), commit on `finish` with rollback, `get_result` |
| 5 | `--loop` in the wizard and JSON mode; `export-csv` and `verify-receipts` (CONFIGURATOR §9). Site profiles are designed (CONFIGURATOR §9.1) but left out of the demo |
| 6 | release workflow with attestations and a draft release; desktop launcher (`keymaker`); systemd units, D-Bus policy and the `keymaker` user and `keymaker-admin` group (`teton-compute`, already built in Stage 3) (RELEASE.md) |
| 7 | tests: an unprivileged caller cannot call `Reset()`; no secret appears in JSON mode, the state file, D-Bus or the journal |
| 8 | final user docs for technicians and for whoever integrates the compute application |
| after v1.0.0 | a fuller GUI (receipts, site profiles) over JSON mode |
