<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/keymaker-header-dark.svg">
    <img alt="Keymaker: Secure Wi-Fi provisioning over Bluetooth LE" src="docs/assets/keymaker-header-light.svg" width="720">
  </picture>
</p>

**Secure, offline Wi-Fi provisioning for Teton computes over Bluetooth Low Energy.**

A technician runs the `keymaker` configurator (command line or GUI) to send
Wi-Fi credentials to a compute over Bluetooth Low Energy. The two sides run
SPAKE2+ (RFC 9383) with the setup code from the compute's removable setup
card, so each proves it knows the code without revealing anything guessable;
the compute also proves it is genuine with a device certificate. Credentials
travel only inside AES-256-GCM. The compute then joins a real WPA2/WPA3
network and returns a signed result.

> **Demonstration build.** The demo CA key is public and the compute package
> installs one shared demo identity, so it can be tried by anyone; do not
> deploy it to real devices as is. Why it is designed this way:
> [`docs/DESIGN.md`](docs/DESIGN.md). Reporting a vulnerability:
> [`SECURITY.md`](SECURITY.md).

## How it works

1. **Factory.** Each compute gets its own key, certificate and setup code. The
   label on the compute carries only its ID; the code is printed on a removable
   setup card.
2. **Install.** The compute is powered on and advertises over Bluetooth for 15
   minutes (the setup window). It has no network yet.
3. **Connect.** The technician runs `keymaker` (or the GUI) and scans or types
   the setup card. The two sides prove to each other that they know the code
   (SPAKE2+), and the compute proves it is genuine with its certificate.
4. **Choose the network.** The technician picks a Wi-Fi network that the compute
   can see and types the password, which is sent encrypted.
5. **Join.** The compute joins the network and returns a signed result. A wrong
   password can be retried in the same session.
6. **Confirm.** `keymaker` checks the signature and confirms. Only then does the
   compute keep the network and turn Bluetooth off; without a confirmation it
   rolls back after 5 minutes.
7. **Audit.** The signed result is kept as a receipt that
   `keymaker verify-receipts` can check offline at any time.

## Quick start

### Without hardware

Needs Clang 19 or newer; packages for each distribution are in
[`docs/GUIDE.md`](docs/GUIDE.md) §2.

```bash
cmake --preset release && cmake --build --preset release
build/release/tests/keymaker_sim_compute         # a simulated compute; prints PORT n
build/release/cli/keymaker --sim <n>             # in a second terminal
```

At the prompts: setup card `TETON:1;ID=3F9A2C;CODE=4821390756;`, network
`StMarys-Devices`, password `Wing4-Clinical!` (all public demo values). You
should see `✔ Teton-3F9A2C is online on StMarys-Devices` with its IP address. Then
check the receipt:

```bash
build/release/cli/keymaker verify-receipts
```

The simulated compute serves one session and exits; start it again for the next.

### On real devices

Download the packages from the project's GitHub Releases and check them
([`docs/RELEASE.md`](docs/RELEASE.md) §3), then:

```bash
sudo apt install ./teton-compute_<ver>~debian13_arm64.deb     # the compute (Raspberry Pi 5)
sudo apt install ./keymaker_<ver>~<distro>_<arch>.deb         # the provisioning device (Debian, Ubuntu, Pi OS)
sudo pacman -U ./keymaker-<ver>-1-x86_64.pkg.tar.zst          # or: the provisioning device (Arch)
```

Then start the configurator on the provisioning device:

| Start it from | Opens | Several computes |
|---|---|---|
| applications menu: **Keymaker** | the technician GUI | the entry's **Several computes (batch)** action |
| applications menu: **Keymaker (terminal)** | the wizard in a terminal window | the entry's **Several computes (batch)** action |
| a terminal: `keymaker-gui` | the technician GUI | `keymaker-gui --batch` |
| a terminal: `keymaker` | the wizard | `keymaker --loop` |

The menu entries come with the `keymaker` package, on any desktop. In the GUI,
scan or type the setup card, choose the network, type its password, and wait
for ✔ with the compute's ID, network and IP address.

More: [`docs/GUIDE.md`](docs/GUIDE.md) §3 to §5.

## On real hardware

<!-- Uncomment once the photo is in docs/real-world/photos/.
<p align="center">
  <img alt="A Teton compute being provisioned with keymaker" src="docs/real-world/photos/setup.jpg" width="720">
</p>
-->

Photos and logs from provisioning a Raspberry Pi 5 compute over Bluetooth
Low Energy: [`docs/real-world/README.md`](docs/real-world/README.md).

## Components

| Package | Runs on | Purpose |
|---|---|---|
| `teton-compute` | each Teton compute (Ubuntu 24.04 or Raspberry Pi OS 13, amd64 / arm64) | the provisioning agent |
| `keymaker` | the provisioning device: a technician's laptop or Pi (Debian, Ubuntu, Raspberry Pi OS, Arch) | the configurator |
| `keymaker-demo-factory` | a lab machine acting as the factory station (**demo only**) | the public demo CA private key, for `keymaker factory personalize` ([`docs/RELEASE.md`](docs/RELEASE.md) §2.1) |

`teton-compute` contains:

* `keymaker-compute`: the BLE provisioning agent (BlueZ and NetworkManager), a
  systemd service with a status interface for the compute's own application;
* `keymaker-compute enroll`: makes the device key on the compute;
* `keymaker-compute-audit`: a read-only hardening report;
* the common demo identity.

`keymaker` contains:

* `keymaker`: the command-line wizard, JSON mode, `--loop` batches,
  `verify-receipts` and `export-csv`;
* `keymaker-gui`: the GTK 4 window for technicians;
* `keymaker factory personalize`: signs a compute's certificate request or makes
  a whole identity, draws the setup code, and writes the device label and the
  setup card;
* `keymaker-provision`: an independent Python test client.

## Security highlights

* **No shared secret on the air or in the factory database.** SPAKE2+ with a
  per-compute 10-digit setup code and a device certificate; credentials only
  inside AES-256-GCM records; forward secrecy.
* **The code is not on the installed compute.** The label on the compute
  carries only its ID; the code is on a removable setup card the installer
  takes away, and Keymaker keeps no copy.
* **Keys stay on the compute.** `keymaker-compute enroll` makes the key on the
  compute (a file, or a TPM or token key) and the factory signs its
  certificate request.
* **Bounded guessing.** A persistent attempt counter with a lockout, and a
  15-minute setup window; the compute never stays on a network the technician
  did not confirm.
* **Auditable.** Every result is signed by the compute and kept as a receipt
  that `keymaker verify-receipts` checks offline.
* **Supply chain.** Attested releases, SPDX 3.0.1 SBOMs, SHA-pinned CI actions,
  CodeQL, fuzzing and sanitizers on every change.

Designed but not built: technician certificates (`docs/PROTOCOL.md` §16) and
802.1X EAP-TLS for site networks (§17). The full model and the remaining risks
are in [`docs/SECURITY_MODEL.md`](docs/SECURITY_MODEL.md).

## Repository layout

```
core/      keymaker_core: protocol, SPAKE2+, crypto (OpenSSL 3/4), certificates, sessions
link/      keymaker_link: transport interface + simulated BLE link (loopback TCP)
compute/   keymaker_compute (agent core, no GLib) + keymaker-compute daemon (glib/: BlueZ, NetworkManager, D-Bus)
cli/       keymaker_cli (provisioning engine, message catalogue, receipts) + keymaker program (bluez/: BlueZ central)
gui/       keymaker-gui: GTK 4 technician GUI over `keymaker --json` (Python)
packaging/ systemd, sysusers, D-Bus policy, polkit rule, bluetoothd config, menu entries, release notes, CPack (.deb), arch/PKGBUILD
tests/     GoogleTest suite, reference test vectors, certificate fixtures, sim/ (simulated compute), hw/ (Python BLE test client), cli/ and gui/ (end-to-end harnesses)
fuzz/      libFuzzer targets, seed generator, smoke runner
cmake/     compiler warnings, hardening, sanitizers, clang-tidy
scripts/   check-hardening.sh (verifies the hardening in a built binary), make-sbom.py (SPDX 3.0.1 SBOM for each package)
demo/pki/  demo root CA (public on purpose)
docs/      DESIGN.md, GUIDE.md, PROTOCOL.md, SECURITY_MODEL.md, EVIDENCE.md, COMPLIANCE.md, PROVISIONING.md, COMPUTE.md, CONFIGURATOR.md, ARCHITECTURE.md, RELEASE.md; assets/ (logo, header, social preview); real-world/ (photos and logs)
.github/   workflows: ci.yml, release.yml, codeql.yml; dependabot.yml (SHA-pinned actions)
```

## Toolchain

C++23 with **Clang 19 or newer** (GCC is not supported; Clang 18 lacks
`std::expected` with libstdc++), CMake ≥ 3.25, Ninja, OpenSSL 3.0 or newer
(4.x included), nlohmann-json ≥ 3.11, GoogleTest; for the compute agent GLib,
libnm and libsystemd. Package lists for Ubuntu, Debian, Raspberry Pi OS and
Arch: [`docs/GUIDE.md`](docs/GUIDE.md) §2.

## Safety checks

| Check | How |
|---|---|
| Memory errors, UB | `asan-ubsan` preset: AddressSanitizer + UndefinedBehaviorSanitizer, no recovery |
| Data races | `tsan` preset: ThreadSanitizer (the end-to-end test runs device and configurator on two threads) |
| Buffer safety | `-Wunsafe-buffer-usage` (Clang Safe Buffers) everywhere; raw pointer use is fenced to the OpenSSL / socket boundary |
| Static analysis | `tidy` preset: clang-tidy (bugprone, cert, core guidelines, analyzer, …), every finding is an error; CodeQL (`security-extended`) on the C/C++ and Python code and the workflows, on every push and pull request and weekly (`.github/workflows/codeql.yml`); ruff on the Python code (`ruff.toml`) |
| Hostile input | 9 libFuzzer targets (chunks, text, JSON messages, certificates, site profiles, device and configurator sessions, receipt files) |
| Binary hardening | `release` preset: FORTIFY_SOURCE=3, stack protector, stack-clash, CET / BTI, PIE, full RELRO, zero-init; checked by `scripts/check-hardening.sh` |
| Interoperability | SPAKE2+ in C++ and in the pure-Python reference both reproduce the RFC 9383 test vector; C++ output matches the Python reference vectors byte for byte |
| Secrets | passwords and setup codes live in wiping containers (`Secret`, `SecureBytes`), never in `std::string`; error messages never echo input |

## Test gate

`docs/GUIDE.md` §6 has the full check that CI runs on every change:
reference vectors, ASan/UBSan, TSan and release builds with all 126 tests,
the hardening check, clang-tidy, the fuzzers, clang-format, and the
air-capture check that neither the Wi-Fi password nor the setup code ever
crosses the simulated air.

## Documents

**Start here**
* Architecture writeup (design choices, data flow, security, why BLE, credentials in transit, scaling to 200 devices): [`docs/DESIGN.md`](docs/DESIGN.md)
* Setup, usage and testing (including a five-minute demo without hardware): [`docs/GUIDE.md`](docs/GUIDE.md)

**Design and security**
* Reporting a vulnerability (private route, scope, response times): [`SECURITY.md`](SECURITY.md)
* Protocol (normative wire specification, threat table): [`docs/PROTOCOL.md`](docs/PROTOCOL.md)
* Security model (assets, adversaries, goals and their tests, invariants, risk register): [`docs/SECURITY_MODEL.md`](docs/SECURITY_MODEL.md)
* Security evidence (what is proved where, and the hardware procedure): [`docs/EVIDENCE.md`](docs/EVIDENCE.md)
* Compliance mapping (GDPR, HIPAA, SOC 2, Cyber Essentials, US law): [`docs/COMPLIANCE.md`](docs/COMPLIANCE.md)
* Provisioning end to end, how credentials stay encrypted, scaling: [`docs/PROVISIONING.md`](docs/PROVISIONING.md)
* Front ends and integration with the compute application: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)

**Components and operation**
* Compute agent (design, files, secrets at rest, privileges, network requirements, hardening audit, packaging, tests): [`docs/COMPUTE.md`](docs/COMPUTE.md)
* Configurator (`keymaker`: engine, JSON mode, BlueZ, factory, batches, receipts, GUI): [`docs/CONFIGURATOR.md`](docs/CONFIGURATOR.md)
* Releases (packages, checking attestations, installing, the demo factory key, desktop launcher): [`docs/RELEASE.md`](docs/RELEASE.md)
* Release notes template (filled in by the release workflow): [`packaging/release-notes.md`](packaging/release-notes.md)

**Code and tests**
* Test vectors and the independent Python reference: [`tests/vectors/README.md`](tests/vectors/README.md)
* Negative-test certificates: [`tests/fixtures/README.md`](tests/fixtures/README.md)
* Demo PKI (public on purpose): [`demo/pki/README.md`](demo/pki/README.md)
* Photos and logs from real hardware: [`docs/real-world/README.md`](docs/real-world/README.md)
* Brand assets (logo, header, social preview): [`docs/assets/README.md`](docs/assets/README.md)

License: Apache-2.0.
