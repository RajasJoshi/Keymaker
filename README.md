<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/keymaker-header-dark.svg">
    <img alt="Keymaker: Secure Wi-Fi provisioning over Bluetooth LE" src="docs/assets/keymaker-header-light.svg" width="720">
  </picture>
</p>

**Secure, offline Wi-Fi provisioning for Teton computes over Bluetooth Low Energy.**
Keymaker brings new computes onto the network; Agent Smith (fleet management)
looks after them once they are there.

A technician runs the `keymaker` command-line configurator to send Wi-Fi
credentials to a compute over Bluetooth Low Energy. The two sides run SPAKE2+
(RFC 9383) with the setup code on the label, so each proves it knows the code
without revealing anything guessable; the compute also proves it is genuine
with a device certificate. Credentials travel only inside AES-256-GCM. The
compute then joins a real WPA2/WPA3 network and returns a signed result.

## Components

| Package | Runs on | Purpose |
|---|---|---|
| `teton-compute` | each Teton compute (Ubuntu 24.04 or Raspberry Pi OS 13, amd64 / arm64) | BLE provisioning agent (BlueZ + NetworkManager over GDBus / libnm), systemd service, status interface for the compute's own application, common demo identity; `.deb` built by CI (stage 3, verified on two Pi 5s) |
| `keymaker` | the provisioning device: technician laptop or Pi | `keymaker`: guided command-line configurator (wizard, JSON mode, `--loop` batches, `verify-receipts`, `export-csv`), `keymaker-gui` (GTK 4 technician GUI) and `keymaker factory personalize`; also for Arch Linux (`packaging/arch/`); also `keymaker-provision`, the Python hardware-test client (`.deb` built by CI) |
| (factory) | factory / demo setup | `keymaker factory personalize`: per-unit key, certificate, setup code, record and label |

> **Work in progress.** Built in stages; this README is completed in stage 8.

| Stage | Content | Status |
|---|---|---|
| 1 | Protocol spec, demo PKI, test vectors | ✅ |
| 2 | C++23 protocol core, simulated BLE link, safety tooling, CI | ✅ |
| 3 | Compute agent (BlueZ, NetworkManager), `teton-compute` + `keymaker` `.deb` + SBOMs | ✅ (verified on two Pi 5s) |
| 4 | Configurator CLI (wizard, JSON mode), factory personalisation, setup window and commit on finish | ✅ (verified on two Pi 5s) |
| 5 | Batch `--loop`, receipt verification, CSV export (site profiles designed only) | ✅ (verified on two Pi 5s) |
| 6 | `.deb` + Arch packaging, release workflow (SBOM, attestations), technician GUI | 🔧 built; release and GUI tests pending (`docs/RELEASE.md`) |
| 7 | Security / failure tests, evidence | ⏳ |
| 8 | Documentation, release | ⏳ |

Technicians on a desktop can use `keymaker-gui`, a basic GTK 4 front end over
the configurator's JSON mode ([`docs/CONFIGURATOR.md`](docs/CONFIGURATOR.md) §10).

Risk-register fixes (2026-11-30, [`docs/SECURITY_MODEL.md`](docs/SECURITY_MODEL.md) §11):
the setup code moved off the compute onto a removable setup card; site
network requirements contain the shared Wi-Fi password (802.1X EAP-TLS is
specified in PROTOCOL §17, not built); `keymaker-compute enroll` keeps the private key on the compute
(the factory signs a certificate request); keys can live in a TPM or token;
`keymaker-compute-audit` reports exposed storage and ports; technician
certificates are specified (PROTOCOL §16) but not built.

## Repository layout

```
core/      keymaker_core: protocol, SPAKE2+, crypto (OpenSSL 3/4), certificates, sessions
link/      keymaker_link: transport interface + simulated BLE link (loopback TCP)
compute/   keymaker_compute (agent core, no GLib) + keymaker-compute daemon (glib/: BlueZ, NetworkManager, D-Bus)
cli/       keymaker_cli (provisioning engine, message catalogue, receipts) + keymaker program (bluez/: BlueZ central)
gui/       keymaker-gui: GTK 4 technician GUI over `keymaker --json` (Python)
packaging/ systemd, sysusers, D-Bus policy, polkit rule, bluetoothd config, menu entries, release notes, CPack (.deb), arch/PKGBUILD
tests/     GoogleTest suite, reference test vectors, certificate fixtures, hw/ (two-Pi BLE test tools), cli/ (keymaker end to end)
fuzz/      libFuzzer targets, seed generator, smoke runner
cmake/     compiler warnings, hardening, sanitizers, clang-tidy
scripts/   check-hardening.sh (verifies the hardening in a built binary), make-sbom.py (SPDX 3.0.1 SBOM for each package)
demo/pki/  demo root CA (public on purpose)
docs/      PROTOCOL.md, SECURITY_MODEL.md, PROVISIONING.md, COMPUTE.md, CONFIGURATOR.md, ARCHITECTURE.md, RELEASE.md, CODE_WALKTHROUGH.md, CODE_FLOW.md; assets/ (logo, header, social preview)
```

## Toolchain

C++23 with **Clang 19 or newer** (GCC is not supported; Clang 18 lacks
`std::expected` with libstdc++), CMake ≥ 3.25, Ninja, OpenSSL 3.0 or newer
(4.x included),
nlohmann-json ≥ 3.11, GoogleTest.

Ubuntu 24.04 (amd64 or arm64):

```bash
sudo apt install -y clang-19 clang-tidy-19 clang-format-19 lld-19 libclang-rt-19-dev \
    cmake ninja-build libssl-dev nlohmann-json3-dev libgtest-dev python3-cryptography \
    pkgconf libglib2.0-dev libnm-dev libsystemd-dev dbus dpkg-dev
export CXX=clang++-19
```

Arch Linux:

```bash
sudo pacman -S --needed clang compiler-rt lld cmake ninja openssl nlohmann-json gtest python-cryptography \
    pkgconf glib2 libnm systemd-libs dbus
export CXX=clang++
```

Raspberry Pi OS 13 (Trixie) uses the Debian package names from the Ubuntu line
(`clang-19` is in Trixie).

Arch ships a newer Clang than CI. If a newer compiler adds a warning that CI
does not see yet, build with `-DKEYMAKER_WERROR=OFF` and report it.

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

```bash
python3 tests/vectors/generate.py --check              # reference vectors unchanged

cmake --preset asan-ubsan && cmake --build --preset asan-ubsan && ctest --preset asan-ubsan
cmake --preset tsan       && cmake --build --preset tsan       && ctest --preset tsan
cmake --preset release    && cmake --build --preset release    && ctest --preset release
scripts/check-hardening.sh build/release/tests/keymaker_tests build/release/compute/keymaker-compute build/release/cli/keymaker

cmake --preset tidy -DBUILD_TESTING=OFF && cmake --build --preset tidy     # zero findings

cmake --preset fuzz && cmake --build --preset fuzz && fuzz/smoke.sh 30     # 30 s per target

# clang-format 19, as pinned by CI (-co also covers files not committed yet)
git ls-files -co --exclude-standard '*.cpp' '*.hpp' | xargs clang-format-19 --dry-run --Werror

grep -c -e Wing4-Clinical -e 4821390756 build/*/tests/air-capture-*.txt   # every line ends in :0
```

Every step must pass. Without `clang-format-19` installed (Arch ships only the
newest), use `uvx --from clang-format==19.1.7 clang-format` in its place.

The end-to-end tests leave `build/<preset>/tests/air-capture-provisioning.txt`
and `air-capture-rogue-device.txt`: every chunk that crossed the simulated air.
The last step checks that neither the Wi-Fi password nor the setup code
appears in them.

## Documents

* Protocol: [`docs/PROTOCOL.md`](docs/PROTOCOL.md)
* Security model (assets, adversaries, goals and their tests, risk register): [`docs/SECURITY_MODEL.md`](docs/SECURITY_MODEL.md)
* Code flow (Mermaid): [`docs/CODE_FLOW.md`](docs/CODE_FLOW.md)
* Code walkthrough: [`docs/CODE_WALKTHROUGH.md`](docs/CODE_WALKTHROUGH.md)
* Provisioning end to end, encryption, scaling: [`docs/PROVISIONING.md`](docs/PROVISIONING.md)
* Compute agent (design, files, privileges, packaging, two-Pi test): [`docs/COMPUTE.md`](docs/COMPUTE.md)
* Configurator (`keymaker`: engine, JSON mode, BlueZ, factory): [`docs/CONFIGURATOR.md`](docs/CONFIGURATOR.md)
* Front ends and integration with the compute application: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
* Releases (checking attestations, installing, desktop launcher): [`docs/RELEASE.md`](docs/RELEASE.md)
* Demo keys (public on purpose): [`demo/pki/`](demo/pki/README.md)
* Test vectors: [`tests/vectors/`](tests/vectors/README.md)

License: Apache-2.0.
