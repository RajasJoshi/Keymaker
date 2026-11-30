# Setup, usage and testing

How to build Keymaker, try it without any hardware, run it on real devices,
and run the tests. For why it is built this way, read `docs/DESIGN.md`.

Two programs make up the system:

* **`keymaker-compute`** runs on each Teton compute (a Raspberry Pi 5 or an
  Ubuntu PC): it advertises over Bluetooth Low Energy while unprovisioned and
  joins the Wi-Fi network it is given.
* **`keymaker`** runs on the provisioning device (a technician's laptop or
  a Pi): a command-line wizard, a JSON mode for scripts, and `keymaker-gui`,
  a GTK window for technicians.

---

## 1. Try it in five minutes, without hardware

The repository ships a **simulated compute**: the real compute agent behind a
simulated Bluetooth link on localhost, with a fake Wi-Fi network. It needs
only a build (§2).

```bash
# terminal 1: a simulated compute, unprovisioned, with the public demo identity
build/release/tests/keymaker_sim_compute
# prints: PORT 46515      (the port changes every run)

# terminal 2: provision it
build/release/cli/keymaker --sim 46515
```

Answer the wizard:

1. **Setup card:** type `TETON:1;ID=3F9A2C;CODE=4821390756;` (the demo
   compute's card; input is hidden because it holds the setup code).
2. **Network:** choose `StMarys-Devices`.
3. **Password:** type `Wing4-Clinical!` (the simulated network's demo
   password), or anything else first to see a wrong password rejected and
   retried.

You will see `✔ Teton-3F9A2C is online on StMarys-Devices` and a receipt
path. Then:

```bash
build/release/cli/keymaker verify-receipts      # every receipt "ok", checked offline
build/release/cli/keymaker export-csv           # a handover sheet on stdout
```

The simulated compute serves one session and exits; start it again for the
next try. Things to try:

| Try | What happens |
|---|---|
| a wrong code: `TETON:1;ID=3F9A2C;CODE=1111122222;` | "Wrong setup code"; after five wrong codes it is locked out (30 s, doubling) |
| the device label: `TETON:1;ID=3F9A2C;` | "this is the device label (ID only): scan the setup card" |
| `keymaker --sim PORT --json` | the JSON Lines protocol a script or the GUI speaks |
| `python3 gui/keymaker_gui.py --sim PORT --keymaker build/release/cli/keymaker` | the technician GUI against the simulated compute |

---

## 2. Build from source

**Requirements:** Clang 19 or newer, CMake 3.25+, Ninja, OpenSSL 3.0+,
nlohmann-json 3.11+, GoogleTest, and for the compute agent GLib, libnm and
libsystemd development files.

```bash
# Ubuntu 24.04 / Debian 13 / Raspberry Pi OS 13
sudo apt install -y clang-19 clang-tidy-19 clang-format-19 lld-19 libclang-rt-19-dev \
    cmake ninja-build libssl-dev nlohmann-json3-dev libgtest-dev python3-cryptography \
    pkgconf libglib2.0-dev libnm-dev libsystemd-dev dbus dpkg-dev
export CXX=clang++-19

# Arch Linux
sudo pacman -S --needed clang compiler-rt lld cmake ninja openssl nlohmann-json gtest \
    python-cryptography pkgconf glib2 libnm systemd-libs dbus
export CXX=clang++
```

```bash
cmake --preset release && cmake --build --preset release
```

Results: `build/release/cli/keymaker`, `build/release/compute/keymaker-compute`,
`build/release/tests/keymaker_sim_compute`. For the GUI also install PyGObject
and GTK 4 (`python3-gi gir1.2-gtk-4.0`, or `python-gobject gtk4` on Arch).

---

## 3. Install on real devices

Packages come from the project's GitHub Releases (or a CI run). Check them
first (`docs/RELEASE.md` §3):

```bash
sha256sum --ignore-missing -c SHA256SUMS
gh attestation verify <file> --repo <owner>/Keymaker
```

| Device | Install |
|---|---|
| **Compute** (Raspberry Pi 5 on Raspberry Pi OS 13) | `sudo apt install ./teton-compute_<ver>~debian13_arm64.deb` |
| **Compute** (Ubuntu 24.04 PC) | `sudo apt install ./teton-compute_<ver>~ubuntu24.04_amd64.deb` |
| **Provisioning device** (Pi or Debian/Ubuntu laptop) | `sudo apt install ./keymaker_<ver>~<distro>_<arch>.deb` |
| **Provisioning device** (Arch laptop) | `sudo pacman -U ./keymaker-<ver>-1-x86_64.pkg.tar.zst` |

`teton-compute` installs the public **demo identity** (`Teton-3F9A2C`, setup
code `48213-90756`) when the compute has none, starts `keymaker-compute`, and
opens a 15-minute setup window. Reboot the compute once after the first
installation, so that its Bluetooth settings take full effect (`docs/COMPUTE.md`
§4.2). The demo identity is for a lab only:
`keymaker factory personalize` makes a unique one (§5).

**On the provisioning device, turn on private Bluetooth addresses**, so that it
cannot be recognised between sites by a fixed address (`docs/SECURITY_MODEL.md`
G11). In `/etc/bluetooth/main.conf`, under `[General]`, set `Privacy = device`,
then `sudo systemctl restart bluetooth`. This applies to the whole device, not
only Keymaker, and disconnects Bluetooth devices in use. It is not set by the
package. Do not set it on the compute.

On the compute, `sudo keymaker-compute status` shows the state (or add your
user to the `keymaker-admin` group to run it, `reset` and `open-window`
without sudo).

---

## 4. Use it

### 4.1 Provision a compute

On the provisioning device, within the compute's setup window:

* **Terminal:** `keymaker`, then the setup card, the network, the password.
* **Desktop:** **Keymaker** in the applications menu (the GUI), or
  **Keymaker (terminal)**.

The compute joins the network, signs the result, and turns Bluetooth off.
The receipt goes to `~/.local/share/keymaker/receipts/`.

### 4.2 Many computes

* `keymaker --loop`, or **Several computes (batch)** in the GUI: one compute
  after another; Enter (or Done) ends with a summary.
* `keymaker --ssid NAME --security wpa2 --country GB`: skip the network
  question for every compute.

### 4.3 Receipts and handover

```bash
keymaker verify-receipts                  # re-check every receipt with only the CA certificate
keymaker export-csv --out handover.csv    # one verified row per compute; never overwrites
```

### 4.4 On the compute

| Command | Does |
|---|---|
| `sudo keymaker-compute status` | state, setup window, last result |
| `sudo keymaker-compute open-window` | reopen the 15-minute setup window of an unprovisioned compute |
| `sudo keymaker-compute reset` | back to unprovisioned (deletes Keymaker's Wi-Fi connection, keeps the identity and the attempt counter) |
| `sudo keymaker-compute-audit` | read-only hardening report (`docs/COMPUTE.md` §7.2) |

### 4.5 When something goes wrong

Every failure is reported in plain language with what to do; the full list
is in `docs/CONFIGURATOR.md` §4. The common ones: *not advertising* (the
setup window closed: power-cycle or `open-window`), *wrong setup code*
(check the card; five tries, then a lockout of 30 s doubling to 1 hour),
*password rejected* (try again in the same session), *connection lost* (also
after 2 minutes without activity, so have the Wi-Fi password ready).

> **Pairing fails or is slow on a desktop image?** The desktop's audio software
> (PipeWire) can offer Bluetooth MIDI and interfere with pairing. Prefer
> Raspberry Pi OS Lite on computes; what to check and the workaround are in
> `docs/COMPUTE.md` §4.2.

---

## 5. Give a compute its own identity

In production every compute has its own key, certificate and setup code. The
key never leaves the compute:

```bash
# on the compute
sudo keymaker-compute enroll --device-id 7C21E0 --out 7C21E0.csr
# at the factory station (in a lab, `keymaker-demo-factory` provides the demo CA key)
keymaker factory personalize --ca-cert /usr/share/keymaker/teton-demo-root-ca.crt \
    --ca-key /usr/share/keymaker/demo-factory/teton-demo-root-ca.key --csr 7C21E0.csr --out ids/
# copy ids/7C21E0/device.crt and verifier.json back to /var/lib/keymaker/identity/ on the compute
```

Print `device-label.txt` (ID only) for the compute and `setup-card.txt` (the
code) for the removable card, then delete `ids/`: Keymaker keeps no copy of
any code. Details: `docs/CONFIGURATOR.md` §6, `docs/PROVISIONING.md` §1.1.

---

## 6. Test

### 6.1 The full check

Every step must pass; CI runs the same on every change.

```bash
python3 tests/vectors/generate.py --check        # C++ matches the independent Python reference

cmake --preset asan-ubsan && cmake --build --preset asan-ubsan && ctest --preset asan-ubsan
cmake --preset tsan       && cmake --build --preset tsan       && ctest --preset tsan
cmake --preset release    && cmake --build --preset release    && ctest --preset release
scripts/check-hardening.sh build/release/tests/keymaker_tests build/release/compute/keymaker-compute build/release/cli/keymaker

cmake --preset tidy -DBUILD_TESTING=OFF && cmake --build --preset tidy     # zero findings
cmake --preset fuzz && cmake --build --preset fuzz && fuzz/smoke.sh 30     # 30 s per target
git ls-files '*.cpp' '*.hpp' | xargs clang-format-19 --dry-run --Werror
grep -c -e Wing4-Clinical -e 4821390756 build/release/tests/air-capture-*.txt   # every line ends in :0
```

`ctest --preset release` runs 127 entries:

| Group | What it proves |
|---|---|
| Protocol and attacks (`Session.*`, `Spake2Plus.*`, `Vectors.*`, `EndToEnd.*`) | byte-for-byte agreement with the Python reference and RFC vectors; fake computes, man in the middle, replay, tampering, wrong codes, lockout, padding; no plaintext on the simulated air |
| Compute agent (`Compute.*`, `ComputeFiles.*`, `ComputeDbus.*`) | lifecycle, setup window, commit and rollback, files that fail closed, privileged methods refused for normal users, no secret in the journal, status or state file |
| Configurator (`Engine.*`, `Receipts.*`, `Factory.*`) | the engine against the real agent, receipts verified and tamper-evident, CSV safety, identities and certificate requests |
| End to end (`Cli.EndToEnd`, `Gui.Driver`, `Compute.PythonConfiguratorOverSim`) | the real `keymaker` binary, the GUI's driver, and an independent Python configurator, all against the real agent |

### 6.2 On real hardware

Two devices: a compute and a provisioning device, both with Bluetooth. The
procedure to show the link is LE Secure Connections with a 16-byte key,
an unencrypted write is refused, and no secret reaches the air, the journal,
D-Bus or any process argument is in `docs/EVIDENCE.md`.
