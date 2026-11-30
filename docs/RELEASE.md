# Releases

How a Keymaker release is built, signed and published, and how to check and
install one.

| Topic | Choice |
|---|---|
| Packages | One per device, `teton-compute` (the compute) and `keymaker` (the provisioning device). Both are **built per distribution and architecture**: Ubuntu 24.04 and Debian 13 (Raspberry Pi OS 13), amd64 and arm64. Plus, for the demo only, `keymaker-demo-factory` with the demo CA private key (§2.1). Twelve `.deb` files per release |
| Arch Linux | `keymaker` only (for a technician laptop): `packaging/arch/PKGBUILD`, built locally with `makepkg -si` and by CI (x86_64); attested and released like the `.deb` files (§6). `teton-compute` stays Debian/Ubuntu |
| GUI | `keymaker-gui` (Python + GTK 4) ships in the `keymaker` package; the menu entry **Keymaker** opens it (§5, CONFIGURATOR §9) |
| `keymaker-provision` | the Python test client ships in the `keymaker` package, with its Python dependencies |
| Signing | Sigstore build-provenance attestations (GitHub) for every `.deb`, every SBOM and `SHA256SUMS`; no long-lived signing key |
| Publishing | a `v*` tag creates a **draft** GitHub Release; a maintainer reviews it and presses Publish |
| Workflow actions | every third-party action is pinned by full commit SHA, with its version in a comment (`actions/checkout@3d3c42e… # v7.0.1`), so a moved or hijacked tag cannot change what builds and attests a release. `.github/dependabot.yml` proposes updates weekly; review the action's release before merging |

---

## 1. Cutting a release

1. Set the version in `CMakeLists.txt` (`project(keymaker VERSION X.Y.Z …)`)
   and the same `pkgver=X.Y.Z` in `packaging/arch/PKGBUILD` (with
   `pkgrel=1`), and commit it.
2. Tag the commit `vX.Y.Z` and push the tag.
3. `.github/workflows/release.yml` runs:

   | Job | What it does |
   |---|---|
   | `version` | the project version must be `X.Y.Z`, the tag exactly `vX.Y.Z`, and the `PKGBUILD` `pkgver` the same `X.Y.Z`; anything else stops the release |
   | `ci` | the whole of `ci.yml` as a reusable workflow: vectors, format, ASan/UBSan, TSan, release builds with hardening checks, clang-tidy, Python lint, fuzzing, the twelve `.deb` packages and the Arch package, each with its validated SBOM |
   | `publish` | downloads the packages and SBOMs (12 `.deb`, 1 Arch, 13 SBOMs, or it stops), writes `SHA256SUMS`, attests every file, and creates the draft release with the notes from `packaging/release-notes.md` |

4. Open the draft on GitHub, check the files and notes, and press **Publish**.

### 1.1 The draft-release step

The last step of `release.yml`, **Draft release**, creates the draft with the
GitHub CLI on the runner (`--draft --verify-tag`, the notes from `notes.md`,
the files `dist/*.deb dist/*.pkg.tar.zst dist/*.spdx.json dist/SHA256SUMS`;
`GH_TOKEN` and `GH_REPO` from the workflow).

### 1.2 Versioning (`vX.Y.Z` only)

One number, `project(keymaker VERSION X.Y.Z)` in `CMakeLists.txt`, is the
version of everything; there are no release-candidate tags.

| Where | Version |
|---|---|
| `keymaker --version`, `keymaker-compute` | `X.Y.Z` (compiled in) |
| `.deb` packages | `X.Y.Z~debian13`, `X.Y.Z~ubuntu24.04` (`~<distro>` keeps the builds apart; `~` sorts before the plain version) |
| Arch package | `X.Y.Z-<pkgrel>`: `pkgver` written in the `PKGBUILD` and checked against `CMakeLists.txt` by CI and by the `version` job; `pkgrel` goes up only for an Arch-only rebuild of the same version |
| Git tag and GitHub Release | `vX.Y.Z`, "Keymaker vX.Y.Z" |

To test the release workflow before a real release, use the next version
(for example `v1.0.1`) and delete the draft and the tag afterwards if it is
not wanted. Every new version upgrades normally with `apt` and `pacman`. The
wire protocol has its own version (`TETON-PROV-v1`, PROTOCOL.md), which only
changes with the bytes on the wire.

Nothing is published if any CI job fails. The workflow never pushes, tags or
publishes on its own; the tag and the Publish button are a maintainer's.

### 1.3 Repository settings that protect releases (R21)

The attestations prove a file came from this repository's release workflow;
they are only as strong as the control over that workflow
(SECURITY_MODEL R21). In the repository settings:

1. **Two-factor authentication** for every account with write access.
2. **Branch protection on `main`:** pull requests only, CI (and CodeQL)
   required to pass, at least one review, no force-pushes.
3. **Tag protection:** a ruleset so only maintainers can create `v*` tags.
4. **`release` environment** (Settings → Environments → New environment
   `release`): add the maintainers as required reviewers. The `publish` job runs in
   this environment, so after CI passes it waits for a maintainer's approval before
   anything is attested or drafted. Without the setting GitHub creates the
   environment unprotected and the job runs straight away.
5. **Dependabot pull requests** (`.github/dependabot.yml`): read the action's
   release notes before merging a new pinned SHA.

## 2. What a release contains

| File | For |
|---|---|
| `teton-compute_<ver>~ubuntu24.04_amd64.deb` (and `_arm64`) | a compute on Ubuntu 24.04 |
| `teton-compute_<ver>~debian13_amd64.deb` (and `_arm64`) | a compute on Debian 13 / Raspberry Pi OS 13 (a Pi 5 is `debian13_arm64`) |
| `keymaker_<ver>~<distro>_<arch>.deb` | the provisioning device (technician laptop or Pi) |
| `keymaker-demo-factory_<ver>~<distro>_<arch>.deb` | **demo only**: the demo CA private key, for `keymaker factory personalize` in a lab (§2.1) |
| `keymaker-<ver>-1-x86_64.pkg.tar.zst` | the provisioning device on an Arch Linux laptop |
| `<package>.spdx.json` | SPDX 3.0.1 SBOM (JSON-LD, validated in CI with `spdx3-validate`) per package (`scripts/make-sbom.py`): the exact linked and compiled-in library versions and the package's SHA-256 |
| `SHA256SUMS` | checksums of every package and SBOM |

A Debian 13 package does not run on Ubuntu 24.04 (newer glibc), and the
other way round is not tested, so pick the file for your distribution.

### 2.1 The demo factory key (`keymaker-demo-factory`)

For the demo, the demo CA's private key ships in
its own package, so the factory step (`keymaker-compute enroll` → `keymaker
factory personalize --csr`, CONFIGURATOR.md §6) works on a lab machine right
after install:

| | |
|---|---|
| Installs | `/usr/share/keymaker/demo-factory/teton-demo-root-ca.key` (0644), the key of the CA whose certificate `keymaker` ships as `/usr/share/keymaker/teton-demo-root-ca.crt` |
| Depends on | `keymaker` |
| Use | `keymaker factory personalize --ca-cert /usr/share/keymaker/teton-demo-root-ca.crt --ca-key /usr/share/keymaker/demo-factory/teton-demo-root-ca.key --csr 7C21E0.csr --out ids/` |
| Arch Linux | not packaged; use `demo/pki/teton-demo-root-ca.key` from the repository |

**Why a separate package:** the key is public anyway (`demo/pki/`), but with
it anyone can mint certificates the demo CA trusts. `keymaker` itself never
carries a CA key (CI checks that), so a technician's device can only sign
when someone installs this package on purpose. Install it only on the machine
that plays the factory station, never where real devices are provisioned; a
production CA key lives in an HSM at the factory (SECURITY_MODEL R6, R18).

## 3. Checking a download

**Checksums** (integrity; any machine, offline):

```bash
sha256sum --ignore-missing -c SHA256SUMS
```

**Attestations** (who built it, from which commit, with which workflow):

```bash
gh attestation verify keymaker_<ver>~debian13_arm64.deb --repo <owner>/Keymaker
```

`gh` checks the Sigstore signature, that the certificate was issued to this
repository's `release.yml` workflow, and that the digest matches the file.
The output names the commit and the tag the package was built from. Offline,
fetch the bundle first on a connected machine
(`gh attestation download <file> --repo <owner>/Keymaker`) and verify with
`--bundle <file>.jsonl` where the file is used.

**What this proves and what it does not.** It proves the package was built
by this repository's release workflow from the named commit, and was not
changed afterwards. It does not prove the source is free of bugs, and it is
not an apt repository signature: `apt` does not check attestations, so check
before installing. A signed apt repository is not provided; it would let
computes install with plain `apt install`.

## 4. Installing

```bash
# compute
sudo apt install ./teton-compute_<ver>~debian13_arm64.deb
# provisioning device (technician laptop or Pi)
sudo apt install ./keymaker_<ver>~debian13_arm64.deb
# demo factory station only (§2.1)
sudo apt install ./keymaker-demo-factory_<ver>~debian13_arm64.deb
```

Installing over an earlier build with the **same** version needs
`--reinstall`; a new version upgrades normally. Reboot a compute once after the
first installation (Bluetooth settings, COMPUTE.md §4.2). `teton-compute` installs the
DEMO identity only on a compute that has none (COMPUTE.md §13).

## 5. The GUI and the menu entries (`keymaker` package)

On a desktop (Raspberry Pi OS with desktop, Ubuntu Desktop, Arch with any
desktop), the package adds two entries to the applications menu (Internet /
Network), so a technician never has to open a shell:

* **Keymaker** opens `keymaker-gui`, the GTK 4 technician GUI (CONFIGURATOR
  §9), for one compute.
* **Keymaker (terminal)** opens a terminal running the wizard for one compute
  and keeps the window open at the end until Enter is pressed, so the result
  can be read.
* Both entries have the action **Several computes (batch)**: the GUI starts
  with `--batch`, the wizard with `--loop` (CONFIGURATOR §8.2).

| File | Installed as |
|---|---|
| `gui/keymaker_gui.py`, `packaging/configurator/keymaker-gui` | `/usr/share/keymaker/keymaker_gui.py`, `/usr/bin/keymaker-gui` |
| `packaging/configurator/com.example.Keymaker.desktop` | `/usr/share/applications/` (named after the GUI's application ID, so desktops match the window to its entry and icon) |
| `packaging/configurator/keymaker-terminal.desktop` | `/usr/share/applications/` (`Terminal=true`) |
| `packaging/configurator/keymaker-desktop` | `/usr/share/keymaker/keymaker-desktop`: runs `keymaker` with its arguments (`--loop` from the batch action), then waits for Enter |
| `packaging/configurator/keymaker.svg` | `/usr/share/icons/hicolor/scalable/apps/keymaker.svg` |

Both entries are checked with `desktop-file-validate` in CI. On Debian and
Ubuntu the GUI's libraries (`python3-gi`, `gir1.2-gtk-4.0`) are Recommends,
which `apt` installs by default; on Arch they are dependencies.

## 6. Arch Linux (`keymaker` only)

For a technician laptop running Arch:

```bash
cd packaging/arch
makepkg -si          # builds from this checkout, runs all tests, installs
```

* `packaging/arch/PKGBUILD` builds the repository it sits in with the
  system clang (`-DKEYMAKER_COMPUTE_DAEMON=OFF`: the compute agent is not
  part of this package), runs the whole test suite in `check()`, and installs
  the `configurator` CMake component: `keymaker`, `keymaker-gui`,
  `keymaker-provision`, the menu entries and the demo CA. `options=(!lto
  !debug)`: the project sets its own flags, and one package is enough.
* Depends: `glib2 openssl bluez python python-gobject gtk4`; optional for
  `keymaker-provision`: `python-cryptography python-bleak python-dbus-fast`.
* CI job `arch-package` (an `archlinux:latest` container, x86_64): checks
  that `pkgver` equals the CMake project version, runs `makepkg` (build, all
  tests, package), installs the result, runs `keymaker --version` and
  `keymaker-gui --help`, validates the menu entries, checks the binary's
  hardening, and writes the SBOM (`make-sbom.py` reads `.PKGINFO` and asks
  `pacman` for versions).
* Arch is a rolling release: CI builds against the current Arch packages,
  so a package from an older release may need rebuilding with `makepkg` after
  a big system update (a new OpenSSL or glib soname).
* Bluetooth on the laptop: `sudo systemctl enable --now bluetooth` once.
* The GUI runs on Arch as on Debian (GTK 4 from `gtk4`, PyGObject from
  `python-gobject`); without installing, `python3 gui/keymaker_gui.py` runs
  it from the checkout against `build/release/cli/keymaker`.
