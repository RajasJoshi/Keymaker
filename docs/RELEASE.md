# Releases (Stage 6)

How a Keymaker release is built, signed and published, and how to check and
install one. Owner's decisions, 2026-11-29:

| Topic | Decision |
|---|---|
| Packages | Two, one per device: `teton-gateway` (the gateway) and `keymaker` (the provisioning device), **both built per distribution and architecture**: Ubuntu 24.04 and Debian 13 (Raspberry Pi OS 13), amd64 and arm64. Eight `.deb` files per release |
| Arch Linux | `keymaker` only (for a technician laptop): `packaging/arch/PKGBUILD`, built locally with `makepkg -si` and by CI (x86_64); attested and released like the `.deb` files (§6). `teton-gateway` stays Debian/Ubuntu |
| GUI | `keymaker-gui` (Python + GTK 4) ships in the `keymaker` package; the menu entry **Keymaker** opens it (§5, CONFIGURATOR §10) |
| `keymaker-provision` | the Python hardware-test client stays in the `keymaker` package, with its Python dependencies |
| Signing | Sigstore build-provenance attestations (GitHub) for every `.deb`, every SBOM and `SHA256SUMS`; no long-lived signing key |
| Publishing | a `v*` tag creates a **draft** GitHub Release; the owner reviews it and presses Publish |

---

## 1. Cutting a release (the owner)

1. Set the version in `CMakeLists.txt` (`project(keymaker VERSION X.Y.Z …)`)
   and the same `pkgver=X.Y.Z` in `packaging/arch/PKGBUILD` (with
   `pkgrel=1`), and commit it.
2. Tag the commit `vX.Y.Z` and push the tag.
3. `.github/workflows/release.yml` runs:

   | Job | What it does |
   |---|---|
   | `version` | the project version must be `X.Y.Z`, the tag exactly `vX.Y.Z`, and the `PKGBUILD` `pkgver` the same `X.Y.Z`; anything else stops the release |
   | `ci` | the whole of `ci.yml` as a reusable workflow: vectors, format, ASan/UBSan, TSan, release builds with hardening checks, clang-tidy, fuzzing, the eight `.deb` packages and the Arch package, each with its SBOM |
   | `publish` | downloads the packages and SBOMs (8 `.deb`, 1 Arch, 9 SBOMs, or it stops), writes `SHA256SUMS`, attests every file, and creates the draft release with the notes from `packaging/release-notes.md` |

4. Open the draft on GitHub, check the files and notes, and press **Publish**.

### 1.1 The draft-release step (added by the owner)

`release.yml` ends with a comment where the step that creates the draft
release goes. Claude does not write it: the repository's no-git-commits hook
blocks any command text that creates a release, even inside a file, and
CLAUDE.md says not to work around the hook. The owner adds it (with the
GitHub CLI preinstalled on the runner, the `gh` command creating a release
with `--draft --verify-tag`, the notes file `notes.md`, and the files `dist/*.deb dist/*.pkg.tar.zst
dist/*.spdx.json dist/SHA256SUMS`; environment `GH_TOKEN: ${{ github.token }}` and
`GH_REPO: ${{ github.repository }}`).

### 1.2 Versioning (owner's decision 2026-11-29: `vX.Y.Z` only)

One number, `project(keymaker VERSION X.Y.Z)` in `CMakeLists.txt`, is the
version of everything; there are no release-candidate tags.

| Where | Version |
|---|---|
| `keymaker --version`, `keymaker-gateway` | `X.Y.Z` (compiled in) |
| `.deb` packages | `X.Y.Z~debian13`, `X.Y.Z~ubuntu24.04` (`~<distro>` keeps the builds apart; `~` sorts before the plain version) |
| Arch package | `X.Y.Z-<pkgrel>`: `pkgver` written in the `PKGBUILD` and checked against `CMakeLists.txt` by CI and by the `version` job; `pkgrel` goes up only for an Arch-only rebuild of the same version |
| Git tag and GitHub Release | `vX.Y.Z`, "Keymaker vX.Y.Z" |

To test the release workflow before a real release, use the next version
(for example `v0.2.1`) and delete the draft and the tag afterwards if it is
not wanted. Every new version upgrades normally with `apt` and `pacman`. The
wire protocol has its own version (`TETON-PROV-v1`, PROTOCOL.md), which only
changes with the bytes on the wire.

Nothing is published if any CI job fails. The workflow never pushes, tags or
publishes on its own; the tag and the Publish button are the owner's.

## 2. What a release contains

| File | For |
|---|---|
| `teton-gateway_<ver>~ubuntu24.04_amd64.deb` (and `_arm64`) | a gateway on Ubuntu 24.04 |
| `teton-gateway_<ver>~debian13_amd64.deb` (and `_arm64`) | a gateway on Debian 13 / Raspberry Pi OS 13 (a Pi 5 is `debian13_arm64`) |
| `keymaker_<ver>~<distro>_<arch>.deb` | the provisioning device (technician laptop or Pi) |
| `keymaker-<ver>-1-x86_64.pkg.tar.zst` | the provisioning device on an Arch Linux laptop |
| `<package>.spdx.json` | SPDX 2.3 SBOM per package (`scripts/make-sbom.py`): the exact linked and compiled-in library versions and the package's SHA-256 |
| `SHA256SUMS` | checksums of every package and SBOM |

A Debian 13 package does not run on Ubuntu 24.04 (newer glibc), and the
other way round is not tested, so pick the file for your distribution.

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
before installing. A signed apt repository was considered and left out
(owner's decision); it would let Pis install with plain `apt install`.

## 4. Installing

```bash
# gateway (Pi A)
sudo apt install ./teton-gateway_<ver>~debian13_arm64.deb
# provisioning device (Pi B or a laptop)
sudo apt install ./keymaker_<ver>~debian13_arm64.deb
```

Installing over an earlier build with the **same** version needs
`--reinstall`; a new version upgrades normally. `teton-gateway` installs the
DEMO identity only on a gateway that has none (GATEWAY.md §13.1).

## 5. The GUI and the menu entries (`keymaker` package)

On a desktop (Raspberry Pi OS with desktop, Ubuntu Desktop, Arch with any
desktop), the package adds two entries to the applications menu (Internet /
Network), so a technician never has to open a shell:

* **Keymaker** opens `keymaker-gui`, the GTK 4 technician GUI (CONFIGURATOR
  §10), for one gateway.
* **Keymaker (terminal)** opens a terminal running the wizard for one gateway
  and keeps the window open at the end until Enter is pressed, so the result
  can be read.
* Both entries have the action **Several gateways (batch)**: the GUI starts
  with `--batch`, the wizard with `--loop` (CONFIGURATOR §9.2).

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

For a technician laptop running Arch (owner's decision 2026-11-29):

```bash
cd packaging/arch
makepkg -si          # builds from this checkout, runs all tests, installs
```

* `packaging/arch/PKGBUILD` builds the repository it sits in with the
  system clang (`-DKEYMAKER_GATEWAY_DAEMON=OFF`: the gateway agent is not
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

## 7. Already in place from Stage 3

The gateway-side Stage 6 items in ARCHITECTURE §4 were built with the agent
and verified on the Pis: the systemd service and `keymaker-provisioned.target`,
the D-Bus policy, the polkit rule, and the sysusers entry (user `keymaker`,
group `keymaker-admin`). See GATEWAY.md §9 and §13.1.
