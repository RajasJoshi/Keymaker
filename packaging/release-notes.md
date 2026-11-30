Keymaker @TAG@: secure offline BLE Wi-Fi provisioning for Teton computes (**DEMO**).

## Which file

| Device | Distribution | File |
|---|---|---|
| Compute (Raspberry Pi 5) | Raspberry Pi OS 13 / Debian 13 | `teton-compute_*~debian13_arm64.deb` |
| Compute (PC) | Ubuntu 24.04 | `teton-compute_*~ubuntu24.04_amd64.deb` |
| Provisioning device (Pi) | Raspberry Pi OS 13 / Debian 13 | `keymaker_*~debian13_arm64.deb` |
| Provisioning device (laptop) | Ubuntu 24.04 | `keymaker_*~ubuntu24.04_amd64.deb` |
| Demo factory station only | Debian 13 / Ubuntu 24.04 | `keymaker-demo-factory_*.deb`: the public **demo** CA key, for `keymaker factory personalize` in a lab |
| Provisioning device (laptop) | Arch Linux | `keymaker-*-x86_64.pkg.tar.zst` |

Every `.deb` also exists for the other architecture. Each `.spdx.json` is
the SPDX 3.0.1 SBOM (JSON-LD) of the package with the same name.

## Check before installing

```bash
sha256sum --ignore-missing -c SHA256SUMS
gh attestation verify <file>.deb --repo @REPO@
```

The attestation proves the file was built by this repository's release
workflow from the tagged commit (docs/RELEASE.md §3).

## Install

```bash
sudo apt install ./teton-compute_<version>~debian13_arm64.deb   # on the compute
sudo apt install ./keymaker_<version>~debian13_arm64.deb        # on the provisioning device
sudo apt install ./keymaker-demo-factory_<version>~debian13_arm64.deb   # demo factory station only
sudo pacman -U ./keymaker-<version>-1-x86_64.pkg.tar.zst         # provisioning device on Arch Linux
```

`teton-compute` ships one common, public **demo identity** (Teton-3F9A2C,
setup code 48213-90756) and installs it only on a compute that has no
identity. Never use it outside a lab; `keymaker factory personalize` makes a
unique identity per compute.

Start **Keymaker** from the desktop menu (the GUI, `keymaker-gui`) or
`keymaker` in a terminal on the provisioning device; see docs/CONFIGURATOR.md.
