# Keymaker on real hardware

Photos and logs from provisioning a Teton compute (Raspberry Pi 5) with the
`keymaker` configurator over Bluetooth Low Energy. How to reproduce the run:
`docs/GUIDE.md` §3–§4; how the security claims are checked on hardware:
`docs/EVIDENCE.md`.

## Setup

<!-- Uncomment each line once the file is in photos/.
![The compute and the provisioning device on the bench](photos/setup.jpg)
![The device label (ID only) and the removable setup card](photos/label-and-card.jpg)
-->

## Provisioning

<!--
![The command-line wizard: setup card, network, password](photos/cli-wizard.png)
![The technician GUI during a session](photos/gui-session.png)
![The result: the compute is online](photos/online.png)
-->

## Logs

| Log | Shows | File |
|---|---|---|
| Configurator session | the wizard from setup card to signed result | <!-- [keymaker.txt](logs/keymaker.txt) --> |
| Compute journal | the agent's side of the same session (`journalctl -u keymaker-compute`) | <!-- [compute-journal.txt](logs/compute-journal.txt) --> |
| Compute status | `keymaker-compute status` after provisioning | <!-- [status.txt](logs/status.txt) --> |
| Receipt check | `keymaker verify-receipts` | <!-- [verify-receipts.txt](logs/verify-receipts.txt) --> |
| BLE trace excerpt | pairing (Secure Connections, 16-byte key), Encryption Change, ciphertext-only writes (`btmon`) | <!-- [btmon.txt](logs/btmon.txt) --> |

## Before adding a photo or log

* Use the demo identity and a test network. No real Wi-Fi password, setup
  code, site name or person may appear.
* Crop or blur screens, labels and anything in the background that identifies
  a place or a person.
* Replace real Bluetooth and Wi-Fi MAC addresses, BSSIDs and hostnames in logs
  with placeholders (for example `AA:BB:CC:DD:EE:01`).
* Search each log for the secrets as in `docs/EVIDENCE.md` §2; every search
  must find nothing. A `btmon` excerpt shows only the lines the table names,
  not a whole capture.
* Keep photos under about 1 MB each (JPEG for photos, PNG for screenshots).
