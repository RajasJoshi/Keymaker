# Keymaker on real hardware

Photos and logs from provisioning a Teton compute (Raspberry Pi 5) with the
`keymaker` configurator over Bluetooth Low Energy. How to reproduce the run:
`docs/GUIDE.md` §3–§4; how the security claims are checked on hardware:
`docs/EVIDENCE.md`.

## 1. Setup and installation

One Raspberry Pi 5 is the Teton compute; a second Pi and a laptop are
provisioning devices.

<!-- Uncomment each line once its file exists.
![The compute, the second Pi and the laptop](photos/setup.jpg)
![The device label (ID only) and the removable setup card](photos/label-and-card.jpg)
![Package installation and first status](photos/install.png)

* [Compute: status and audit after installation](logs/01-install.txt)
-->

## 2. Command-line wizard, Pi to Pi

A wrong Wi-Fi password is rejected and retried in the same session; the
result is signed, and Bluetooth is switched off.

<!-- Uncomment each line once its file exists.
![The wizard on the second Pi](photos/cli-wizard.png)
![The compute is online](photos/cli-online.png)

* [Configurator session](logs/02-cli.txt)
* [Compute journal](logs/02-journal.txt)
* [Compute status](logs/02-status.txt)
-->

## 3. Technician GUI, laptop to Pi

The same process in the GUI, opened from the applications menu.

<!-- Uncomment each line once its file exists.
![Keymaker in the applications menu](photos/gui-menu.png)
![Setup card page](photos/gui-start.png)
![Choosing the network](photos/gui-network.png)
![The result](photos/online.png)

* [Compute journal](logs/03-journal.txt)
-->

## 4. Failures

Wrong setup codes lead to a lockout that survives a restart; a network that
nobody confirms is rolled back.

<!-- Uncomment each line once its file exists.
![Locked out after five wrong codes](photos/lockout.png)
![Rolled back](photos/rollback.png)

* [Lockout](logs/04-lockout.txt)
* [Rollback](logs/04-rollback.txt)
-->

## 5. Own identity

The compute makes its own key; the factory station signs its request.

<!-- Uncomment each line once its file exists.
![Enrolling and personalizing](photos/enroll.png)

* [Enroll and personalize](logs/05-enroll.txt)
* [Audit afterwards](logs/05-audit.txt)
-->

## 6. Receipts and reboot

Every receipt verifies offline, an edited copy does not, and the compute stays
provisioned after a reboot.

<!-- Uncomment each line once its file exists.
![Verifying receipts](photos/receipts.png)

* [Receipt check, including an edited copy](logs/06-receipts.txt)
* [Status after a reboot](logs/06-reboot.txt)
-->

## 7. Bluetooth trace

Pairing with Secure Connections and a 16-byte key, encryption before any data,
and only ciphertext afterwards (`docs/EVIDENCE.md` E1).

<!-- Uncomment each line once its file exists.
![The trace in Wireshark](photos/wireshark.png)

* [`btmon` excerpt](logs/07-btmon.txt)
-->

## Before adding a photo or log

* Use the demo identity and a test network. No real Wi-Fi password, setup
  code, site name or person may appear.
* Crop or blur screens, labels and anything in the background that identifies
  a place or a person.
* Replace real Bluetooth and Wi-Fi MAC addresses, BSSIDs and hostnames in logs
  with placeholders (for example `AA:BB:CC:DD:EE:01`).
* Search each log for the secrets as in `docs/EVIDENCE.md` §2; every search
  must find nothing. The `btmon` excerpt shows only pairing, encryption and a
  few writes, not a whole capture.
* Keep photos under about 1 MB each (JPEG for photos, PNG for screenshots).
