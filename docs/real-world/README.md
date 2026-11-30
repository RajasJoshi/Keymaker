# Keymaker on real hardware

Photos and logs from provisioning a Teton compute (Raspberry Pi 5) with the
`keymaker` configurator over Bluetooth Low Energy. How to reproduce the run:
`docs/GUIDE.md` §3–§4; how the security claims are checked on hardware:
`docs/EVIDENCE.md`.

Grey boxes cover the test network's name, a user name and hardware addresses.
The setup code that is visible is the public demo code.

## 1. Setup and installation

One Raspberry Pi 5 (`teton`) is the Teton compute; a second Pi (`keymaker`) and
a laptop are provisioning devices.

The compute installs `teton-compute`:

![apt installing teton-compute on the compute](photos/install-compute.png)

The second Pi installs `keymaker` and `keymaker-demo-factory`, and the laptop
installs the Arch package:

![apt installing keymaker and keymaker-demo-factory on the second Pi](photos/install-provisioner.png)

![pacman installing keymaker on the laptop](photos/install-laptop.png)

After a reset the compute is unprovisioned with its setup window open. The audit
reports what a production compute would still need, including the demo identity
and unencrypted storage:

![keymaker-compute status and keymaker-compute-audit](photos/install.png)

<!-- Uncomment each line once its file exists.
![The compute, the second Pi and the laptop](photos/setup.jpg)
![The device label (ID only) and the removable setup card](photos/label-and-card.jpg)

* [Compute: status and audit after installation](logs/01-install.txt)
-->

## 2. Command-line wizard, Pi to Pi

`keymaker --loop` on the second Pi: the setup card and the password are typed
without being shown, the compute is checked to be genuine, and it joins a
WPA3 network.

![The wizard on the second Pi: the compute is online](photos/cli-online.png)

The compute's journal of that session, then its status: provisioned, setup window
closed, Bluetooth off, and no paired device listed.

![The compute's journal, status and Bluetooth state afterwards](photos/status-after.png)

<!-- Uncomment each line once its file exists.
![The wizard on the second Pi](photos/cli-wizard.png)

* [Configurator session](logs/02-cli.txt)
* [Compute journal](logs/02-journal.txt)
* [Compute status](logs/02-status.txt)
-->

## 3. Technician GUI, laptop to Pi

The same process in the GUI, with the compute's journal beside it. The setup card
field is hidden by default; here it is shown with its eye icon.

![The GUI before starting; the compute's setup window is open](photos/gui-start.png)

![The GUI's result page; the compute's journal says provisioned](photos/online.png)

The compute's Wi-Fi interface, without and with a network:

![wlan0 without an address, then with one](photos/wifi-before-after.png)

<!-- Uncomment each line once its file exists.
![Keymaker in the applications menu](photos/gui-menu.png)
![Choosing the network](photos/gui-network.png)

* [Compute journal](logs/03-journal.txt)
-->

## 4. Failures

Five wrong setup codes are refused; the sixth try is locked out before any
code is checked. The compute's journal shows the same attempts.

![Five wrong codes, then locked out](photos/lockout.png)

![The compute's journal: the last session ends with locked out](photos/lockout-journal.png)

A wrong Wi-Fi password comes back as a signed failure, here with the independent
Python client:

![A signed wrong_password result](photos/wrong-password.png)

A joined network that nobody confirms is rolled back. The independent Python
client stops after the signed result, without confirming (`--no-finish`); the
compute removes the network 5 minutes later:

![The Python client stops before confirming](photos/rollback-client.png)

![The compute's journal: pending at 17:43:01, rolled back at 17:48:01](photos/rollback.png)

<!-- Uncomment each line once its file exists.
![A correct code refused while locked, after a restart](photos/lockout-restart.png)

* [Lockout](logs/04-lockout.txt)
* [Rollback](logs/04-rollback.txt)
-->

## 5. Receipts

The CSV export of the second Pi's receipts, each verified offline with only the CA
certificate (network name replaced): [`06-handover.csv`](logs/06-handover.csv).

## 6. After a reboot

The compute stays provisioned and Bluetooth stays off. `LastResult` is the saved
result of the last join.

![Status and Bluetooth state after a reboot](photos/after-reboot.png)

## 7. Bluetooth trace

`btmon` on the compute, two sessions. In both, the two sides pair with LE Secure
Connections and a maximum key size of 16, the link is encrypted with AES-CCM, and the
first write to Keymaker's RX characteristic comes after that.
Excerpt of the first session: [`07-btmon.txt`](logs/07-btmon.txt).

`btmon` sees the data before Bluetooth encrypts it, so what the excerpt shows is what
Keymaker itself sends: the handshake, then AES-GCM records. Reassembled in both
directions, the trace contains neither the setup code, the network's name nor any
credential field in readable form.

<!-- Sections still to be captured. Move each one out of this comment when its files exist.

## Own identity

The compute makes its own key; the factory station signs its request.

![Enrolling and personalizing](photos/enroll.png)

* [Enroll and personalize](logs/05-enroll.txt)
* [Audit afterwards](logs/05-audit.txt)

## Receipt check

An edited receipt is refused.

![Verifying receipts](photos/receipts.png)

* [Receipt check, including an edited copy](logs/06-receipts.txt)
![The trace in Wireshark](photos/wireshark.png)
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
