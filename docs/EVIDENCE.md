# Security and failure evidence

What Keymaker's security claims rest on, and how each is proved. Automated
checks run in CI on every change. Hardware evidence is captured with standard
tools (`btmon`, Wireshark, `dbus-monitor`, `journalctl`, `grep`) on a compute
and a provisioning device; the procedure is below. The security goals and
invariants these support are in `docs/SECURITY_MODEL.md` (§6, §8).

## 1. What is proved where

| Claim (SECURITY_MODEL) | Automated, every CI run | On hardware (§3) |
|---|---|---|
| No plaintext credentials or code on the air (G1) | air captures of full sessions searched (`EndToEnd.*`, CI grep) | E1: the compute's BLE trace searched |
| LE Secure Connections, 16-byte key, encrypted before any data (PROTOCOL §2.5, L1) | not testable on the simulated link | E1: pairing flags, key size, Encryption Change before the first write |
| An unencrypted write is refused (RX is `encrypt-write`) | — | E3: ATT error before encryption |
| No secret in the journal, the D-Bus status or the state file (invariant 6) | `Compute.NoSecretReachesTheJournalTheStatusServiceOrTheStateFile` | E2: the real journal, the agent's D-Bus traffic, state files, NetworkManager without `-s` |
| No secret in JSON mode or arguments (invariant 11) | `Cli.EndToEnd`, `Gui.Driver` | E4: process command lines during a GUI session |
| Failures are safe (G5, G9, G16) | attack and failure tests (SECURITY_MODEL §6), 9 fuzzers | E5: wrong code ×5 → lockout; link cut → rollback |
| No bond kept (G6) | — | E1/E4: `bluetoothctl devices Paired` empty on both sides |

## 2. What to search for

The secrets of the session: every Wi-Fi password typed (the wrong ones too)
and the setup code in both forms (`4821390756`, `48213-90756`). Search each
capture for them as text and, for binary data, as hex. Never type them on a
command line others can read: read each into a shell variable with
`read -rs PW` and use `grep -c -F -- "$PW" FILE` (must print 0), then
`unset PW`.

## 3. Hardware procedure (a compute and a provisioning device, demo identity)

Start from an unprovisioned compute (`sudo keymaker-compute reset`) and no
bonds on either device (`bluetoothctl devices Paired` prints nothing). Keep every
capture in a private directory (`mkdir -m 700 ~/ev`).

**E1: the link, captured on the compute.**
```bash
# on the compute
sudo btmon -w ~/ev/compute.btsnoop          # leave running; Ctrl-C after the session
# on the provisioning device: keymaker, the demo setup card, a wrong password first, then the right one
```
Open `compute.btsnoop` in Wireshark (or `btmon -r ~/ev/compute.btsnoop`):
* `btsmp` (Pairing Request and Response): `AuthReq` has **Secure Connections**
  set on both; `Max Encryption Key Size` **16** on both; IO capability
  NoInputNoOutput (Just Works).
* `bthci_evt.code == 0x08` (Encryption Change): **enabled**, and it comes
  before the first `btatt` Write Request to the RX handle.
* `btatt`: to and from Keymaker's service, only the four handshake messages and
  then `{"t":"enc",…}` records, whose `ct` is base64 ciphertext in steps of 256 bytes
  of plaintext. `btmon` records before Bluetooth encrypts, so this is Keymaker's
  own layer; the SSID, the password and the code must not be readable.
* LE Connection Complete: the peer address is random (resolvable private) when
  the provisioning device sets `Privacy = device` (CONFIGURATOR §5); otherwise
  it is the adapter's public address.
* `btmon -r ~/ev/compute.btsnoop > ~/ev/compute.txt`, then the §2 search on
  `compute.txt` must find nothing.

**E2: logs, D-Bus and files on the compute.** Before the session, find the
agent's bus name and watch only its traffic (the agent hands the Wi-Fi
password to NetworkManager over D-Bus by design; that call is not the claim):
```bash
U=$(busctl --system status com.example.Keymaker1 | sed -n 's/^UniqueName=//p')
sudo dbus-monitor --system "sender='$U'" "destination='$U'" > ~/ev/dbus.txt &
```
After the session:
```bash
sudo journalctl -u keymaker-compute -b -o verbose > ~/ev/journal.txt
sudo cat /run/keymaker/state.json /var/lib/keymaker/state.json > ~/ev/state.txt
sudo keymaker-compute status > ~/ev/status.txt
nmcli connection show "Keymaker Wi-Fi" > ~/ev/nm.txt     # no --show-secrets
sudo ls -la /var/lib/keymaker/identity > ~/ev/files.txt   # 0600, owner keymaker
```
The §2 search on every file must find nothing; for `dbus.txt` also search the
hex form (`printf %s "$PW" | xxd -p`), since byte arrays are printed in hex.

**E3: the unencrypted write.** Remove the provisioning device's bond to the
compute (`bluetoothctl remove <MAC>`), capture on the compute as in E1, and on
the provisioning device connect without pairing
and write to RX (UUID `6e5f0002-b2c4-4d1e-9a3f-7465746f6e01`), for example
with `bluetoothctl`: `connect <MAC>`, `menu gatt`, `select-attribute
<RX path>`, `write 0x00`. In the trace, the Write Request before any
encryption must be answered by an **ATT Error Response, Insufficient
Authentication (0x05) or Insufficient Encryption (0x0F)**. BlueZ may then pair
by itself and repeat the write encrypted; the compute rejects that as a
malformed message, which is fine.

**E4: the GUI's command lines.** On the provisioning device during a session
with `keymaker-gui`:
```bash
while :; do ps -eo pid,user,args --no-headers; sleep 0.2; done > ~/ev/ps.txt   # Ctrl-C after
```
The §2 search on `ps.txt` must find nothing. Then `bluetoothctl devices
Paired` on both devices: empty.

**E5: failure cases.**
* The wrong setup code `TETON:1;ID=3F9A2C;CODE=1111122222;` five times, then
  a sixth: `locked_out` with `retry_after`; after `sudo systemctl restart
  keymaker-compute` it is still locked.
* A joined network that is never confirmed. On the provisioning device:
  `keymaker-provision --label 'TETON:1;ID=3F9A2C;CODE=4821390756;' --ssid NAME
  --security wpa3 --no-finish` stops after the signed success. The compute logs
  `pending`; 5 minutes later it logs `rolled_back` and
  `keymaker-compute status` says unprovisioned.
* Bluetooth switched off on the provisioning device at "Connecting", before the
  result: the compute cancels the join and stays unprovisioned (there is nothing
  to roll back).

## 4. Designed, not in the code: capture and checker scripts

Kept as a design so the procedure above can be automated later:

* **Collect scripts** for each Pi that run the captures of §3 together
  (`btmon`, the agent-only `dbus-monitor`, journal, state files, D-Bus
  properties, NetworkManager without secrets, file modes, bonds; on the
  provisioning device process arguments and receipts) into one private folder.
* **A checker** that parses the btsnoop files (btmon's Linux monitor format):
  reassembles ACL fragments into L2CAP frames; reads LE Connection Complete
  (peer address type), SMP Pairing Request/Response (Secure Connections flag,
  IO capability, key size) and Encryption Change; fails on legacy pairing, a
  key under 16 bytes, attribute data before encryption unless refused with an
  ATT error, or a bond left behind; and searches every file, the raw capture
  and each connection's attribute values reassembled in order for each secret
  as text, UTF-16, hex (also wrapped over lines) and base64 at all three
  alignments. Secrets from a hidden prompt, never printed; a PASS/FAIL report.
* **A test** of the checker on synthetic captures (a good session, and each
  failure case).
