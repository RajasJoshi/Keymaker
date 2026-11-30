# Negative-test certificates (test-only, public on purpose)

| Files | What it is | Must be rejected because |
|---|---|---|
| `rogue-device.*` | `Teton-3F9A2C` issued by a rogue (non-Teton) CA | not issued by the pinned Teton CA |
| `other-device.*` | genuine demo-CA certificate for `Teton-AAAAAA` | it is not the device on the setup card |
| `ca-flag-device.*` | demo-CA certificate for `Teton-3F9A2C` marked `CA:TRUE` | a device certificate must not be a CA |
| `critical-ext-device.*` | demo-CA certificate for `Teton-3F9A2C` with an extra critical extension `1.3.6.1.4.1.99999.1` | RFC 5280 §4.2: an unrecognised critical extension makes a certificate unusable |

OpenSSL alone accepts `other-device` and `ca-flag-device` (their chains are
valid); the configurator rejects them with its own profile and id checks.
`openssl verify` already rejects `critical-ext-device` (error 34, unhandled
critical extension); the configurator must reject it too, because it does not
use OpenSSL's chain verification.

Regenerate (from the repository root):

```bash
cd tests/fixtures
CA=../../demo/pki
dev=$(mktemp); printf "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n" > $dev
caf=$(mktemp); printf "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,digitalSignature,keyCertSign\n" > $caf
key() { openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out $1; }
csr() { openssl req -new -key $1 -subj "/O=Teton (DEMO)/CN=Teton-$2/serialNumber=$2" -out /tmp/$2.csr; }

# rogue CA (throw-away) + rogue device
key /tmp/rogue-ca.key
openssl req -x509 -new -key /tmp/rogue-ca.key -sha256 -days 7300 -subj "/O=Not Teton/CN=Rogue CA" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign" -out /tmp/rogue-ca.crt
key rogue-device.key; csr rogue-device.key 3F9A2C
openssl x509 -req -in /tmp/3F9A2C.csr -CA /tmp/rogue-ca.crt -CAkey /tmp/rogue-ca.key -set_serial 0x0BAD0001 -days 3650 -sha256 -extfile $dev -out rogue-device.crt

# genuine CA, wrong device id
key other-device.key; csr other-device.key AAAAAA
openssl x509 -req -in /tmp/AAAAAA.csr -CA $CA/teton-demo-root-ca.crt -CAkey $CA/teton-demo-root-ca.key -set_serial 0x7E7E0002 -days 3650 -sha256 -extfile $dev -out other-device.crt

# genuine CA, CA:TRUE
key ca-flag-device.key; csr ca-flag-device.key 3F9A2C
openssl x509 -req -in /tmp/3F9A2C.csr -CA $CA/teton-demo-root-ca.crt -CAkey $CA/teton-demo-root-ca.key -set_serial 0x7E7E0003 -days 3650 -sha256 -extfile $caf -out ca-flag-device.crt

# genuine CA, unknown critical extension
crit=$(mktemp); cat $dev > $crit; printf "1.3.6.1.4.1.99999.1=critical,ASN1:NULL\n" >> $crit
key critical-ext-device.key; csr critical-ext-device.key 3F9A2C
openssl x509 -req -in /tmp/3F9A2C.csr -CA $CA/teton-demo-root-ca.crt -CAkey $CA/teton-demo-root-ca.key -set_serial 0x7E7E0004 -days 3650 -sha256 -extfile $crit -out critical-ext-device.crt
```
