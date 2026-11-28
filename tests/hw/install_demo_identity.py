#!/usr/bin/env python3
"""Install the DEMO device identity on a gateway (Stage 3 testing only).

`keymaker factory personalize` arrives in Stage 4. Until then this writes what
the factory will write, using the public demo material from tests/vectors/:

  /var/lib/keymaker/identity/device-id       3F9A2C
  /var/lib/keymaker/identity/device.crt      the vector device certificate
  /var/lib/keymaker/identity/device.key      its private key (PUBLIC demo key)
  /var/lib/keymaker/identity/verifier.json   SPAKE2+ record (w0, L) for --code

The setup code itself is never stored. Run as root on the gateway Pi:

  sudo python3 tests/hw/install_demo_identity.py --code 48213-90756

The demo key is public on purpose (like demo/pki/): never use it outside a lab.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(ROOT / "tests" / "vectors"))
import generate as ref  # noqa: E402  (PROTOCOL constants and helpers)
import spake2plus as sp2  # noqa: E402

DEVICE_ID = "3F9A2C"  # the vector certificate is issued to Teton-3F9A2C


def write(path: Path, data: bytes, owner: str | None) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, 0o600)
    if owner:
        shutil.chown(tmp, owner, owner)
    os.replace(tmp, path)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--code", required=True, help="10-digit setup code to print on the demo label")
    ap.add_argument("--dir", default="/var/lib/keymaker/identity", type=Path)
    ap.add_argument("--owner", default="keymaker", help="file owner (the service user); '' to skip chown")
    args = ap.parse_args()

    try:
        code = ref.parse_setup_code(args.code)
    except ValueError as e:
        print(e, file=sys.stderr)
        return 2

    w0, w1 = ref.spake_w(code, DEVICE_ID)  # scrypt, 128 MiB, PROTOCOL §4.1
    record = {"v": 1, "w0": w0.to_bytes(32, "big").hex(), "L": sp2.encode(sp2.mul(w1, sp2.G)).hex()}

    owner = args.owner or None
    args.dir.mkdir(parents=True, exist_ok=True)
    os.chmod(args.dir, 0o700)
    if owner:
        shutil.chown(args.dir, owner, owner)
    write(args.dir / "device-id", (DEVICE_ID + "\n").encode(), owner)
    write(args.dir / "device.crt", (ROOT / "tests/vectors/vector-device.crt").read_bytes(), owner)
    write(args.dir / "device.key", (ROOT / "tests/vectors/vector-device.key").read_bytes(), owner)
    write(args.dir / "verifier.json", json.dumps(record).encode(), owner)

    print(f"Installed demo identity for Teton-{DEVICE_ID} in {args.dir}")
    print(f"Label: TETON:1;ID={DEVICE_ID};CODE={code};")
    print("Start the agent with:  sudo systemctl restart keymaker-gateway")
    return 0


if __name__ == "__main__":
    sys.exit(main())
