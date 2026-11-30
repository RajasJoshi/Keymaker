#!/usr/bin/env python3
"""End-to-end test without radios: the Python configurator (provision.py, built
on the independent Python reference) provisions the real C++ compute agent
running in keymaker_sim_compute over the simulated BLE link.

  tests/hw/run_sim_e2e.py build/<preset>/tests/keymaker_sim_compute

Registered as a ctest. Proves the hardware test client and the agent agree
before anyone powers up a Pi: handshake, certificate, scan, a wrong Wi-Fi
password with a signed failure, the right one with a signed success, bye, and
the compute left provisioned. Exit code 0 on success.
"""
from __future__ import annotations

import argparse
import asyncio
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE))
import provision  # noqa: E402

PSK = "Sim-Wifi-Pass-01"  # demo value, passed to the compute through the environment


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    env = dict(os.environ, KEYMAKER_SIM_PSK=PSK)
    gw = subprocess.Popen([sys.argv[1], "--code", "4821390756"], stdout=subprocess.PIPE, text=True, env=env)
    try:
        line = gw.stdout.readline() if gw.stdout else ""
        if not line.startswith("PORT "):
            print(f"sim compute did not start: {line!r}", file=sys.stderr)
            return 1
        args = argparse.Namespace(sim=int(line.split()[1]), label="TETON:1;ID=3F9A2C;CODE=4821390756;",
                                  ca=str(ROOT / "demo/pki/teton-demo-root-ca.crt"), ssid="StMarys-Devices",
                                  security="wpa2", country="GB", hidden=False, resume=False, no_finish=False)
        result = asyncio.run(provision.provision_sim(args, PSK, "wrong-password-1"))
        if not result.get("ok") or result.get("ip") != "192.168.50.23":
            print(f"unexpected result: {result}", file=sys.stderr)
            return 1
        code = gw.wait(timeout=30)
        if code != 0:
            print(f"sim compute exit code {code}: not provisioned", file=sys.stderr)
            return 1
        print("OK: Python configurator provisioned the C++ compute agent over the simulated link")
        return 0
    except provision.Fail as e:
        print(f"FAILED: {e}", file=sys.stderr)
        return 1
    finally:
        if gw.poll() is None:
            gw.kill()
            gw.wait()


if __name__ == "__main__":
    sys.exit(main())
