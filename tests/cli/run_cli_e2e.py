#!/usr/bin/env python3
"""End-to-end tests of the keymaker binary, without radios.

    run_cli_e2e.py <keymaker> <keymaker_sim_gateway>

1. JSON mode against the real gateway agent (keymaker_sim_gateway over the
   simulated link): label and passwords on stdin, a wrong password first, then
   the right one; checks the events, the exit code, the receipt, and that
   neither the setup code nor any password appears on stdout or in the receipt
   (ARCHITECTURE §2.3: no secrets in events).
2. factory personalize: a fresh identity (counter-allocated ID), loaded by the
   sim gateway as the real gateway loads /var/lib/keymaker/identity, then
   provisioned by keymaker --json with the code from the generated label.txt.
3. The wizard refuses secrets in arguments: there is no --label / --psk.
"""
import json
import os
import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
CA_CERT = ROOT / "demo/pki/teton-demo-root-ca.crt"
CA_KEY = ROOT / "demo/pki/teton-demo-root-ca.key"
PSK = "Wing4-Clinical!"
WRONG = "not-the-password"


class Failed(Exception):
    pass


def start_gateway(sim: str, *extra: str) -> tuple[subprocess.Popen, int]:
    gw = subprocess.Popen([sim, *extra], stdout=subprocess.PIPE, text=True,
                          env=dict(os.environ, KEYMAKER_SIM_PSK=PSK))
    line = gw.stdout.readline() if gw.stdout else ""
    if not line.startswith("PORT "):
        gw.kill()
        raise Failed(f"sim gateway did not start: {line!r}")
    return gw, int(line.split()[1])


def drive(keymaker: str, port: int, label: str, receipts: str, passwords: list[str]) -> tuple[int, list[dict], str]:
    """Run keymaker --json, answering its questions; returns (exit, events, raw stdout)."""
    p = subprocess.Popen([keymaker, "--json", "--sim", str(port), "--ssid", "StMarys-Devices", "--security", "wpa2",
                          "--country", "GB", "--ca", str(CA_CERT), "--receipts", receipts],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    events, raw = [], []
    pw = list(passwords)

    def answer(obj: dict) -> None:
        p.stdin.write(json.dumps(obj) + "\n")
        p.stdin.flush()

    for line in p.stdout:
        raw.append(line)
        ev = json.loads(line)
        if ev.get("v") != 1:
            raise Failed(f"event without v=1: {ev}")
        events.append(ev)
        kind = ev["event"]
        if kind == "need_label":
            answer({"v": 1, "answer": "label", "label": label})
        elif kind == "need_password":
            answer({"v": 1, "answer": "password", "psk": pw.pop(0)})
        elif kind == "need_retry":
            answer({"v": 1, "answer": "retry", "retry": True})
    p.stdin.close()
    code = p.wait(timeout=60)
    return code, events, "".join(raw)


def check_json_mode(keymaker: str, sim: str, tmp: str) -> None:
    gw, port = start_gateway(sim)
    try:
        label = "TETON:1;ID=3F9A2C;CODE=4821390756;"
        code, events, raw = drive(keymaker, port, label, tmp, [WRONG, PSK])
        kinds = [e["event"] for e in events]
        if code != 0 or kinds[-1] != "succeeded" or not events[-1]["confirmed"]:
            raise Failed(f"JSON mode: exit {code}, events {kinds}")
        for want in ("need_label", "scanning", "found", "authenticated", "wifi_failed", "need_retry", "connecting"):
            if want not in kinds:
                raise Failed(f"JSON mode: no {want} event in {kinds}")
        failed = next(e for e in events if e["event"] == "wifi_failed")
        if failed["code"] != "wrong_password" or "rejected" not in failed["message"]:
            raise Failed(f"JSON mode: wifi_failed {failed}")
        receipt = pathlib.Path(events[-1]["receipt"])
        text = receipt.read_text()
        json.loads(text)
        for secret in ("4821390756", "48213-90756", PSK, WRONG):
            if secret in raw or secret in text:
                raise Failed(f"JSON mode: a secret ({secret[:3]}...) appeared in the output or the receipt")
        if gw.wait(timeout=30) != 0:
            raise Failed("JSON mode: the gateway did not end provisioned")
    finally:
        if gw.poll() is None:
            gw.kill()
    print("ok   JSON mode: provisioned, wrong password retried, receipt saved, no secrets in events")


def check_factory(keymaker: str, sim: str, tmp: str) -> None:
    out = pathlib.Path(tmp) / "factory"
    counter = pathlib.Path(tmp) / "counter"
    counter.write_text("7C21E0\n")
    r = subprocess.run([keymaker, "factory", "personalize", "--ca-cert", str(CA_CERT), "--ca-key", str(CA_KEY),
                        "--counter", str(counter), "--out", str(out)], capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        raise Failed(f"factory personalize: {r.stderr}")
    ident = out / "7C21E0"
    if counter.read_text().strip() != "7C21E1":
        raise Failed("factory personalize: the counter did not advance")
    for name, mode in (("device.key", 0o600), ("verifier.json", 0o600), ("label.txt", 0o600)):
        if (ident / name).stat().st_mode & 0o777 != mode:
            raise Failed(f"factory personalize: {name} is not {oct(mode)}")
    label, human = (ident / "label.txt").read_text().splitlines()
    if human.replace("-", "") not in label:
        raise Failed("factory personalize: label.txt lines disagree")
    if human in r.stdout or label in r.stdout:
        raise Failed("factory personalize: the setup code was printed")
    if human.replace("-", "") in (ident / "verifier.json").read_text():
        raise Failed("factory personalize: verifier.json holds the code")
    gw, port = start_gateway(sim, "--identity", str(ident))
    try:
        code, events, _ = drive(keymaker, port, label, tmp, [PSK])
        if code != 0 or events[-1]["event"] != "succeeded" or events[-1]["device_id"] != "7C21E0":
            raise Failed(f"factory identity: exit {code}, last event {events[-1]}")
    finally:
        if gw.poll() is None:
            gw.kill()
    print("ok   factory personalize: identity loads on the gateway and provisions with its own label")


def check_no_secret_arguments(keymaker: str) -> None:
    for flag in ("--label", "--psk", "--code"):
        r = subprocess.run([keymaker, flag, "x"], capture_output=True, text=True, timeout=10)
        if r.returncode != 2:
            raise Failed(f"{flag} was accepted as an argument")
    print("ok   secrets are refused as arguments")


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    keymaker, sim = sys.argv[1], sys.argv[2]
    with tempfile.TemporaryDirectory(prefix="keymaker-cli-") as tmp:
        try:
            check_json_mode(keymaker, sim, tmp)
            check_factory(keymaker, sim, tmp)
            check_no_secret_arguments(keymaker)
        except (Failed, subprocess.TimeoutExpired, json.JSONDecodeError, StopIteration) as e:
            print(f"FAILED: {e}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
