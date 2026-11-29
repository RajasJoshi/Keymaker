#!/usr/bin/env python3
"""The GUI's JobDriver against the real keymaker and gateway agent (CONFIGURATOR §10.4).

    run_gui_driver.py <keymaker> <keymaker_sim_gateway>

No GTK or display: a scripted UI stands in for the window. Checks:
1. No SSID given: the driver offers the gateway's networks, the UI picks one,
   a wrong password gets the catalogue text and "Try again", the right one
   succeeds with a receipt; the command line never carries a secret.
2. A wrong setup code ends in a failure with the catalogue text.
3. A receipt that cannot be saved reaches the GUI as receipt_error.
4. keymaker dying without a final event is reported as a failure.
"""
import importlib.util
import json
import os
import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
CA_CERT = ROOT / "demo/pki/teton-demo-root-ca.crt"
PSK = "Wing4-Clinical!"
WRONG = "not-the-password"
GOOD_LABEL = "TETON:1;ID=3F9A2C;CODE=4821390756;"
BAD_LABEL = "TETON:1;ID=3F9A2C;CODE=1111122222;"


class Failed(Exception):
    pass


def load_gui():
    spec = importlib.util.spec_from_file_location("keymaker_gui", ROOT / "gui/keymaker_gui.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    if "gi" in sys.modules:
        raise Failed("importing keymaker_gui pulled in GTK; JobDriver must not need it")
    return mod


class ScriptUi:
    """Answers like a technician would, and records what it was shown."""

    def __init__(self, network=None, passwords=(), retries=()):
        self.network, self.passwords, self.retries = network, list(passwords), list(retries)
        self.shown, self.offered, self.messages, self.result = [], [], [], None

    def progress(self, kind, ev):
        self.shown.append(kind)
        if kind == "wifi_failed":
            self.messages.append(ev.get("message", ""))

    def ask_network(self, networks, reply):
        self.offered = [n["ssid"] for n in networks]
        reply(self.network)

    def ask_password(self, ssid, reply):
        reply(self.passwords.pop(0) if self.passwords else None)

    def ask_retry(self, ev, reply):
        self.messages.append(ev.get("message", ""))
        reply(self.retries.pop(0) if self.retries else False)

    def finished(self, ev):
        self.result = ev

    def log(self, text):
        self.shown.append("log:" + text)


def start_gateway(sim):
    gw = subprocess.Popen([sim], stdout=subprocess.PIPE, text=True, env=dict(os.environ, KEYMAKER_SIM_PSK=PSK))
    line = gw.stdout.readline() if gw.stdout else ""
    if not line.startswith("PORT "):
        gw.kill()
        raise Failed(f"sim gateway did not start: {line!r}")
    return gw, int(line.split()[1])


def run_job(gui, cmd, ui, label):
    """What the GTK window does, with subprocess instead of Gio."""
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

    def send(obj):
        p.stdin.write(json.dumps(obj) + "\n")
        p.stdin.flush()

    driver = gui.JobDriver(ui, send, label)
    for line in p.stdout:
        driver.feed_line(line)
    p.stdin.close()
    driver.process_exited(p.wait(timeout=60))
    return ui.result


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    keymaker, sim = sys.argv[1], sys.argv[2]
    gui = load_gui()
    try:
        with tempfile.TemporaryDirectory(prefix="keymaker-gui-") as tmp:
            gw, port = start_gateway(sim)
            try:
                cmd = gui.build_command(keymaker, "", "automatic", "gb", [port]) + [
                    "--ca", str(CA_CERT), "--receipts", tmp]
                if any(s in " ".join(cmd) for s in (PSK, WRONG, "4821390756")):
                    raise Failed(f"a secret is on the command line: {cmd}")
                if "--country" not in cmd or "GB" not in cmd or "--ssid" in cmd or "--security" in cmd:
                    raise Failed(f"unexpected command line: {cmd}")
                ui = ScriptUi(network="StMarys-Devices", passwords=[WRONG, PSK], retries=[True])
                r = run_job(gui, cmd, ui, GOOD_LABEL)
                if not r or r.get("event") != "succeeded" or not r.get("confirmed") or not r.get("receipt"):
                    raise Failed(f"provisioning: {r}, shown {ui.shown}")
                if "StMarys-Devices" not in ui.offered or not any("rejected" in m for m in ui.messages):
                    raise Failed(f"network choice / retry text: offered {ui.offered}, messages {ui.messages}")
                for step in ("scanning", "found", "authenticated", "connecting", "wifi_failed"):
                    if step not in ui.shown:
                        raise Failed(f"no {step} progress in {ui.shown}")
                if not pathlib.Path(r["receipt"]).exists():
                    raise Failed("the receipt file is missing")
                if gw.wait(timeout=30) != 0:
                    raise Failed("the gateway did not end provisioned")
            finally:
                if gw.poll() is None:
                    gw.kill()
            print("ok   network chosen, wrong password -> Try again -> online, receipt saved, no secret in argv")

            gw, port = start_gateway(sim)
            try:
                cmd = gui.build_command(keymaker, "StMarys-Devices", "wpa2", "", [port]) + ["--ca", str(CA_CERT),
                                                                                           "--receipts", tmp]
                ui = ScriptUi(passwords=[PSK])
                r = run_job(gui, cmd, ui, BAD_LABEL)
                if not r or r.get("code") != "auth_failed" or "Wrong setup code" not in r.get("message", ""):
                    raise Failed(f"wrong code: {r}")
            finally:
                gw.kill()
            print("ok   wrong setup code -> failure with the catalogue text")

            gw, port = start_gateway(sim)
            try:
                blocker = pathlib.Path(tmp) / "not-a-directory"
                blocker.write_text("x")  # the receipt cannot be saved there, even as root
                cmd = gui.build_command(keymaker, "StMarys-Devices", "wpa2", "", [port]) + [
                    "--ca", str(CA_CERT), "--receipts", str(blocker)]
                ui = ScriptUi(passwords=[PSK])
                r = run_job(gui, cmd, ui, GOOD_LABEL)
                if not r or r.get("event") != "succeeded" or not r.get("receipt_error"):
                    raise Failed(f"unsaved receipt: {r}")
            finally:
                gw.kill()
            print("ok   an unsaved receipt reaches the GUI as receipt_error")

            ui = ScriptUi()
            r = run_job(gui, [sys.executable, "-c", "print('not json'); raise SystemExit(7)"], ui, GOOD_LABEL)
            if not r or r.get("code") != "keymaker_exited" or "log:not json" not in ui.shown:
                raise Failed(f"keymaker exiting early: {r}, shown {ui.shown}")
            print("ok   keymaker ending without a result is reported")
    except (Failed, subprocess.TimeoutExpired, json.JSONDecodeError, KeyError) as e:
        print(f"FAILED: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
