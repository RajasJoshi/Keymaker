#!/usr/bin/env python3
"""End-to-end tests of the keymaker binary, without radios.

    run_cli_e2e.py <keymaker> <keymaker_sim_compute>

1. JSON mode against the real compute agent (keymaker_sim_compute over the
   simulated link): label and passwords on stdin, a wrong password first, then
   the right one; checks the events, the exit code, the receipt, and that
   neither the setup code nor any password appears on stdout or in the receipt
   (ARCHITECTURE §2.3: no secrets in events).
2. factory personalize: a fresh identity (counter-allocated ID), loaded by the
   sim compute as the real compute loads /var/lib/keymaker/identity, then
   provisioned by keymaker --json with the code from the generated setup-card.txt;
   the ID-only device-label.txt is refused with "scan the setup card" (R16).
3. The wizard refuses secrets in arguments: there is no --label / --psk.
4. A batch (CONFIGURATOR §9.2): `--loop --json` provisions the demo compute
   and the factory-made one in one run, a summary, and no secret on any output.
5. Receipt audit (§9.3, §9.4): `verify-receipts` passes, then fails on an
   edited copy and on a plain copy (duplicate); `export-csv` writes one
   verified row per receipt (to a file and to stdout) and never overwrites a
   file; options without a value are refused.
6. Batch edges: an unexpected JSON answer fails the batch; a receipt that
   cannot be saved is reported (`receipt_error`, exit 1).
7. Risk register: the ID-only device label is refused (R16), and factory
   personalize --csr signs a request without ever seeing the key (R18; the
   request is made with python3-cryptography when installed).
"""
import base64
import csv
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
DEMO_LABEL = "TETON:1;ID=3F9A2C;CODE=4821390756;"


class Failed(Exception):
    pass


def start_compute(sim: str, *extra: str) -> tuple[subprocess.Popen, int]:
    gw = subprocess.Popen([sim, *extra], stdout=subprocess.PIPE, text=True,
                          env=dict(os.environ, KEYMAKER_SIM_PSK=PSK))
    line = gw.stdout.readline() if gw.stdout else ""
    if not line.startswith("PORT "):
        gw.kill()
        raise Failed(f"sim compute did not start: {line!r}")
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
    gw, port = start_compute(sim)
    try:
        code, events, raw = drive(keymaker, port, DEMO_LABEL, tmp, [WRONG, PSK])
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
            raise Failed("JSON mode: the compute did not end provisioned")
    finally:
        if gw.poll() is None:
            gw.kill()
    print("ok   JSON mode: provisioned, wrong password retried, receipt saved, no secrets in events")


def check_factory(keymaker: str, sim: str, tmp: str) -> tuple[pathlib.Path, str]:
    out = pathlib.Path(tmp) / "factory"
    counter = pathlib.Path(tmp) / "counter"
    counter.write_text("7C21E0\n")
    r = subprocess.run([keymaker, "factory", "personalize", "--ca-cert", str(CA_CERT), "--ca-key", str(CA_KEY),
                        "--counter", str(counter), "--out", str(out)], capture_output=True, text=True, timeout=60,
                       check=False)
    if r.returncode != 0:
        raise Failed(f"factory personalize: {r.stderr}")
    ident = out / "7C21E0"
    if counter.read_text().strip() != "7C21E1":
        raise Failed("factory personalize: the counter did not advance")
    for name, mode in (("device.key", 0o600), ("verifier.json", 0o600), ("setup-card.txt", 0o600),
                       ("device-label.txt", 0o644)):
        if (ident / name).stat().st_mode & 0o777 != mode:
            raise Failed(f"factory personalize: {name} is not {oct(mode)}")
    label, human = (ident / "setup-card.txt").read_text().splitlines()
    if human.replace("-", "") not in label:
        raise Failed("factory personalize: setup-card.txt lines disagree")
    device_label = (ident / "device-label.txt").read_text()
    if "CODE" in device_label or human.replace("-", "") in device_label or "ID=7C21E0;" not in device_label:
        raise Failed(f"factory personalize: the device label must carry the ID only: {device_label!r}")
    if human in r.stdout or label in r.stdout:
        raise Failed("factory personalize: the setup code was printed")
    if human.replace("-", "") in (ident / "verifier.json").read_text():
        raise Failed("factory personalize: verifier.json holds the code")
    gw, port = start_compute(sim, "--identity", str(ident))
    try:
        code, events, _ = drive(keymaker, port, label, tmp, [PSK])
        if code != 0 or events[-1]["event"] != "succeeded" or events[-1]["device_id"] != "7C21E0":
            raise Failed(f"factory identity: exit {code}, last event {events[-1]}")
    finally:
        if gw.poll() is None:
            gw.kill()
    print("ok   factory personalize: identity loads on the compute and provisions with its own label")
    return ident, label


def check_no_secret_arguments(keymaker: str) -> None:
    for flag in ("--label", "--psk", "--code"):
        r = subprocess.run([keymaker, flag, "x"], capture_output=True, text=True, timeout=10, check=False)
        if r.returncode != 2:
            raise Failed(f"{flag} was accepted as an argument")
    print("ok   secrets are refused as arguments")


def run(cmd: list[str], stdin: str = "") -> subprocess.CompletedProcess:
    return subprocess.run(cmd, input=stdin, capture_output=True, text=True, timeout=120, check=False)


def no_secrets(where: str, *texts: str) -> None:
    for secret in (PSK, WRONG, "4821390756", "48213-90756"):
        for t in texts:
            if secret in t:
                raise Failed(f"{where}: a secret ({secret[:3]}...) appeared in the output")


def check_loop(keymaker: str, sim: str, tmp: str, ident: pathlib.Path, factory_label: str) -> pathlib.Path:
    receipts = pathlib.Path(tmp) / "loop-receipts"
    gw1, port1 = start_compute(sim)
    gw2, port2 = start_compute(sim, "--identity", str(ident))
    try:
        p = subprocess.Popen([keymaker, "--json", "--loop", "--ssid", "StMarys-Devices", "--security", "wpa2",
                              "--sim", str(port1), "--sim", str(port2), "--ca", str(CA_CERT),
                              "--receipts", str(receipts)],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        labels = [DEMO_LABEL, factory_label]
        events, raw = [], []

        def answer(obj: dict) -> None:
            p.stdin.write(json.dumps(obj) + "\n")
            p.stdin.flush()

        for line in p.stdout:
            raw.append(line)
            ev = json.loads(line)
            events.append(ev)
            kind = ev["event"]
            if kind == "need_label":
                answer({"v": 1, "answer": "label", "label": labels.pop(0)} if labels else {"v": 1, "answer": "stop"})
            elif kind == "need_password":
                answer({"v": 1, "answer": "password", "psk": PSK})
            elif kind in ("need_retry", "choose_network"):
                raise Failed(f"--loop asked a question it should not: {ev}")
        p.stdin.close()
        code = p.wait(timeout=60)
        stderr = p.stderr.read() if p.stderr else ""
        kinds = [e["event"] for e in events]
        done = [e for e in events if e["event"] == "succeeded"]
        summary = events[-1] if events else {}
        if (code != 0 or kinds.count("need_password") != 2 or len(done) != 2
                or summary.get("event") != "summary" or summary.get("online") != 2 or summary.get("failed") != 0):
            raise Failed(f"--loop: exit {code}, events {kinds}, summary {summary}")
        if {e["device_id"] for e in done} != {"3F9A2C", "7C21E0"} or "network_seen" not in kinds:
            raise Failed(f"--loop: provisioned {[e['device_id'] for e in done]}, events {kinds}")
        no_secrets("--loop", "".join(raw), stderr)
        for g in (gw1, gw2):
            if g.wait(timeout=30) != 0:
                raise Failed("--loop: a compute did not end provisioned")
    finally:
        for g in (gw1, gw2):
            if g.poll() is None:
                g.kill()
    print("ok   --loop: two computes in one run, summary, no secrets")
    return receipts


def check_receipts(keymaker: str, tmp: str, receipts: pathlib.Path) -> None:
    common = ["--receipts", str(receipts), "--ca", str(CA_CERT)]
    ok = run([keymaker, "verify-receipts", *common])
    oks = sum(1 for line in ok.stdout.splitlines() if line.startswith("ok "))
    if ok.returncode != 0 or oks != 2 or "All 2 receipts verified" not in ok.stdout:
        raise Failed(f"verify-receipts: exit {ok.returncode}: {ok.stdout} {ok.stderr}")

    original = min(receipts.glob("3F9A2C-*.json"))
    edited = json.loads(original.read_text())
    body = json.loads(base64.b64decode(edited["body"]))
    body["ip"] = "10.66.6.6"
    edited["body"] = base64.b64encode(json.dumps(body, separators=(",", ":")).encode()).decode()
    (receipts / "zz-edited.json").write_text(json.dumps(edited))
    bad = run([keymaker, "verify-receipts", *common])
    if bad.returncode != 1 or "FAIL  zz-edited.json" not in bad.stdout or "1 of 3 receipts failed" not in bad.stdout:
        raise Failed(f"verify-receipts on an edited receipt: exit {bad.returncode}: {bad.stdout}")
    js = run([keymaker, "verify-receipts", *common, "--json"])
    lines = [json.loads(x) for x in js.stdout.splitlines()]
    if js.returncode != 1 or lines[-1] != {"v": 1, "event": "summary", "checked": 3, "failed": 1}:
        raise Failed(f"verify-receipts --json: {js.stdout}")

    sheet = pathlib.Path(tmp) / "site.csv"
    exp = run([keymaker, "export-csv", *common, "--out", str(sheet)])
    rows = []
    if sheet.exists():
        with sheet.open(newline="") as f:  # Path.read_text(newline=) needs Python 3.13; CI has 3.12
            rows = list(csv.DictReader(f))
    if exp.returncode != 1 or len(rows) != 3:
        raise Failed(f"export-csv: exit {exp.returncode}, {len(rows)} rows: {exp.stderr}")
    verified = {r["file"]: r["verified"] for r in rows}
    if verified.get("zz-edited.json") != "no" or list(verified.values()).count("yes") != 2:
        raise Failed(f"export-csv: verified column {verified}")
    good = next(r for r in rows if r["verified"] == "yes")
    if good["ssid"] != "StMarys-Devices" or not good["received_at_utc"].endswith("Z") or not good["cert_serial"]:
        raise Failed(f"export-csv: row {good}")
    if run([keymaker, "export-csv", *common, "--out", str(sheet)]).returncode == 0:
        raise Failed("export-csv overwrote an existing file")
    (receipts / "zz-edited.json").unlink()
    stdout_csv = run([keymaker, "export-csv", *common])
    lines = stdout_csv.stdout.splitlines()  # text mode already turned the CRLF into LF
    if (stdout_csv.returncode != 0 or not lines[0].startswith("device_id,received_at_utc,verified,")
            or len([x for x in lines[1:] if x]) != 2 or any(",yes," not in x for x in lines[1:] if x)):
        raise Failed(f"export-csv to stdout: exit {stdout_csv.returncode}, {stdout_csv.stdout!r}")

    # A copy of a valid receipt under another name is the same signed result.
    original = min(receipts.glob("3F9A2C-*.json"))
    (receipts / "zz-copy.json").write_text(original.read_text())
    dup = run([keymaker, "verify-receipts", *common])
    if dup.returncode != 1 or f"FAIL  zz-copy.json: duplicate of {original.name}" not in dup.stdout:
        raise Failed(f"verify-receipts on a copied receipt: exit {dup.returncode}: {dup.stdout}")
    (receipts / "zz-copy.json").unlink()

    # An option without its value is refused, never replaced by the default.
    personalize = ["factory", "personalize", "--ca-cert", str(CA_CERT), "--ca-key", "x", "--device-id", "7C21E0"]
    for cmd in (["verify-receipts", "--receipts"], ["export-csv", "--ca"], ["--receipts"], ["--ssid"],
                ["--country"], [*personalize, "--out"], [*personalize, "--validity-days", "abc"]):
        if run([keymaker, *cmd]).returncode != 2:
            raise Failed(f"keymaker {' '.join(cmd)} without a value was accepted")
    no_secrets("receipts", ok.stdout, sheet.read_text())
    print("ok   verify-receipts passes, fails on an edited and on a copied receipt; export-csv verified, never "
          "overwrites; options without values refused")


def check_batch_edges(keymaker: str, sim: str, tmp: str) -> None:
    """--loop --json: an unexpected answer fails the batch; a receipt that cannot be saved is reported."""
    gw, port = start_compute(sim)
    try:
        r = run([keymaker, "--json", "--loop", "--sim", str(port), "--ca", str(CA_CERT)],
                json.dumps({"v": 1, "answer": "labels-please"}) + "\n")
        events = [json.loads(x) for x in r.stdout.splitlines()]
        if r.returncode != 1 or not any(e.get("code") == "invalid_answer" for e in events):
            raise Failed(f"--loop with an unexpected answer: exit {r.returncode}, {events}")

        blocker = pathlib.Path(tmp) / "not-a-directory"
        blocker.write_text("x")  # --receipts points at a file: the receipt cannot be saved (even as root)
        r = run([keymaker, "--json", "--sim", str(port), "--ssid", "StMarys-Devices", "--security", "wpa2",
                 "--ca", str(CA_CERT), "--receipts", str(blocker)],
                "\n".join(json.dumps(x) for x in ({"v": 1, "answer": "label", "label": DEMO_LABEL},
                                                  {"v": 1, "answer": "password", "psk": PSK})) + "\n")
        last = json.loads(r.stdout.splitlines()[-1])
        if r.returncode != 1 or last.get("event") != "succeeded" or not last.get("receipt_error"):
            raise Failed(f"unsaved receipt: exit {r.returncode}, last event {last}")
    finally:
        if gw.poll() is None:
            gw.kill()
    print("ok   --loop: an unexpected answer fails the batch; an unsaved receipt is reported (exit 1)")


def check_risk_controls(keymaker: str, sim: str, tmp: str) -> None:
    gw, port = start_compute(sim)
    try:
        r = run([keymaker, "--json", "--sim", str(port), "--ca", str(CA_CERT)],
                json.dumps({"v": 1, "answer": "label", "label": "TETON:1;ID=3F9A2C;"}) + "\n")
        if "setup card" not in r.stdout + r.stderr:
            raise Failed(f"the device label was not refused with a pointer to the setup card: {r.stdout} {r.stderr}")
    finally:
        if gw.poll() is None:
            gw.kill()
    print("ok   the ID-only device label is refused: scan the setup card")

    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID
    except ImportError:
        print("skip factory --csr (python3-cryptography not installed)")
        return
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (x509.CertificateSigningRequestBuilder()
           .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Teton-7C21F0"),
                                    x509.NameAttribute(NameOID.SERIAL_NUMBER, "7C21F0")]))
           .sign(key, hashes.SHA256()))
    req = pathlib.Path(tmp) / "request.pem"
    req.write_bytes(csr.public_bytes(serialization.Encoding.PEM))
    out = pathlib.Path(tmp) / "factory-csr"
    r = run([keymaker, "factory", "personalize", "--ca-cert", str(CA_CERT), "--ca-key", str(CA_KEY),
             "--csr", str(req), "--out", str(out)])
    ident = out / "7C21F0"
    if r.returncode != 0 or (ident / "device.key").exists():
        raise Failed(f"factory --csr: exit {r.returncode}, key written: {(ident / 'device.key').exists()}, {r.stderr}")
    # The compute keeps its own key: put it next to the signed certificate, as enroll would have.
    (ident / "device.key").write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                                         serialization.PrivateFormat.PKCS8,
                                                         serialization.NoEncryption()))
    (ident / "device.key").chmod(0o600)
    card = (ident / "setup-card.txt").read_text().splitlines()[0]
    gw, port = start_compute(sim, "--identity", str(ident))
    try:
        code, events, _ = drive(keymaker, port, card, tmp, [PSK])
        if code != 0:
            raise Failed(f"identity from factory --csr: exit {code}, {events[-2:]}")
    finally:
        if gw.poll() is None:
            gw.kill()
    print("ok   factory personalize --csr: the station signs a request, never sees the key; the compute provisions")


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    keymaker, sim = sys.argv[1], sys.argv[2]
    with tempfile.TemporaryDirectory(prefix="keymaker-cli-") as tmp:
        try:
            check_json_mode(keymaker, sim, tmp)
            ident, factory_label = check_factory(keymaker, sim, tmp)
            check_no_secret_arguments(keymaker)
            receipts = check_loop(keymaker, sim, tmp, ident, factory_label)
            check_receipts(keymaker, tmp, receipts)
            check_batch_edges(keymaker, sim, tmp)
            check_risk_controls(keymaker, sim, tmp)
        except (Failed, subprocess.TimeoutExpired, json.JSONDecodeError, StopIteration, KeyError, IndexError) as e:
            print(f"FAILED: {e}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
