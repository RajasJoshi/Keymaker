#!/usr/bin/env python3
"""Stage 3 hardware test: provision a real gateway over real BLE.

A TEST-ONLY configurator (the real one is the Stage 4 CLI). It is a second,
independent implementation of the configurator side of docs/PROTOCOL.md,
built on the Python reference in tests/vectors/ (pure-Python SPAKE2+ and
Python `cryptography`), talking to the C++ gateway agent through BlueZ.

On the provisioning Pi, with the keymaker package installed (it puts this
script on the path as keymaker-provision), or from a repository checkout:

  keymaker-provision --label 'TETON:1;ID=3F9A2C;CODE=4821390756;' \
      --ssid MyLabWifi --security wpa2 --country GB --wrong-password-first
  python3 tests/hw/provision.py ...   # same, from the repository

The Wi-Fi password is asked for interactively (never on the command line).
Exit code 0 means: signed success result verified, gateway said bye.

Without radios, against the real C++ agent over the simulated link (this is
what the Gateway.PythonConfiguratorOverSim ctest does, via run_sim_e2e.py):

  build/release/tests/keymaker_sim_gateway &        # prints PORT <n>
  python3 tests/hw/provision.py --sim <n> --label 'TETON:1;ID=3F9A2C;CODE=4821390756;' --ssid StMarys-Devices
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import contextlib
import datetime
import getpass
import hashlib
import hmac
import json
import secrets
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.x509.oid import NameOID

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
# The Python reference: next to this script when installed by the keymaker
# package (/usr/share/keymaker), in tests/vectors/ in the repository.
sys.path[0:0] = [str(HERE), str(ROOT / "tests" / "vectors")]
import generate as ref  # noqa: E402
import spake2plus as sp2  # noqa: E402


SERVICE = "6e5f0001-b2c4-4d1e-9a3f-7465746f6e01"
RX = "6e5f0002-b2c4-4d1e-9a3f-7465746f6e01"
TX = "6e5f0003-b2c4-4d1e-9a3f-7465746f6e01"
INFO = "6e5f0004-b2c4-4d1e-9a3f-7465746f6e01"
MAX_MESSAGE = 8192


def step(text: str) -> None:
    print(f"  {text}", flush=True)


class Fail(Exception):
    pass


# ----------------------------------------------------------------- protocol pieces

def parse_label(label: str) -> tuple[str, str]:
    fields = dict(p.split("=", 1) for p in label.strip().rstrip(";").split(";")[1:] if "=" in p)
    if not label.startswith("TETON:1;") or "ID" not in fields or "CODE" not in fields:
        raise Fail("label must look like TETON:1;ID=3F9A2C;CODE=1234567890;")
    try:
        return fields["ID"], ref.parse_setup_code(fields["CODE"])
    except ValueError as e:
        raise Fail(str(e)) from None


def check_certificate(der: bytes, ca: x509.Certificate, device_id: str, label_id: str) -> ec.EllipticCurvePublicKey:
    """PROTOCOL §4.4 steps 2-5 (denylist empty in the demo)."""
    cert = x509.load_der_x509_certificate(der)
    ca.public_key().verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(hashes.SHA256()))
    now = datetime.datetime.now(datetime.timezone.utc)
    # cryptography >= 42 has the *_utc properties; Ubuntu 24.04 ships 41.
    utc = datetime.timezone.utc
    not_before = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(tzinfo=utc)
    not_after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=utc)
    if not not_before <= now <= not_after:
        raise Fail("certificate outside its validity period (check this Pi's clock)")
    bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    if bc.ca or not ku.digital_signature:
        raise Fail("certificate profile is not a device certificate")
    key = cert.public_key()
    if not isinstance(key, ec.EllipticCurvePublicKey) or key.curve.name != "secp256r1":
        raise Fail("certificate key is not P-256")
    cns = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if len(cns) != 1 or cns[0].value != f"Teton-{device_id}":
        raise Fail(f"certificate is not issued to Teton-{device_id}")
    if device_id != label_id:
        raise Fail(f"wrong gateway: label says {label_id}, gateway says {device_id}")
    return key


class Channel:
    """AES-256-GCM records, PROTOCOL §5 (configurator side)."""

    def __init__(self, k_c2d: bytes, k_d2c: bytes, th: bytes) -> None:
        self.tx, self.rx, self.th = AESGCM(k_c2d), AESGCM(k_d2c), th
        self.sent = self.received = 0

    def seal(self, obj: dict) -> bytes:
        self.sent += 1
        iv = secrets.token_bytes(12)
        ct = self.tx.encrypt(iv, ref.pad(ref.compact(obj)), ref.record_aad(b"C2D\x00", self.sent, self.th))
        return ref.compact({"t": "enc", "n": self.sent, "iv": ref.b64(iv), "ct": ref.b64(ct)})

    def open(self, msg: dict) -> dict:
        if msg.get("t") != "enc":
            raise Fail(f"expected an encrypted record, got {msg.get('t')!r}")
        if msg["n"] != self.received + 1:
            raise Fail("record counter out of sequence")
        self.received = msg["n"]
        pt = self.rx.decrypt(base64.b64decode(msg["iv"]), base64.b64decode(msg["ct"]),
                             ref.record_aad(b"D2C\x00", msg["n"], self.th))
        n = int.from_bytes(pt[:2], "big")
        if len(pt) % 256 != 0 or n > len(pt) - 2 or any(pt[2 + n:]) or len(pt) - 2 - n >= 256:
            raise Fail("bad record padding")
        return json.loads(pt[2:2 + n])


# ----------------------------------------------------------------- transports

class Link:
    """Chunk reassembly (PROTOCOL §2.4); subclasses move the chunks."""

    def __init__(self) -> None:
        self.queue: asyncio.Queue[bytes] = asyncio.Queue()
        self.buf = b""
        self.mtu = 23

    async def send(self, msg: bytes) -> None:
        for c in ref.chunks(msg, self.mtu):
            await self.write_chunk(c)

    async def write_chunk(self, chunk: bytes) -> None:
        raise NotImplementedError

    async def recv(self, timeout: float = 60.0) -> dict:
        return json.loads(await self.recv_raw(timeout))

    async def recv_raw(self, timeout: float = 60.0) -> bytes:
        while True:
            chunk = await asyncio.wait_for(self.queue.get(), timeout)
            if not chunk:
                raise Fail("gateway disconnected")
            hdr, payload = chunk[0], chunk[1:]
            if hdr & 0x3F or not payload:
                raise Fail("bad chunk header")
            if hdr & 0x40:
                self.buf = b""
            self.buf += payload
            if len(self.buf) > MAX_MESSAGE:
                raise Fail("message too large")
            if hdr & 0x80:
                msg, self.buf = self.buf, b""
                return msg


def negotiated_mtu(client) -> int:
    """The ATT MTU BlueZ negotiated. bleak's mtu_size says 23 unless asked to
    acquire it, which cut every message into 20-byte writes. BlueZ (5.62+)
    publishes the MTU on each characteristic, and bleak exposes it as
    max_write_without_response_size (MTU - 3); fall back to the minimum."""
    try:
        size = client.services.get_characteristic(RX).max_write_without_response_size
        return max(23, min(517, int(size) + 3))
    except Exception:  # noqa: BLE001 - older bleak/BlueZ: the safe minimum
        return 23


class BleLink(Link):
    """Real BLE through bleak/BlueZ: write RX with response, notifications on TX."""

    def __init__(self, client) -> None:  # bleak.BleakClient
        super().__init__()
        self.client = client
        self.mtu = negotiated_mtu(client)

    async def start(self) -> None:
        await self.client.start_notify(TX, lambda _c, data: self.queue.put_nowait(bytes(data)))

    async def write_chunk(self, chunk: bytes) -> None:
        await self.client.write_gatt_char(RX, chunk, response=True)


class SimLink(Link):
    """The simulated BLE link of link/src/sim.cpp (loopback TCP). Frames are
    kind (1 byte: 'A' advert, 'W' write, 'N' notify) || u16be length || payload."""

    def __init__(self, port: int) -> None:
        super().__init__()
        self.port = port
        self.name = ""

    async def open(self) -> None:
        self.reader, self.writer = await asyncio.open_connection("127.0.0.1", self.port)
        kind, payload = await self._frame()
        if kind != b"A":
            raise Fail("simulated gateway sent no advertisement")
        advert = json.loads(payload)
        if advert.get("service") != SERVICE:
            raise Fail("not a Keymaker service")
        self.mtu, self.name = advert["mtu"], advert["name"]
        self.task = asyncio.create_task(self._pump())

    async def _frame(self) -> tuple[bytes, bytes]:
        head = await self.reader.readexactly(3)
        return head[:1], await self.reader.readexactly(int.from_bytes(head[1:], "big"))

    async def _pump(self) -> None:
        try:
            while True:
                kind, payload = await self._frame()
                if kind == b"N":
                    self.queue.put_nowait(payload)
        except (asyncio.IncompleteReadError, ConnectionError):
            self.queue.put_nowait(b"")  # disconnected

    async def write_chunk(self, chunk: bytes) -> None:
        self.writer.write(b"W" + len(chunk).to_bytes(2, "big") + chunk)
        await self.writer.drain()

    async def close(self) -> None:
        self.task.cancel()
        self.writer.close()


# ----------------------------------------------------------------- the session

async def run_session(link: Link, label: str, ca_path: str, ssid: str, security: str, country: str | None,
                      hidden: bool, psk: str, wrong_psk: str | None, resume: bool = False,
                      no_finish: bool = False) -> dict:
    """The configurator side of PROTOCOL §4-§7 over any Link. Returns the
    verified signed result body of the successful set_wifi, or with `resume`
    of the gateway's pending result fetched with get_result (§7.6)."""
    label_id, code = parse_label(label)
    ca = x509.load_pem_x509_certificate(Path(ca_path).read_bytes())

    # --- SPAKE2+ handshake with the device certificate (PROTOCOL §4)
    id_v = ref.spake_id_verifier(label_id)
    w0, w1 = ref.spake_w(code, label_id)  # scrypt, 128 MiB, PROTOCOL §4.1
    x = secrets.randbelow(sp2.N - 1) + 1
    X = sp2.share_p(x, w0)
    m1 = ref.compact({"t": "hello", "v": 1, "share": ref.b64(sp2.encode(X))})
    await link.send(m1)

    m2 = await link.recv_raw()  # transcripts hash the exact bytes as received
    m2_obj = json.loads(m2)
    if m2_obj.get("t") == "error":
        raise Fail(f"gateway refused: {m2_obj}")
    key = check_certificate(base64.b64decode(m2_obj["cert"]), ca, m2_obj["device_id"], label_id)
    step("certificate: genuine Teton gateway, matches the label")
    Y = sp2.decode(base64.b64decode(m2_obj["share"]))

    m3 = await link.recv_raw()
    m3_obj = json.loads(m3)
    key.verify(base64.b64decode(m3_obj["sig"]), ref.th(b"device-auth", m1, m2), ec.ECDSA(hashes.SHA256()))
    Z, V = sp2.prover_zv(x, w0, w1, Y)
    ks = sp2.key_schedule(sp2.transcript(ref.SPAKE_CONTEXT, ref.SPAKE_ID_PROVER, id_v, X, Y, Z, V, w0), X, Y)
    if not hmac.compare_digest(base64.b64decode(m3_obj["confirm"]), ks["confirm_v"]):
        raise Fail("the setup code does not match this gateway")
    step("gateway signature and SPAKE2+ confirmation verified")

    m4 = ref.compact({"t": "confirm", "confirm": ref.b64(ks["confirm_p"])})
    await link.send(m4)
    th = ref.th(b"session", m1, m2, m3, m4)
    okm = HKDF(hashes.SHA256(), 64, salt=None, info=ref.LABEL + b"|keys|" + th).derive(ks["k_shared"])
    chan = Channel(okm[:32], okm[32:], th)
    first = await link.recv()
    if first.get("t") == "error":
        raise Fail(f"gateway refused the code: {first}")
    if chan.open(first).get("t") != "auth_ok":
        raise Fail("expected auth_ok")
    step("encrypted channel open")

    def verified(msg: dict) -> dict:
        body = base64.b64decode(msg["body"])
        digest = hashlib.sha256(ref.LABEL + b"|result|" + th + body).digest()
        key.verify(base64.b64decode(msg["sig"]), digest, ec.ECDSA(hashes.SHA256()))
        result = json.loads(body)
        step(f"signed result (signature verified): {result}")
        return result

    if resume:
        # PROTOCOL §7.6: the result of the earlier set_wifi, signed for this session.
        await link.send(chan.seal({"t": "get_result"}))
        msg = chan.open(await link.recv())
        if msg["t"] == "error":
            raise Fail(f"the gateway has no result to confirm ({msg.get('code')}): it rolled back or never joined")
        result = verified(msg)
        if not result["ok"]:
            raise Fail(f"the last result was a failure: {result.get('reason')}")
        return await finish(link, chan, result)

    # --- requests (PROTOCOL §7)
    await link.send(chan.seal({"t": "scan"}))
    nets = chan.open(await link.recv())
    step(f"gateway sees: {[n['ssid'] for n in nets.get('networks', [])]}")

    async def set_wifi(password: str) -> dict:
        req = {"t": "set_wifi", "ssid": ssid, "psk": password, "security": security, "hidden": hidden}
        if country:
            req["country"] = country
        await link.send(chan.seal(req))
        while True:
            msg = chan.open(await link.recv(timeout=90))
            if msg["t"] == "status":
                step(f"status: {msg['state']}")
            elif msg["t"] == "result":
                return verified(msg)
            else:
                raise Fail(f"unexpected {msg}")

    if wrong_psk is not None:
        r = await set_wifi(wrong_psk)
        if r["ok"] or r.get("reason") != "wrong_password":
            raise Fail(f"expected wrong_password, got {r}")
        step("wrong password reported correctly; retrying in the same session")
    result = await set_wifi(psk)
    if not result["ok"]:
        raise Fail(f"gateway could not join: {result.get('reason')}")
    if no_finish:
        # Test only: behave like a link lost before finish (PROTOCOL §7.4).
        raise Fail("stopped before finish (--no-finish): the gateway now holds a pending join; "
                   "run with --resume within 5 minutes, or it rolls back")

    return await finish(link, chan, result)


async def finish(link: Link, chan, result: dict) -> dict:
    """PROTOCOL §7.4: `finish` acknowledges the verified success; the gateway
    commits only then. Without `bye` the join is not confirmed: the gateway
    rolls it back after 5 minutes unless the configurator comes back."""
    try:
        await link.send(chan.seal({"t": "finish"}))
        if chan.open(await link.recv(timeout=10)).get("t") != "bye":
            raise Fail("expected bye")
    except Exception as e:  # noqa: BLE001 - BleakDBusError, timeout, disconnect
        raise Fail(f"joined, but not confirmed (no bye: {type(e).__name__}). Run again with --resume within "
                   "5 minutes, or the gateway rolls back (PROTOCOL §7.4)") from None
    step("bye: the gateway committed and turns Bluetooth off")
    return result


async def provision_sim(args: argparse.Namespace, psk: str, wrong_psk: str | None) -> dict:
    link = SimLink(args.sim)
    await link.open()
    step(f"connected to simulated {link.name}, MTU {link.mtu}")
    try:
        return await run_session(link, args.label, args.ca, args.ssid, args.security, args.country, args.hidden,
                                 psk, wrong_psk, args.resume, args.no_finish)
    finally:
        await link.close()


async def provision_ble(args: argparse.Namespace, psk: str, wrong_psk: str | None) -> dict:
    try:
        from bleak import BleakClient, BleakScanner
        import bluez_agent
    except ImportError:  # pragma: no cover - hardware tool
        raise Fail("needs bleak and dbus-fast: sudo apt install python3-bleak python3-dbus-fast") from None
    # Our own NoInputNoOutput agent (PROTOCOL §2.5): without it the desktop's
    # agent asks for a confirmation click and pairing waits (second Pi test).
    async with bluez_agent.no_input_no_output():
        return await _provision_ble(args, psk, wrong_psk, BleakClient, BleakScanner)


async def _provision_ble(args: argparse.Namespace, psk: str, wrong_psk: str | None, BleakClient, BleakScanner) -> dict:
    label_id, _ = parse_label(args.label)
    name = f"Teton-{label_id}"
    print(f"Looking for {name} ...", flush=True)
    dev = await BleakScanner.find_device_by_filter(
        lambda d, ad: (ad.local_name or d.name) == name and SERVICE in [u.lower() for u in ad.service_uuids],
        timeout=args.scan_timeout)
    if dev is None:
        if args.resume:
            raise Fail(f"{name} is not advertising: it most likely committed and the bye was lost, or the "
                       "5-minute fail-safe already rolled it back (PROTOCOL §7.4)")
        raise Fail(f"{name} not found (unprovisioned, setup window open, in range?)")
    async with BleakClient(dev) as client:
        try:
            step(f"connected to {dev.address}, MTU {negotiated_mtu(client)}")
            if not args.no_pair:
                try:
                    # Just Works, no prompt (PROTOCOL §2.5). Bounded: after a refused
                    # pairing bleak's pair() can wait forever (first Pi test).
                    await asyncio.wait_for(client.pair(), timeout=30)
                except asyncio.TimeoutError:
                    raise Fail("pairing timed out after 30 s (refused by the gateway?)") from None
                except Exception as e:  # noqa: BLE001 - BleakDBusError and friends: report, do not trace back
                    raise Fail(f"pairing failed: {type(e).__name__}: {e}") from None
                step("paired (LE Secure Connections, Just Works)")
            try:
                info = json.loads(await asyncio.wait_for(client.read_gatt_char(INFO), timeout=10))
            except asyncio.TimeoutError:
                raise Fail("no answer to the INFO read after 10 s") from None
            step(f"INFO: {info}")
            if info.get("state") != "unprovisioned":
                raise Fail(f"gateway state is {info.get('state')!r}")
            link = BleLink(client)
            await link.start()
            return await run_session(link, args.label, args.ca, args.ssid, args.security, args.country,
                                     args.hidden, psk, wrong_psk, args.resume, args.no_finish)
        finally:
            # PROTOCOL §2.5: the configurator keeps no bond either. Removing the
            # device also disconnects; best effort, there is nothing to keep.
            # Bounded: after a failure, bleak's unpair() can wait forever (Stage 3
            # hardware test), which hid the reason for the failure.
            with contextlib.suppress(Exception):
                await asyncio.wait_for(client.unpair(), timeout=5)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--label", required=True, help="the label text, e.g. 'TETON:1;ID=3F9A2C;CODE=4821390756;'")
    ap.add_argument("--ssid", help="required unless --resume")
    ap.add_argument("--security", default="wpa2", choices=["wpa2", "wpa3", "wpa2/wpa3", "open"])
    ap.add_argument("--country", default=None, help="ISO 3166-1 alpha-2, e.g. GB")
    ap.add_argument("--hidden", action="store_true")
    ap.add_argument("--wrong-password-first", action="store_true", help="send a wrong password first (retry test)")
    ap.add_argument("--resume", action="store_true",
                    help="confirm an earlier join whose bye was lost: get_result, then finish (PROTOCOL §7.4, §7.6)")
    ap.add_argument("--no-finish", action="store_true",
                    help="test only: stop after the signed success without sending finish (rollback / --resume test)")
    ap.add_argument("--no-pair", action="store_true", help="skip explicit pairing (BlueZ pairs on first access)")
    ca = next((p for p in (HERE / "teton-demo-root-ca.crt", ROOT / "demo/pki/teton-demo-root-ca.crt") if p.exists()),
              ROOT / "demo/pki/teton-demo-root-ca.crt")
    ap.add_argument("--ca", default=str(ca), help="trust anchor (default: the demo CA)")
    ap.add_argument("--scan-timeout", type=float, default=20.0)
    ap.add_argument("--sim", type=int, metavar="PORT", help="talk to keymaker_sim_gateway on this localhost port")
    args = ap.parse_args()
    if not args.resume and not args.ssid:
        ap.error("--ssid is required (unless --resume)")

    psk = "" if args.security == "open" or args.resume else getpass.getpass(f"Wi-Fi password for {args.ssid}: ")
    wrong = ("wrong-" + secrets.token_hex(4)) if args.wrong_password_first else None
    try:
        result = asyncio.run((provision_sim if args.sim else provision_ble)(args, psk, wrong))
    except Fail as e:
        print(f"FAILED: {e}", file=sys.stderr)
        return 1
    print(f"OK: Teton-{parse_label(args.label)[0]} joined {result.get('ssid')} with IP {result.get('ip')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
