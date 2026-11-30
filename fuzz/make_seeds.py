#!/usr/bin/env python3
"""Write starting corpora for the fuzz targets into <outdir>/<target>/.

Seeds come from tests/vectors/handshake_v1.json, so they are valid protocol
messages the fuzzer can mutate from. Standard library only.
Usage: fuzz/make_seeds.py <outdir>
"""
import base64
import json
import pathlib
import struct
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
V = json.loads((ROOT / "tests/vectors/handshake_v1.json").read_text())


def b(key: str) -> bytes:
    s = V[key]
    return bytes.fromhex(s) if key.endswith("_hex") else base64.b64decode(s)


def js(obj) -> bytes:
    return json.dumps(obj, separators=(",", ":")).encode()


def frames(*msgs: bytes) -> bytes:
    return b"".join(struct.pack(">H", len(m)) + m for m in msgs)


def record(n: int, iv: bytes, ct: bytes) -> bytes:
    return js({"t": "enc", "n": n, "iv": base64.b64encode(iv).decode(), "ct": base64.b64encode(ct).decode()})


def ref_record(name: str, n: int) -> bytes:
    return record(n, b(f"record_{name}_iv_hex"), b(f"record_{name}_ct_b64"))


result_inner = js({"t": "result", "body": V["result_body_b64"], "sig": V["result_sig_b64"]})
networks = js({"t": "networks", "networks": [{"ssid": "StMarys-Devices", "signal": 80, "security": "wpa2"},
                                              {"ssid": "Guest", "signal": 40, "security": "open"}]})
status = js({"t": "status", "state": "connecting"})
error = js({"t": "error", "code": "auth_failed", "attempts_left": 4, "msg": "wrong setup code"})
plain_error = js({"t": "error", "code": "locked_out", "retry_after": 30})
auth_failed = js({"t": "error", "code": "auth_failed", "attempts_left": 4})
bad_confirm = js({"t": "confirm", "confirm": base64.b64encode(bytes(32)).decode()})
set_wifi = b("set_wifi_plaintext_b64")
profile = js({"v": 1, "name": "St Marys Wing 4", "ssid": "StMarys-Devices", "psk": "Wing4-Clinical!",
              "security": "wpa2", "hidden": False, "country": "US"})

SEEDS = {
    "fuzz_chunk": {
        "m2_mtu23": frames(*[base64.b64decode(c) for c in V["chunks_m2_mtu23_b64"]]),
        "roundtrip": b"\x00" + b("m1_b64"),
    },
    "fuzz_text": {
        "label": V["label_qr"].encode(),
        "device_label": b"TETON:1;ID=3F9A2C;",  # PROTOCOL §10: ID only (R16)
        "code_dash": b"48213-90756",
        "b64": V["m1_b64"].encode(),
        "padded_set_wifi": b("set_wifi_padded_b64"),
    },
    "fuzz_messages": {
        "m1": b"\x00" + b("m1_b64"),
        "m4": b"\x00" + b("m4_b64"),
        "record": b"\x00" + ref_record("c2d_1", 1),
        "m2": b"\x01" + b("m2_b64"),
        "m3": b"\x01" + b("m3_b64"),
        "plain_error": b"\x01" + plain_error,
        "auth_failed": b"\x01" + auth_failed,
        "set_wifi": b"\x02" + set_wifi,
        "networks": b"\x02" + networks,
        "result": b"\x02" + result_inner,
        "error": b"\x02" + error,
        "result_body": b"\x03" + b("result_body_b64"),
    },
    "fuzz_cert": {
        "device": b("device_cert_der_b64"),
        "ca": b("ca_cert_der_b64"),
    },
    "fuzz_profile": {
        "envelope": b"\x01" + V["site_profile_envelope"].encode(),
        "plaintext": b"\x00" + profile,
    },
    "fuzz_device_raw": {
        "m1": frames(b("m1_b64")),
        "m1_then_m4": frames(b("m1_b64"), b("m4_b64")),
        "m1_then_bad_confirm": frames(b("m1_b64"), bad_confirm),
        "m1_then_record": frames(b("m1_b64"), ref_record("c2d_1", 1)),
    },
    "fuzz_device_session": {
        "auth_then_set_wifi": b"\x01" + frames(set_wifi, js({"t": "status"}), js({"t": "finish"})),
        "auth_then_scan": b"\x01" + frames(js({"t": "scan"})),
        "auth_then_get_result_finish": b"\x01" + frames(js({"t": "get_result"}), js({"t": "finish"})),
        "no_confirm_raw": b"\x02" + frames(bad_confirm),
        "raw_after_auth": b"\x03" + frames(ref_record("c2d_1", 1)),
    },
    "fuzz_receipt": {
        "valid": js({"v": 1, "device_id": "3F9A2C", "received_at": 1800000000, "body": V["result_body_b64"],
                     "sig": V["result_sig_b64"], "transcript_hash": base64.b64encode(b("th_hex")).decode(),
                     "cert": V["device_cert_der_b64"]}),
        "edited_body": js({"v": 1, "device_id": "3F9A2C", "received_at": 1800000000,
                           "body": base64.b64encode(b("result_body_b64").replace(b"192", b"=10")).decode(),
                           "sig": V["result_sig_b64"], "transcript_hash": base64.b64encode(b("th_hex")).decode(),
                           "cert": V["device_cert_der_b64"]}),
    },
    "fuzz_configurator": {
        "raw_handshake": b"\x00" + frames(b("m2_b64"), b("m3_b64"), ref_record("d2c_1", 1)),
        "raw_locked": b"\x00" + frames(plain_error),
        "raw_auth_failed": b"\x00" + frames(b("m2_b64"), b("m3_b64"), auth_failed),
        "set_wifi_result": b"\x05" + frames(status, result_inner),
        "scan_networks": b"\x03" + frames(networks),
        "finish_bye": b"\x07" + frames(js({"t": "bye"})),
        "error": b"\x01" + frames(error),
        "no_result": b"\x01" + frames(js({"t": "error", "code": "no_result"})),
    },
}


def main() -> None:
    out = pathlib.Path(sys.argv[1])
    for target, seeds in SEEDS.items():
        d = out / target
        d.mkdir(parents=True, exist_ok=True)
        for name, data in seeds.items():
            (d / name).write_bytes(data)
    print(f"wrote seeds for {len(SEEDS)} targets to {out}")


if __name__ == "__main__":
    main()
