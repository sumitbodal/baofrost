#!/usr/bin/env python3
"""
BaoFROST Local Coordinator & Demo Dashboard Server.
Serves the browser UI at http://127.0.0.1:8765 and bridges requests to:
  1. Physical Dabao board over USB CDC Serial (JSON-RPC)
  2. baofrost-host Rust binary (RFC 9591 FROST co-signer, aggregator, verifier)
"""

from __future__ import annotations

import argparse
import http.server
import json
import pathlib
import socketserver
import subprocess
import sys
import threading
import time
from typing import Any, Dict, Optional

try:
    import serial
    from serial.tools import list_ports
except ImportError:
    serial = None
    list_ports = None

ROOT = pathlib.Path(__file__).resolve().parent.parent
HOST_DIR = pathlib.Path(__file__).resolve().parent
STATE_FILE = HOST_DIR / "baofrost_host_state.json"


def find_host_bin() -> pathlib.Path:
    candidates = [
        ROOT / "dist" / "baofrost-host.exe",
        ROOT / "dist" / "baofrost-host",
        ROOT / "baofrost-host" / "target" / "release" / "baofrost-host.exe",
        ROOT / "baofrost-host" / "target" / "release" / "baofrost-host",
        ROOT / "baofrost-host" / "target" / "debug" / "baofrost-host.exe",
        ROOT / "baofrost-host" / "target" / "debug" / "baofrost-host",
    ]
    for c in candidates:
        if c.exists():
            return c
    raise FileNotFoundError(
        "baofrost-host binary not found. Build it with: cargo build --release --manifest-path baofrost-host/Cargo.toml"
    )


def run_host_cmd(*args: str) -> Dict[str, Any]:
    bin_path = find_host_bin()
    cmd = [str(bin_path), "--state", str(STATE_FILE), *args]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    out = proc.stdout.strip().splitlines()[-1] if proc.stdout.strip() else "{}"
    data = json.loads(out)
    if proc.returncode != 0 or not data.get("ok", False):
        raise RuntimeError(data.get("error") or proc.stderr.strip() or f"host cmd failed: {args}")
    return data


class DabaoSerialClient:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._ser: Optional[Any] = None
        self._port: Optional[str] = None
        self._next_id = 1
        self.last_sign_session: Optional[Dict[str, Any]] = None

    def list_ports(self) -> list[Dict[str, Any]]:
        if list_ports is None:
            return []
        items = []
        for p in list_ports.comports():
            items.append(
                {
                    "device": p.device,
                    "description": p.description or "",
                    "vid": f"0x{p.vid:04x}" if p.vid else None,
                    "pid": f"0x{p.pid:04x}" if p.pid else None,
                    "is_dabao_app": (p.vid == 0x1D50 and p.pid == 0x6197),
                    "is_dabao_boot": (p.vid == 0x1D50 and p.pid == 0x6196),
                }
            )
        items.sort(key=lambda x: (not x["is_dabao_app"], x["device"]))
        return items

    def connect(self, port: Optional[str] = None) -> str:
        if serial is None:
            raise RuntimeError("pyserial is not installed. Run: pip install pyserial")
        with self._lock:
            if self._ser is not None:
                try:
                    self._ser.close()
                except Exception:
                    pass
                self._ser = None
            target = port
            if not target:
                ports = self.list_ports()
                app_ports = [p["device"] for p in ports if p["is_dabao_app"]]
                if app_ports:
                    target = app_ports[0]
                elif ports:
                    target = ports[0]["device"]
                else:
                    raise RuntimeError("No serial ports detected. Plug in your Dabao board via USB-C.")
            self._ser = serial.Serial(target, 1_000_000, timeout=1.0)
            time.sleep(0.15)
            self._ser.reset_input_buffer()
            self._port = target

            # Establish ephemeral secp256k1-ECDH + ChaCha20-Poly1305 tunnel directly with baofrost-enclave
            init = run_host_cmd("session-init")
            self._ser.write((init["handshake_json"] + "\n").encode("utf-8"))
            self._ser.flush()
            ack = self._read_wire_line(timeout_s=5.0)
            if ack.get("wire") != "handshake_ack":
                raise RuntimeError(f"ECDH handshake failed: {ack}")
            run_host_cmd("session-finish", ack["enclave_eph_pk_hex"])
            return target

    def _read_wire_line(self, timeout_s: float = 20.0) -> Dict[str, Any]:
        deadline = time.time() + timeout_s
        while time.time() < deadline:
            raw = self._ser.readline()
            if not raw:
                continue
            text = raw.decode("utf-8", errors="replace").strip()
            if not text or not text.startswith("{"):
                continue
            try:
                obj = json.loads(text)
            except json.JSONDecodeError:
                continue
            if "event" in obj and "wire" not in obj and "id" not in obj:
                continue
            return obj
        raise TimeoutError("Timed out waiting for Dabao wire response")

    def rpc(self, cmd: str, timeout_s: float = 20.0, **params: Any) -> Dict[str, Any]:
        with self._lock:
            if self._ser is None or not self._ser.is_open:
                raise RuntimeError("Not connected to Dabao serial port")
            req_id = self._next_id
            self._next_id += 1
            payload = {"id": req_id, "cmd": cmd, **params}
            plain_line = json.dumps(payload, separators=(",", ":"))
            sealed = run_host_cmd("seal", plain_line)

            self._ser.reset_input_buffer()
            self._ser.write((sealed["envelope_json"] + "\n").encode("utf-8"))
            self._ser.flush()

            env_obj = self._read_wire_line(timeout_s=timeout_s)
            opened = run_host_cmd("open", json.dumps(env_obj, separators=(",", ":")))
            return opened["payload"]


CLIENT = DabaoSerialClient()


class DashboardHandler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, directory=str(HOST_DIR), **kwargs)

    def _send_json(self, code: int, payload: Dict[str, Any]) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length == 0:
            return {}
        return json.loads(self.rfile.read(length).decode("utf-8"))

    def do_GET(self) -> None:
        if self.path == "/" or self.path == "/index.html":
            self.path = "/index.html"
            return super().do_GET()
        if self.path == "/api/ports":
            return self._send_json(200, {"ok": True, "ports": CLIENT.list_ports(), "connected": CLIENT._port})
        return super().do_GET()

    def do_POST(self) -> None:
        try:
            body = self._read_json()
            if self.path == "/api/connect":
                port = CLIENT.connect(body.get("port"))
                pong = CLIENT.rpc("ping")
                status = CLIENT.rpc("status")
                return self._send_json(200, {"ok": True, "port": port, "pong": pong, "status": status})

            if self.path == "/api/status":
                return self._send_json(200, CLIENT.rpc("status"))

            if self.path == "/api/touch-test":
                wait_tap = bool(body.get("wait_tap", True))
                timeout_ms = int(body.get("timeout_ms", 10_000))
                return self._send_json(
                    200,
                    CLIENT.rpc("touch_test", timeout_s=(timeout_ms / 1000.0 + 3.0), wait_tap=wait_tap, timeout_ms=timeout_ms),
                )

            if self.path == "/api/dkg":
                min_s = int(body.get("min_signers", 2))
                max_s = int(body.get("max_signers", 3))
                host_ids = [str(i) for i in range(2, max_s + 1)]
                host_csv = ",".join(host_ids)

                # Round 1
                d1 = CLIENT.rpc("dkg_round1", min_signers=min_s, max_signers=max_s, participant_id=1)
                if not d1.get("ok"):
                    return self._send_json(200, d1)
                h1 = run_host_cmd("dkg-host-r1", str(min_s), str(max_s), host_csv)
                all_r1 = {"1": d1["result"]["round1_package_hex"]}
                for hid, phex in h1["round1_packages_hex"].items():
                    all_r1[str(hid)] = phex

                # Round 2
                d2 = CLIENT.rpc("dkg_round2", round1_packages_hex={int(k): v for k, v in all_r1.items()})
                if not d2.get("ok"):
                    return self._send_json(200, d2)
                h2 = run_host_cmd("dkg-host-r2", json.dumps(all_r1))

                # Deliver Round 2 packages addressed to Dabao (id=1) and to each host
                r2_for_dabao = {}
                r2_for_hosts: Dict[str, Dict[str, str]] = {hid: {} for hid in host_ids}
                for sender_id, per_recip in h2["round2_packages_by_sender"].items():
                    for recip_id, phex in per_recip.items():
                        if str(recip_id) == "1":
                            r2_for_dabao[int(sender_id)] = phex
                        else:
                            r2_for_hosts[str(recip_id)][str(sender_id)] = phex
                for recip_id, phex in d2["result"]["round2_packages_hex"].items():
                    r2_for_hosts[str(recip_id)]["1"] = phex

                # Round 3
                d3 = CLIENT.rpc(
                    "dkg_round3",
                    round1_packages_hex={int(k): v for k, v in all_r1.items()},
                    round2_packages_hex=r2_for_dabao,
                )
                if not d3.get("ok"):
                    return self._send_json(200, d3)
                h3 = run_host_cmd("dkg-host-r3", json.dumps(all_r1), json.dumps(r2_for_hosts))

                return self._send_json(
                    200,
                    {
                        "ok": True,
                        "dabao": d3["result"],
                        "host": h3,
                    },
                )

            if self.path == "/api/dealer-provision":
                min_s = int(body.get("min_signers", 2))
                max_s = int(body.get("max_signers", 3))
                dealer = run_host_cmd("dealer-keygen", str(min_s), str(max_s))
                prov = CLIENT.rpc(
                    "provision_share",
                    key_package_hex=dealer["dabao_key_package_hex"],
                    pubkeys_hex=dealer["pubkeys_hex"],
                )
                return self._send_json(200, {"ok": prov.get("ok", False), "dealer": dealer, "dabao": prov})

            if self.path == "/api/sign":
                message = body.get("message", "BaoFROST threshold signature on open silicon")
                cosigner_id = int(body.get("cosigner_id", 2))
                require_touch = bool(body.get("require_touch", True))
                digest = run_host_cmd("hash-message", message)
                msg_hash_hex = digest["msg_hash_hex"]

                # Round 1
                d1 = CLIENT.rpc("sign_round1", msg_hash_hex=msg_hash_hex)
                if not d1.get("ok"):
                    return self._send_json(200, d1)
                epoch = int(d1["result"]["epoch"])
                h1 = run_host_cmd("host-sign-r1", str(cosigner_id))
                comms = {
                    "1": d1["result"]["commitments_hex"],
                    str(cosigner_id): h1["commitments_hex"][str(cosigner_id)],
                }
                sp = run_host_cmd("build-signing-package", msg_hash_hex, json.dumps(comms))
                sp_hex = sp["signing_package_hex"]

                # Save for optional anti-rollback replay test
                CLIENT.last_sign_session = {
                    "epoch": epoch,
                    "signing_package_hex": sp_hex,
                    "msg_hash_hex": msg_hash_hex,
                }

                # Round 2 (Dabao waits for PB1 touch if require_touch=True)
                d2 = CLIENT.rpc(
                    "sign_round2",
                    timeout_s=20.0,
                    epoch=epoch,
                    signing_package_hex=sp_hex,
                    require_touch=require_touch,
                )
                if not d2.get("ok"):
                    return self._send_json(200, d2)

                h2 = run_host_cmd("host-sign-r2", sp_hex, str(cosigner_id))
                shares = {
                    "1": d2["result"]["signature_share_hex"],
                    str(cosigner_id): h2["signature_shares_hex"][str(cosigner_id)],
                }
                agg = run_host_cmd("aggregate", sp_hex, json.dumps(shares))
                return self._send_json(
                    200,
                    {
                        "ok": True,
                        "message": message,
                        "msg_hash_hex": msg_hash_hex,
                        "cosigner_id": cosigner_id,
                        "dabao_r1": d1["result"],
                        "dabao_r2": d2["result"],
                        "aggregated": agg,
                    },
                )

            if self.path == "/api/attack/replay":
                if not CLIENT.last_sign_session:
                    return self._send_json(
                        200,
                        {"ok": False, "error": "Run a threshold sign first so there is a consumed epoch to replay."},
                    )
                sess = CLIENT.last_sign_session
                resp = CLIENT.rpc(
                    "sign_round2",
                    epoch=sess["epoch"],
                    signing_package_hex=sess["signing_package_hex"],
                    require_touch=False,
                )
                return self._send_json(
                    200,
                    {
                        "ok": True,
                        "replayed_epoch": sess["epoch"],
                        "blocked": not resp.get("ok", True),
                        "dabao_response": resp,
                    },
                )

            if self.path == "/api/attack/single-share":
                # Prove host share alone cannot pass Round 2 or aggregate()
                if not STATE_FILE.exists():
                    return self._send_json(200, {"ok": False, "error": "Run DKG first."})
                digest = run_host_cmd("hash-message", "Unauthorized host-only transfer")
                h1 = run_host_cmd("host-sign-r1", "2")
                sp = run_host_cmd("build-signing-package", digest["msg_hash_hex"], json.dumps({"2": h1["commitments_hex"]["2"]}))
                try:
                    h2 = run_host_cmd("host-sign-r2", sp["signing_package_hex"], "2")
                    run_host_cmd("aggregate", sp["signing_package_hex"], json.dumps({"2": h2["signature_shares_hex"]["2"]}))
                    return self._send_json(200, {"ok": True, "blocked": False, "detail": "Unexpected success"})
                except RuntimeError as exc:
                    return self._send_json(200, {"ok": True, "blocked": True, "detail": f"Threshold enforced — host-only forge rejected: {exc}"})

            if self.path == "/api/attack/mmu":
                return self._send_json(200, CLIENT.rpc("mmu_attack_demo"))

            if self.path == "/api/wipe":
                return self._send_json(200, CLIENT.rpc("wipe_share"))

            return self._send_json(404, {"ok": False, "error": f"Unknown endpoint {self.path}"})
        except Exception as exc:
            return self._send_json(200, {"ok": False, "error": str(exc)})


def main() -> int:
    parser = argparse.ArgumentParser(description="BaoFROST Local Web Coordinator")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()

    socketserver.TCPServer.allow_reuse_address = True
    with socketserver.TCPServer(("127.0.0.1", args.port), DashboardHandler) as httpd:
        print(f"BaoFROST Dashboard running at http://127.0.0.1:{args.port}")
        httpd.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
