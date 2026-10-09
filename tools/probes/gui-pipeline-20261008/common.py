"""Fresh read-only recorder for the user's live GUI, never native-execute DLLs."""
from pathlib import Path
import datetime
import hashlib
import json
import threading
import time
import requests
import os

REPO = Path(os.environ['VECTRE_PROBE_REPO']).resolve() if 'VECTRE_PROBE_REPO' in os.environ else next(
    parent for parent in Path(__file__).resolve().parents if (parent/'crates/vect-mcp/Cargo.toml').is_file())
PACKAGE = Path(__file__).resolve().parent
ROOT = Path(os.environ.get('VECTRE_PROBE_OUT', REPO/'target/probe-gui-20261008'
            if PACKAGE.name == 'gui-pipeline-20261008' else PACKAGE)).resolve()
URL = os.environ.get('VECTRE_PROBE_URL', "http://127.0.0.1:7392/mcp")
SAMPLES = {
    "x86": Path(os.environ.get('VECTRE_PROBE_X86',r"D:\GitHub\VsProjects\NxT-Bundle\x32\bootstrap\build_reborn\Debug\reborn_base.dll")),
    "x64": Path(os.environ.get('VECTRE_PROBE_X64',r"D:\GitHub\VsProjects\NxT-Bundle\x64\bootstrap\build\Debug\lu4.dll")),
}
clients = []
clients_lock = threading.Lock()
local = threading.local()


def save(name, value):
    path = ROOT / name
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    temp.replace(path)


def load(name):
    return json.loads((ROOT / name).read_text(encoding="utf-8-sig"))


def digest(path):
    value = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


def parse(response):
    response.raise_for_status()
    if "text/event-stream" not in response.headers.get("Content-Type", ""):
        return response.json() if response.content else {}
    messages = []
    wire = response.content.decode("utf-8").replace("\r\n", "\n")
    for event in wire.split("\n\n"):
        payload = "\n".join(line[5:].lstrip() for line in event.split("\n") if line.startswith("data:"))
        if payload:
            messages.append(json.loads(payload))
    found = [message for message in messages if "result" in message or "error" in message]
    if len(found) != 1:
        raise ValueError(f"unexpected MCP event results: {len(found)}")
    return found[0]


class Client:
    def __init__(self):
        self.session = requests.Session()
        self.headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
                        "x-vectre-agent": "vectre-pipeline-probe"}
        self.ident = 0
        self.sid = None
        self.closed = False
        try:
            response = self.session.post(URL, headers=self.headers, json={"jsonrpc": "2.0", "id": 0,
                "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                "clientInfo": {"name": "vectre-pipeline-probe", "version": "2"}}}, timeout=(3, 30))
            self.sid = response.headers.get("Mcp-Session-Id")
            if self.sid:
                self.headers["Mcp-Session-Id"] = self.sid
            initial = parse(response)
            if "error" in initial:
                raise RuntimeError(initial)
            self.headers["MCP-Protocol-Version"] = initial["result"]["protocolVersion"]
            self.session.post(URL, headers=self.headers, json={"jsonrpc": "2.0",
                "method": "notifications/initialized"}, timeout=(3, 30)).raise_for_status()
        except BaseException:
            self.close()
            raise
        with clients_lock:
            clients.append(self)

    def rpc(self, method, params=None, timeout=240):
        self.ident += 1
        started = time.perf_counter()
        response = self.session.post(URL, headers=self.headers, json={"jsonrpc": "2.0", "id": self.ident,
            "method": method, "params": params or {}}, timeout=(3, timeout))
        message = parse(response)
        assert message.get("id") == self.ident, "RPC response id mismatch"
        return message, (time.perf_counter() - started) * 1000, len(response.content)

    def call(self, name, args=None, timeout=240):
        started = datetime.datetime.now(datetime.timezone.utc).isoformat()
        message, elapsed, wire_bytes = self.rpc("tools/call", {"name": name, "arguments": args or {}}, timeout)
        if "error" in message:
            return {"protocol_error": message["error"], "elapsed_ms": elapsed, "started_utc": started}
        result = message["result"]
        return {"data": result.get("structuredContent"), "isError": result.get("isError", False),
                "text": "\n".join(item.get("text", "") for item in result.get("content", []) if item["type"] == "text"),
                "elapsed_ms": elapsed, "wire_bytes": wire_bytes, "started_utc": started, "meta": result.get("_meta")}

    def close(self):
        if self.closed:
            return
        self.closed = True
        if self.sid:
            try:
                response = self.session.delete(URL, headers=self.headers, timeout=(3, 10))
                if response.status_code not in (200, 202, 204, 404):
                    print("OWN SESSION DELETE", response.status_code, flush=True)
            except Exception as error:
                print("OWN SESSION DELETE ERROR", repr(error), flush=True)
        self.session.close()

    def pages(self, name, image, **kwargs):
        items, cursors, totals, responses = [], set(), [], []
        cursor = None
        while True:
            result = self.call(name, {"image": image, "limit": 10000, **kwargs,
                                     **({"cursor": cursor} if cursor else {})})
            responses.append(result)
            if failed(result) or result.get("data") is None:
                raise RuntimeError(result)
            data = result["data"]
            totals.append(data["total"])
            items.extend(data["items"])
            cursor = data.get("next_cursor")
            if not cursor:
                break
            if cursor in cursors:
                raise RuntimeError("cursor cycle")
            cursors.add(cursor)
        return {"items": items, "reported_totals": totals, "responses": responses}


def failed(result):
    return bool(result.get("isError") or result.get("protocol_error") or result.get("client_error"))


def client():
    if not hasattr(local, "client"):
        local.client = Client()
    return local.client


def close_clients():
    for value in clients:
        value.close()
