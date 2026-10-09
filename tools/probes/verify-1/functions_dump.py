"""VERIFY-1: dump the MCP `functions` rows (addr -> folded name) of an image.

  VERIFY1_BIN=<dir with vectre-mcp.exe> python functions_dump.py <image> <out.json>
The names are `fold_names`: overlay ?? export ?? PDB ?? sub_* (no project here).
"""
from pathlib import Path
import json
import os
import socket
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from population import REPO, NO_WINDOW  # noqa: E402

sys.path.insert(0, str(REPO / 'tools/probes/gui-pipeline-20261008'))


def main():
    image_path, out = Path(sys.argv[1]), Path(sys.argv[2])
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        port = s.getsockname()[1]
    os.environ['VECTRE_PROBE_URL'] = f'http://127.0.0.1:{port}/mcp'
    from common import Client, failed
    process = subprocess.Popen([str(Path(os.environ['VERIFY1_BIN']) / 'vectre-mcp.exe'), '--listen',
                                f'127.0.0.1:{port}', '--no-token'], stdin=subprocess.DEVNULL,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=NO_WINDOW)
    client = None
    try:
        for _ in range(200):
            try:
                client = Client()
                break
            except Exception:
                time.sleep(0.1)
        opened = client.call('open', {'path': str(image_path)}, timeout=1800)
        if failed(opened):
            raise RuntimeError(opened)
        rows = client.pages('functions', opened['data']['image'])['items']
        out.write_text(json.dumps(rows, ensure_ascii=False, indent=1), encoding='utf-8')
        print(len(rows), 'functions')
    finally:
        if client is not None:
            client.close()
        process.terminate()
        process.wait(timeout=30)


if __name__ == '__main__':
    main()
