"""VERIFY-1: whole-image printed-C census through an owned `vectre-mcp` host.

Opens each image in a private loopback host, decompiles every indexed
function, extracts the C translation unit from the MCP text and compiles it
with Clang C11 (`-fsyntax-only`, never linked, never executed). The target
image is only read by VectRE; nothing loads it natively.

Inputs come from the environment (no paths of the owner are required):
  VERIFY1_BIN     directory with vectre-mcp.exe (a fresh release build)
  VERIFY1_IMAGES  ';'-separated '<image path>|<32 or 64>' entries (a matching
                  PDB beside each is picked up by VectRE as the GUI does)
Output: <out>/<stem>/rows.jsonl.gz (C text, done, diagnostics, compiler
messages per function) and <out>/<stem>/summary.json.
"""
from pathlib import Path
import argparse
import gzip
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import time

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / 'tools/probes/gui-pipeline-20261008'))

NO_WINDOW = getattr(subprocess, 'CREATE_NO_WINDOW', 0)
MESSAGE = re.compile(r':(\d+):(\d+): (warning|error): (.*?)(?: \[(-W[^\]]+)\])?\n')


def digest(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def c_source(text):
    start = text.find('#include <stdint.h>')
    if start < 0:
        return None
    return text[start:].split('\n  diagnostics:', 1)[0].rstrip() + '\n'


def compile_c(path, bits):
    # Same flags as the 2026-10-08 syntax probe plus -Wsometimes-uninitialized;
    # undeclared callees stay errors so C-06 and C-08 are both visible.
    cmd = ['clang', '-target', 'i686-pc-windows-msvc' if bits == 32 else 'x86_64-pc-windows-msvc',
           '-std=c11', '-ffreestanding', '-fsyntax-only', '-Wall', '-Wuninitialized',
           '-Wsometimes-uninitialized', '-Wno-int-conversion', '-ferror-limit=0', str(path)]
    p = subprocess.run(cmd, capture_output=True, text=True, encoding='utf-8', errors='replace',
                       timeout=120, creationflags=NO_WINDOW)
    messages = [{'line': int(m[1]), 'column': int(m[2]), 'severity': m[3], 'message': m[4],
                 'option': m[5] or None} for m in MESSAGE.finditer(p.stderr)]
    return {'returncode': p.returncode, 'messages': messages}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('out', type=Path)
    parser.add_argument('--limit', type=int, default=0, help='first N functions only (0 = all)')
    args = parser.parse_args()
    binary = Path(os.environ['VERIFY1_BIN'])
    images = [(Path(p.rsplit('|', 1)[0]), int(p.rsplit('|', 1)[1]))
              for p in os.environ['VERIFY1_IMAGES'].split(';') if p]
    args.out.mkdir(parents=True, exist_ok=True)
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        port = s.getsockname()[1]
    os.environ['VECTRE_PROBE_URL'] = f'http://127.0.0.1:{port}/mcp'
    from common import Client, failed
    process = None
    client = None
    try:
        log = (args.out / 'host.log').open('wb')
        process = subprocess.Popen([str(binary / 'vectre-mcp.exe'), '--listen', f'127.0.0.1:{port}',
                                    '--no-token'], stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                                   creationflags=NO_WINDOW)
        for _ in range(200):
            if process.poll() is not None:
                raise RuntimeError(f'owned host exited: {process.returncode}')
            try:
                client = Client()
                break
            except Exception:
                time.sleep(0.1)
        else:
            raise RuntimeError('owned host did not initialize')
        info = client.call('server_info')
        for path, bits in images:
            folder = args.out / path.stem
            cdir = folder / 'c'
            cdir.mkdir(parents=True, exist_ok=True)
            opened = client.call('open', {'path': str(path)})
            if failed(opened):
                raise RuntimeError(opened)
            image = opened['data']['image']
            listing = client.pages('functions', image)
            funcs = listing['items']
            if args.limit:
                funcs = funcs[:args.limit]
            summary = {'image': str(path), 'sha256': digest(path), 'server_info': info.get('data'),
                       'open': opened['data'], 'functions': len(funcs), 'bits': bits}
            started = time.monotonic()
            with gzip.open(folder / 'rows.jsonl.gz', 'wt', encoding='utf-8') as rows:
                for index, item in enumerate(funcs):
                    addr = item['addr'] if isinstance(item['addr'], int) else int(item['addr'], 16)
                    got = client.call('decompile', {'image': image, 'addr': addr}, timeout=600)
                    row = {'addr': addr, 'name': item.get('name'), 'elapsed_ms': got.get('elapsed_ms')}
                    if failed(got):
                        row['error'] = got.get('protocol_error') or got.get('text')
                    else:
                        data = got['data'] or {}
                        row['done'] = data.get('done')
                        row['diagnostics'] = data.get('diagnostics')
                        text = data.get('text') or got['text']
                        source = c_source(text)
                        row['has_c'] = source is not None
                        if source is not None:
                            cpath = cdir / f'{addr:X}.c'
                            cpath.write_text(source, encoding='utf-8')
                            row['c_sha256'] = hashlib.sha256(source.encode()).hexdigest()
                            row['compile'] = compile_c(cpath, bits)
                    rows.write(json.dumps(row, ensure_ascii=False) + '\n')
                    if index % 50 == 0:
                        print(path.stem, index + 1, len(funcs), round(time.monotonic() - started, 1), flush=True)
            summary['elapsed_s'] = time.monotonic() - started
            (folder / 'summary.json').write_text(json.dumps(summary, ensure_ascii=False, indent=2) + '\n',
                                                 encoding='utf-8')
            client.call('close', {'image': image})
    finally:
        if client is not None:
            client.close()
        if process is not None and process.poll() is None:
            process.terminate()
            process.wait(timeout=30)
        print('owned host stopped:', process is None or process.poll() is not None, flush=True)


if __name__ == '__main__':
    main()
