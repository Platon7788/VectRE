"""VERIFY-1: chosen addresses of one image through an owned `vectre-mcp` host,
with the CLI text of the same tool for parity.

  VERIFY1_BIN  directory with vectre.exe and vectre-mcp.exe
  python addresses.py <out> <image> <hexaddr>[,<hexaddr>...] [--tools decompile,signature,disasm] [--cli]

Per address and tool: <out>/<ADDR>-<tool>.txt (MCP text), .json (structured),
and with --cli <ADDR>-<tool>.cli.txt plus an equality flag in results.json.
Decompiled C is extracted to <ADDR>.c and syntax-checked with Clang C11.
Never executes the image.
"""
from pathlib import Path
import argparse
import json
import os
import socket
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from population import REPO, NO_WINDOW, c_source, compile_c, digest  # noqa: E402

sys.path.insert(0, str(REPO / 'tools/probes/gui-pipeline-20261008'))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('out', type=Path)
    parser.add_argument('image', type=Path)
    parser.add_argument('addrs')
    parser.add_argument('--tools', default='decompile,signature,disasm')
    parser.add_argument('--cli', action='store_true')
    parser.add_argument('--bits', type=int, required=True)
    args = parser.parse_args()
    binary = Path(os.environ['VERIFY1_BIN'])
    args.out.mkdir(parents=True, exist_ok=True)
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        port = s.getsockname()[1]
    os.environ['VECTRE_PROBE_URL'] = f'http://127.0.0.1:{port}/mcp'
    from common import Client, failed
    process = client = None
    results = {'image': str(args.image), 'sha256': digest(args.image), 'rows': []}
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
        results['server_info'] = client.call('server_info').get('data')
        opened = client.call('open', {'path': str(args.image)}, timeout=1800)
        if failed(opened):
            raise RuntimeError(opened)
        image = opened['data']['image']
        for addr in [int(a, 16) for a in args.addrs.split(',')]:
            for tool in args.tools.split(','):
                got = client.call(tool, {'image': image, 'addr': addr}, timeout=1800)
                stem = f'{addr:X}-{tool}'
                (args.out / f'{stem}.txt').write_text(got.get('text') or '', encoding='utf-8')
                (args.out / f'{stem}.json').write_text(json.dumps(got, ensure_ascii=False, indent=2),
                                                       encoding='utf-8')
                row = {'addr': addr, 'tool': tool, 'failed': failed(got),
                       'done': (got.get('data') or {}).get('done'), 'mcp_ms': got.get('elapsed_ms')}
                if tool == 'decompile' and not failed(got):
                    source = c_source((got['data'] or {}).get('text') or got['text'])
                    if source:
                        cpath = args.out / f'{addr:X}.c'
                        cpath.write_text(source, encoding='utf-8')
                        row['compile'] = compile_c(cpath, args.bits)
                if args.cli:
                    cli = subprocess.run([str(binary / 'vectre.exe'), tool, str(args.image), hex(addr)],
                                         capture_output=True, timeout=1800, creationflags=NO_WINDOW)
                    text = cli.stdout.decode('utf-8', 'replace').replace('\r\n', '\n')
                    (args.out / f'{stem}.cli.txt').write_text(text, encoding='utf-8')
                    row['cli_returncode'] = cli.returncode
                    row['cli_equal'] = text == (got.get('text') or '')
                results['rows'].append(row)
                print(stem, row.get('done'), row.get('cli_equal'), flush=True)
    finally:
        if client is not None:
            client.close()
        if process is not None and process.poll() is None:
            process.terminate()
            process.wait(timeout=30)
        results['owned_host_stopped'] = process is None or process.poll() is not None
        (args.out / 'results.json').write_text(json.dumps(results, ensure_ascii=False, indent=2) + '\n',
                                               encoding='utf-8')


if __name__ == '__main__':
    main()
