"""Owned loopback host, exact real-sample CLI/MCP parity; leaves user GUI alone."""
from pathlib import Path
import argparse
import datetime
import hashlib
import json
import os
import socket
import subprocess
import sys
import time

REPO = Path(__file__).resolve().parents[3]
# Owner-machine samples; another machine sets VECTRE_PROBE_X64 / VECTRE_PROBE_X86
# (the same variables as ../gui-pipeline-20261008/common.py).
SAMPLES = [
    (Path(os.environ.get('VECTRE_PROBE_X64',
                         r"D:\GitHub\VsProjects\NxT-Bundle\x64\bootstrap\build\Debug\lu4.dll")),
     [0x180009FC0, 0x18000A670, 0x180022BF0]),
    (Path(os.environ.get('VECTRE_PROBE_X86',
                         r"D:\GitHub\VsProjects\NxT-Bundle\x32\bootstrap\build_reborn\Debug\reborn_base.dll")),
     [0x10007400, 0x1000A890]),
]


def digest(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def source_identity():
    names = subprocess.check_output(
        ['git', 'ls-files', '--cached', '--others', '--exclude-standard'],
        cwd=REPO, encoding='utf-8').splitlines()
    return {name: digest(REPO/name) for name in sorted(set(names))
            if (name.endswith(('.rs', '.toml', '.recorded')) or name in ('Cargo.lock', 'xtask/size_allow.txt'))
            and not name.startswith(('openspec/', 'target/'))}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('out', type=Path)
    parser.add_argument('--profile', default='release', choices=['debug', 'release'])
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    binary = REPO/'target'/args.profile
    report = {'utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
              'source_hashes': source_identity(),
              'binaries': {name: digest(binary/name) for name in ('vectre.exe', 'vectre-mcp.exe')},
              'inputs': {str(p): {'sha256': digest(p), 'pdb_sha256': digest(p.with_suffix('.pdb'))}
                         for p, _ in SAMPLES},
              'native_sample_execution': False, 'owned_host': True, 'comparisons': [], 'failures': []}
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        port = s.getsockname()[1]
    os.environ['VECTRE_PROBE_URL'] = f'http://127.0.0.1:{port}/mcp'
    sys.path.insert(0, str(REPO/'tools/probes/gui-pipeline-20261008'))
    from common import Client, failed
    clients = []
    process = None
    try:
        with (args.out/'host.log').open('wb') as log:
            process = subprocess.Popen([str(binary/'vectre-mcp.exe'), '--listen',
                                        f'127.0.0.1:{port}', '--no-token'],
                                       stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                                       creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
            for _ in range(100):
                if process.poll() is not None:
                    raise RuntimeError(f'owned host exited: {process.returncode}')
                try:
                    client = Client()
                    clients.append(client)
                    break
                except Exception:
                    time.sleep(0.1)
            else:
                raise RuntimeError('owned host did not initialize')
            report['server_info'] = client.call('server_info')
            for path, addresses in SAMPLES:
                opened = client.call('open', {'path': str(path)})
                if failed(opened):
                    raise RuntimeError(opened)
                image = opened['data']['image']
                for address in addresses:
                    for tool in ['cfg', 'vir', 'ssa', 'frame', 'signature', 'high',
                                 'types', 'structure', 'decompile', 'xrefs']:
                        got = client.call(tool, {'image': image, 'addr': address})
                        cli = subprocess.run([str(binary/'vectre.exe'), tool, str(path), hex(address)],
                                             capture_output=True, timeout=240,
                                             creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
                        stdout = cli.stdout.decode('utf-8').replace('\r\n', '\n')
                        stderr = cli.stderr.decode('utf-8').replace('\r\n', '\n')
                        if failed(got) or cli.returncode:
                            raise RuntimeError({'tool': tool, 'mcp': got, 'cli_error': stderr})
                        receipt = {'image': image, 'addr': address, 'tool': tool,
                                   'equal': got['text'] == stdout,
                                   'structured_text_present': 'text' in got['data'],
                                   'structured_equal': got['data']['text'] == stdout
                                       if 'text' in got['data'] else None,
                                   'mcp_ms': got['elapsed_ms'], 'cli_bytes': len(cli.stdout),
                                   'done': got['data'].get('done'),
                                   'text_sha256': hashlib.sha256(stdout.encode()).hexdigest()}
                        stem = f'{path.stem}-{address:X}-{tool}'
                        (args.out/f'{stem}.json').write_text(json.dumps(got, ensure_ascii=False, indent=2), encoding='utf-8')
                        (args.out/f'{stem}.txt').write_text(stdout, encoding='utf-8')
                        report['comparisons'].append(receipt)
                        if (not receipt['equal'] or receipt['structured_equal'] is False
                            or (tool in ('vir', 'ssa', 'structure', 'decompile')
                                and not receipt['structured_text_present'])):
                            report['failures'].append(receipt)
                        repeated = client.call(tool, {'image': image, 'addr': address})
                        receipt['repeated_equal'] = (not failed(repeated)
                            and repeated['data'] == got['data'] and repeated['text'] == got['text'])
                        if not receipt['repeated_equal']:
                            report['failures'].append({'repeat_drift': receipt})
                        print(stem, receipt['equal'], receipt['done'], flush=True)
                closed = client.call('close', {'image': image})
                if failed(closed):
                    raise RuntimeError(closed)
            assert report['source_hashes'] == source_identity(), 'source changed during parity run'
            report['final_binaries'] = {name: digest(binary/name) for name in report['binaries']}
            assert report['binaries'] == report['final_binaries'], 'binary changed during parity run'
    except BaseException as error:
        report['failures'].append({'harness_error': repr(error)})
        raise
    finally:
        for client in clients:
            client.close()
        if process is not None and process.poll() is None:
            process.terminate()
            process.wait(timeout=20)
        report['owned_host_stopped'] = process is None or process.poll() is not None
        (args.out/'parity-results.json').write_text(json.dumps(report, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
    if report['failures']:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
