"""Full emitted snippets, preserving raw failures and separate dependency context."""
from pathlib import Path
import argparse
import hashlib
import json
import re
import subprocess


def check(path, bits):
    command = ['clang', '-target', 'i686-pc-windows-msvc' if bits == 32 else
               'x86_64-pc-windows-msvc', '-std=c11', '-ffreestanding',
               '-Wno-int-conversion', '-Wall', '-Wuninitialized', '-fsyntax-only', str(path)]
    result = subprocess.run(command, capture_output=True, text=True, encoding='utf-8', errors='replace')
    return {'file': str(path), 'bits': bits, 'command': command,
            'source_sha256': hashlib.sha256(path.read_bytes()).hexdigest(),
            'returncode': result.returncode, 'stderr': result.stderr}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('root', type=Path)
    root = parser.parse_args().root
    rows = []
    for folder in sorted(root.glob('fresh-*')):
        path = folder/'current.c'
        if not path.is_file():
            continue
        bits = 32 if folder.name.endswith(('x86', '32')) else 64
        row = check(path, bits)
        rows.append(row)
        print(folder.name, row['returncode'], flush=True)
        if folder.name == 'fresh-hde-x64' and row['returncode']:
            errors = [line for line in row['stderr'].splitlines() if ': error:' in line]
            callees = sorted(set(re.findall(r"call to undeclared function '(sub_[A-F0-9]+)'",
                                           '\n'.join(errors))))
            if (callees == ['sub_180001636', 'sub_180023D00']
                and all('call to undeclared function' in line for line in errors)):
                # Unknown-prototype declarations test type/body syntax only.
                # They are not source/PDB ABI evidence or implementations.
                text = '#include <stdint.h>\n' + ''.join(
                    f'extern uint64_t {name}();\n' for name in callees)
                context = folder/'declaration-context-only.c'
                context.write_text(text + path.read_text(encoding='utf-8'), encoding='utf-8')
                separate = check(context, bits)
                separate.update(callees=callees, original_sha256=row['source_sha256'],
                                scope='Declaration-only unknown-prototype context; not ABI or algorithm proof.')
                (root/'full-hde-declaration-context.json').write_text(
                    json.dumps(separate, indent=2)+'\n', encoding='utf-8')
    (root/'full-real-c-syntax.json').write_text(json.dumps(rows, indent=2)+'\n', encoding='utf-8')
    # A context-only result never changes the raw failure into a PASS.
    if not rows or any(row['returncode'] for row in rows):
        raise SystemExit(1)


if __name__ == '__main__':
    main()
