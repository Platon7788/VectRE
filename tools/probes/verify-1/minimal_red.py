"""VERIFY-1: smallest done=true function per undefined-read class (RED for CS-0).

  python minimal_red.py <population dir> <stem> <32|64> [per-class count]

Reuses `classify.py` (its cached `vectre high` origins under <stem>/c) and
prints, per class/detail, the shortest printed C files whose function is
`done=true` and still reads an undefined local, with the reading line.
"""
import collections
import gzip
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from classify import UNINIT, classify, flow_compile  # noqa: E402


def origins_cached(folder, addr):
    path = folder / 'c' / f'{addr:X}.high.txt'
    if not path.is_file():
        return {}
    out = path.read_text(encoding='utf-8')
    return {m[1]: (m[2], m[3] if m[2] == 'live' else '')
            for m in re.finditer(r'^\s+(v\d+) (live|scratch|none|param|frame)\s*(\S*)', out, re.M)}


def main():
    root, stem, bits = Path(sys.argv[1]), sys.argv[2], int(sys.argv[3])
    keep = int(sys.argv[4]) if len(sys.argv) > 4 else 2
    folder = root / stem
    found = collections.defaultdict(list)
    with gzip.open(folder / 'rows.jsonl.gz', 'rt', encoding='utf-8') as stream:
        rows = [json.loads(line) for line in stream]
    for row in rows:
        if not row.get('done') or not row.get('has_c'):
            continue
        cpath = folder / 'c' / f'{row["addr"]:X}.c'
        slots = {re.search(r"'([^']+)'", m['message'])[1] for m in row['compile']['messages']
                 if m['severity'] == 'error' and re.search(r"undeclared identifier 's(_m)?\d+'", m['message'])}
        lines, msgs, _ = flow_compile(cpath, bits, slots)
        origin = origins_cached(folder, row['addr'])
        seen = set()
        for m in msgs:
            var = re.search(r"variable '([^']+)'", m['message'])
            if m['option'] not in UNINIT or not var or var[1] in seen:
                continue
            seen.add(var[1])
            index = m['line'] - 1
            defined = any(re.match(rf'\s*{var[1]} = ', l) for l in lines)
            cls, detail = classify(var[1], index, lines, origin.get(var[1]), defined)
            found[f'{cls}:{detail}'].append((len(lines), row['addr'], row.get('name'), var[1],
                                             lines[index].strip()[:140]))
    for key in sorted(found):
        for size, addr, name, var, line in sorted(found[key])[:keep]:
            print(f'{key:<45} {addr:#x} {name!s:<30} lines={size:<5} {var}: {line}')


if __name__ == '__main__':
    main()
