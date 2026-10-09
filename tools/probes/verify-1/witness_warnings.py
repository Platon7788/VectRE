"""VERIFY-1 item 5: compiler warnings of a `c-quality-20261008/witness.py` run.

  python witness_warnings.py <witness root> [<earlier witness-results.json>]

Counts compiler invocations with any warning and with an uninitialized-read
warning, per tag (compiled/<tag>/O<n>), and names the variables. With an
earlier results file prints the same table for it, for the before/after.
"""
import collections
import json
import re
import sys
from pathlib import Path

UNINIT = ('-Wuninitialized', '-Wsometimes-uninitialized', '-Wconditional-uninitialized')


def table(path):
    data = json.loads(Path(path).read_text(encoding='utf-8'))
    rows = []
    for receipt in data['compilers']:
        source = next((a for a in receipt['command'] if a.endswith('.c')), None)
        if source is None:
            continue
        options = collections.Counter(re.findall(r'\[(-W[^\]]+)\]', receipt['stderr']))
        if not options:
            continue
        tag = '/'.join(Path(source).parts[-3:-1])
        variables = sorted(set(re.findall(r"variable '([^']+)' is (?:uninitialized|used uninitialized)",
                                          receipt['stderr'])))
        rows.append((tag, dict(options), variables))
    return data, rows


def main():
    for path in sys.argv[1:]:
        path = Path(path)
        if path.is_dir():
            path = path / 'witness-results.json'
        data, rows = table(path)
        uninit = [r for r in rows if any(o in UNINIT for o in r[1])]
        print(f'== {path}: checks {data["checks"]}, failures {len(data["failures"])}, '
              f'compiler commands {len(data["compilers"])}, with warnings {len(rows)}, '
              f'with uninitialized reads {len(uninit)}')
        for tag, options, variables in rows:
            print(f'  {tag:<40} {options} {variables}')


if __name__ == '__main__':
    main()
