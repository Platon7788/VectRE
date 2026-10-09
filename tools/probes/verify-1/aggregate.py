"""VERIFY-1: sum `classify.json` of every image under a population directory.

  python aggregate.py <population dir> [<filter substring>]
"""
import collections
import json
import sys
from pathlib import Path

KEYS = ('counts', 'raw_error_functions', 'functions_with_undefined_reads', 'pairs_by_class',
        'pairs_by_class_and_status', 'detail_split', 'diagnosed')


def main():
    root = Path(sys.argv[1])
    needle = sys.argv[2] if len(sys.argv) > 2 else ''
    total = {k: collections.Counter() for k in KEYS}
    images = 0
    for path in sorted(root.glob('*/classify.json')):
        if needle not in path.parent.name:
            continue
        images += 1
        data = json.loads(path.read_text(encoding='utf-8'))
        for k in KEYS:
            for name, value in (data.get(k) or {}).items():
                if k == 'raw_error_functions' and name.startswith('other-identifier:'):
                    name = 'other-identifier:' + name.rsplit(':', 1)[1]
                total[k][name] += value
    print(json.dumps({'images': images, **{k: dict(sorted(v.items())) for k, v in total.items()}},
                     ensure_ascii=False, indent=1))


if __name__ == '__main__':
    main()
