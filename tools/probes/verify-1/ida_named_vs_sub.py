"""VERIFY-1 item 4: does the folded name (MCP `functions`, PDB attached) already
carry the name IDA shows where the gate's listing printed `sub_X`?

  python ida_named_vs_sub.py <evidence.json> <functions.json>
"""
import json
import sys
from pathlib import Path


def main():
    evidence = json.loads(Path(sys.argv[1]).read_text(encoding='utf-8'))
    names = {row['addr']: row.get('name') for row in json.loads(Path(sys.argv[2]).read_text(encoding='utf-8'))}
    row = evidence['classes']['name: IDA named vs VectRE sub_']
    same = differ = missing = 0
    for ea, ida, ours, arrow in row['examples']:
        target = int(arrow.split('0x')[1], 16)
        folded = names.get(target)
        if folded is None:
            missing += 1
            verdict = 'not a function in the index'
        elif folded == ida:
            same += 1
            verdict = 'folded name == IDA'
        else:
            differ += 1
            verdict = f'folded name {folded!r}'
        print(f'{ea:#x} -> {target:#x}  IDA {ida!r}  gate {ours!r}  {verdict}')
    print(f'examples={len(row["examples"])} (class count {row["count"]}, ida_right {row["ida_right"]}): '
          f'folded==IDA {same}, folded differs {differ}, no function {missing}')


if __name__ == '__main__':
    main()
