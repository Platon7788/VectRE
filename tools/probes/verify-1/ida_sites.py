"""VERIFY-1 item 4: per-site name verdicts from `ida_names_gate` evidence.

  VECTRE_IDA_PARITY_EVIDENCE=<dir> cargo test -p vect-ui --lib ida_names_gate
  python ida_sites.py <dir> traps-x64-Od 140001D20,140001D75,140002308,140002A77

Prints, for each site, the class and verdict in the legacy (no PDB) and the
with-PDB populations, and lists every with-PDB `ida_right` example missing
from the legacy population (the newly reachable sites).
"""
import json
import sys
from pathlib import Path


def examples(path):
    out = {}
    for cls, row in json.loads(Path(path).read_text(encoding='utf-8'))['classes'].items():
        for ex in row['examples']:
            out.setdefault(ex[0], []).append((cls, ex[1:], row['ida_right'], row['ours_right']))
    return out


def main():
    folder, stem, sites = Path(sys.argv[1]), sys.argv[2], [int(s, 16) for s in sys.argv[3].split(',')]
    legacy = examples(folder / f'{stem}.json')
    pdb = examples(folder / f'{stem}-with-pdb.json')
    pop_legacy = json.loads((folder / f'{stem}-population.json').read_text())
    pop_pdb = json.loads((folder / f'{stem}-with-pdb-population.json').read_text())
    for ea in sites:
        print(f'{ea:#x}: legacy population={str(ea) in pop_legacy} pdb population={str(ea) in pop_pdb}')
        print('   legacy:', legacy.get(ea))
        print('   with-pdb:', pdb.get(ea))
    new = sorted(set(pdb) - set(legacy))
    print('with-pdb examples absent from legacy:', [(hex(ea), pdb[ea][0][0], pdb[ea][0][1]) for ea in new])


if __name__ == '__main__':
    main()
