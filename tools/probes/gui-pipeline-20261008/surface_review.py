"""Raw PE section/import/export/string facts; no VectRE parser used as oracle."""
import collections
import re
import pefile
from common import SAMPLES, client, close_clients, load, save


def inspect(mode, path):
    pe = pefile.PE(str(path))
    base = pe.OPTIONAL_HEADER.ImageBase
    surface = load(f'{mode}/surface.json')
    functions = load(f'{mode}/functions.json')['items']
    pdb = load(f'{mode}/pdb-truth.json')
    strings = client().pages('strings', path.name, min_len=4)
    save(f'{mode}/strings-min4.json', strings)
    imports = {(d.dll.decode().lower(), s.name.decode() if s.name else None, s.ordinal, s.address)
               for d in getattr(pe, 'DIRECTORY_ENTRY_IMPORT', []) for s in d.imports}
    actual_imports = {(s['dll'].lower(), s['name'], s['ordinal'], s['iat_addr'])
                      for s in surface['imports']['data']['imports']}
    exports = {(base+s.address, s.ordinal, s.name.decode() if s.name else f'ord_{s.ordinal}')
               for s in getattr(getattr(pe, 'DIRECTORY_ENTRY_EXPORT', None), 'symbols', []) if not s.forwarder}
    actual_exports = {(s['addr'], s['ordinal'], s['name']) for s in surface['exports']['data']['exports']}
    def string_check(minimum, given):
        actual, expected_ascii, expected_utf, byte_errors, duplicates = set(), set(), set(), [], []
        unicode_count = 0
        for row in given:
            key = (row['addr'], row['kind'], row['text'])
            if key in actual:
                duplicates.append(key)
            actual.add(key)
            raw = row['text'].encode('ascii' if row['kind'] == 'ascii' else 'utf-16le')
            if pe.get_data(row['addr']-base, len(raw)) != raw:
                byte_errors.append(row)
            if row['kind'] == 'utf16' and any(ord(c) < 32 or ord(c) > 126 for c in row['text']):
                unicode_count += 1
        for section in pe.sections:
            raw, start = section.get_data(), base + section.VirtualAddress
            for m in re.finditer(rb'[\x20-\x7e]{'+str(minimum).encode()+rb',}', raw):
                expected_ascii.add((start+m.start(), 'ascii', m.group().decode('ascii')))
            for m in re.finditer(rb'(?:[\x20-\x7e]\x00){'+str(minimum).encode()+rb',}', raw):
                expected_utf.add((start+m.start(), 'utf16', m.group().decode('utf-16le')))
        aa = {x for x in actual if x[1] == 'ascii'}
        au = {x for x in actual if x[1] == 'utf16' and all(32 <= ord(c) <= 126 for c in x[2])}
        return {'count': len(given), 'byte_errors': byte_errors, 'duplicates': duplicates,
                'ascii_missing': sorted(expected_ascii-aa), 'ascii_extra': sorted(aa-expected_ascii),
                'utf_ascii_missing': sorted(expected_utf-au), 'utf_ascii_extra': sorted(au-expected_utf),
                'unicode_completeness_unproved': unicode_count,
                'negative_byte_control': bool(given) and pe.get_data(given[0]['addr']-base, 1) != b'\x00'}
    known = collections.defaultdict(set)
    for row in pdb['procedures'] + pdb['publics']:
        if row['executable']:
            known[row['addr']].add(row['name'])
    names_missing = [{'addr': row['addr'], 'name': row['name'], 'pdb_names': sorted(known[row['addr']])}
                     for row in functions if row['addr'] in known and row['name'].startswith('sub_')]
    pdata = {base + entry.struct.BeginAddress for entry in getattr(pe, 'DIRECTORY_ENTRY_EXCEPTION', [])}
    indexed = {row['addr'] for row in functions}
    summary = {'entry_matches': surface['entry']['data']['addr'] == base + pe.OPTIONAL_HEADER.AddressOfEntryPoint,
        'imports_count': len(imports), 'imports_missing': sorted(imports-actual_imports),
        'imports_extra': sorted(actual_imports-imports), 'exports_count': len(exports),
        'exports_missing': sorted(exports-actual_exports), 'exports_extra': sorted(actual_exports-exports),
        'pdb_nameless': names_missing, 'function_duplicates': len(functions)-len(indexed),
        'pdata_count': len(pdata), 'pdata_missing': sorted(pdata-indexed),
        'strings_min4': string_check(4, strings['items']),
        'strings_min5': string_check(5, load(f'{mode}/strings.json')['items']),
        'limitation': 'Raw printable-ASCII completeness and all returned string bytes checked; Unicode completeness not proved.'}
    save(f'{mode}/surface-review.json', summary)
    print('SURFACE', mode, {k: len(v) if isinstance(v, list) else v for k,v in summary.items() if not k.startswith('strings')}, flush=True)
    for n in ('strings_min4','strings_min5'):
        print(n, {k:len(v) if isinstance(v,list) else v for k,v in summary[n].items()}, flush=True)


if __name__ == '__main__':
    try:
        for mode, path in SAMPLES.items():
            inspect(mode, path)
    finally:
        close_clients()
