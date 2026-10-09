import gzip
import json
from common import ROOT


def rows():
    for path in sorted((ROOT / 'stages').glob('chunk-*.jsonl.gz')):
        with gzip.open(path, 'rt', encoding='utf-8') as stream:
            for line in stream:
                yield json.loads(line)


def c_source(row):
    text = row['results']['decompile']['data']['text']
    start = text.find('#include <stdint.h>')
    if start < 0:
        raise ValueError('no C source header')
    return text[start:].split('\n  diagnostics:', 1)[0].rstrip() + '\n'
