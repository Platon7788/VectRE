"""VERIFY-1: undeclared identifiers and undefined C reads in a population run.

  VERIFY1_BIN=<dir with vectre.exe> python classify.py <population dir> <stem> <image> <32|64>

Reads <dir>/<stem>/rows.jsonl.gz and the saved C files of `population.py`.

* raw profile (from population.py): Clang C11 errors, split by identifier
  class: frame slot `s<N>` / `s_m<N>` (C-06), undeclared callee `sub_*` (C-08),
  other.
* flow profile (here): the same C with `-Wno-implicit-function-declaration`
  and, only when the raw profile named undeclared frame slots, a file-scope
  `static` declaration of them. Clang skips its uninitialized analysis in a
  function that has errors, so without this context C-06/C-08 functions would
  hide their undefined reads. The injected context is a harness device, never
  evidence of a correct declaration.

Each (function, variable) that Clang reports as uninitialized is classified
from the C text plus the variable's register origin from `vectre high`:
  zero-idiom   the read is `v ^ v` / `v - v` of the same variable
  dead-sp      the variable's origin is SP/FP (`live esp|rsp|ebp|rbp`)
  incoming-phi the variable has a definition elsewhere in the printed C
               (an undefined incoming edge of a join / loop header)
  call-clobber origin is a caller-saved register and a call is printed
               before the read (call result / clobbered register)
  copy         the read is a pure copy `x = v;` / `x = (T)(v);`
  other        anything else (detail: frame slot read before store, entry
               machine input, expression); every class keeps a detail split
Also records whether VectRE's own OutOfSsa diagnostics name the variable.
"""
from pathlib import Path
import collections
import gzip
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from population import NO_WINDOW, MESSAGE  # noqa: E402

SP_FP = {'esp', 'rsp', 'ebp', 'rbp', 'sp', 'bp'}
CALLER_SAVED = {'eax', 'ecx', 'edx', 'rax', 'rcx', 'rdx', 'r8', 'r9', 'r10', 'r11'} | {f'xmm{i}' for i in range(16)}
UNINIT = ('-Wuninitialized', '-Wsometimes-uninitialized', '-Wconditional-uninitialized')
CALL = re.compile(r'\b(sub_[0-9A-F]+|__vect_\w+)\s*\(|\(\(\w[\w\s*]*\(\*\)\(\)\)')


def flow_compile(path, bits, slots):
    text = path.read_text(encoding='utf-8')
    if slots:
        decl = ''.join(f'static uint64_t {s};\n' for s in sorted(slots))
        text = text.replace('#include <stdint.h>\n', '#include <stdint.h>\n' + decl, 1)
    flow = path.with_suffix('.flow.c')
    flow.write_text(text, encoding='utf-8')
    cmd = ['clang', '-target', 'i686-pc-windows-msvc' if bits == 32 else 'x86_64-pc-windows-msvc',
           '-std=c11', '-ffreestanding', '-fsyntax-only', '-Wall', '-Wuninitialized',
           '-Wsometimes-uninitialized', '-Wno-int-conversion', '-Wno-implicit-function-declaration',
           '-ferror-limit=0', str(flow)]
    p = subprocess.run(cmd, capture_output=True, text=True, encoding='utf-8', errors='replace',
                       timeout=120, creationflags=NO_WINDOW)
    msgs = [{'line': int(m[1]), 'severity': m[3], 'message': m[4], 'option': m[5] or None}
            for m in MESSAGE.finditer(p.stderr)]
    return text.splitlines(), msgs, len(decl.splitlines()) if slots else 0


def origins(binary, image, addr, cache):
    cached = cache / f'{addr:X}.high.txt'
    if cached.is_file():
        out = cached.read_text(encoding='utf-8')
    else:
        out = subprocess.run([str(binary / 'vectre.exe'), 'high', str(image), hex(addr)], capture_output=True,
                             timeout=600, creationflags=NO_WINDOW).stdout.decode('utf-8', 'replace')
        cached.write_text(out, encoding='utf-8')
    found = {}
    for m in re.finditer(r'^\s+(v\d+) (live|scratch|none|param|frame)\s*(\S*)', out, re.M):
        found[m[1]] = (m[2], m[3] if m[2] == 'live' else '')
    return found


def classify(var, index, lines, origin, defined_elsewhere):
    line = lines[index] if 0 <= index < len(lines) else ""
    stripped = line.strip()
    if re.search(rf'\b{var}\)?\s*\)?\s*[\^-]\s*\(?\s*(\(\w+\)\s*)?\(?{var}\b', stripped):
        return 'zero-idiom', ''
    kind, reg = origin or ('?', '')
    is_copy = re.fullmatch(rf'\w+ = (\(\w+\)\()*{var}\)*;', stripped) is not None
    if reg in SP_FP:
        # An SP/FP value read as an argument is a lost local address (LEA),
        # not a dead stack-pointer restore.
        return 'dead-sp', 'sp-in-call-argument' if CALL.search(stripped) else (
            'sp-copy' if is_copy else 'sp-arithmetic')
    if defined_elsewhere:
        return 'incoming-phi', reg
    # Calls printed in the function body before the read (the helper
    # definitions above the function do not count).
    body = max((i for i in range(index) if re.match(r'^\w.*\)\s*\{\s*$', lines[i])), default=0)
    called_before = any(CALL.search(l) for l in lines[body + 1:index])
    if reg in CALLER_SAVED and called_before:
        return 'call-clobber', 'copy' if is_copy else 'use'
    if is_copy:
        return 'copy', 'callee-saved-entry' if reg in {'ebx', 'esi', 'edi', 'rbx', 'rsi', 'rdi', 'r12', 'r13', 'r14', 'r15'} \
            else f'entry:{reg or kind}'
    if kind == '?' and re.fullmatch(r's(_m)?\d+', var):
        return 'other', 'frame-slot-read-before-store'
    if kind == 'scratch' and re.search(rf'\b{var} \+ \(uint\d+_t\)\d+', stripped):
        # x64: a lowered SP copy plus a constant — a local's address by
        # pattern (the audit's `v3 + 24`), not proven to be SP.
        return 'other', 'scratch-base-plus-constant'
    if reg in CALLER_SAVED and CALL.search(stripped):
        # A register argument the callee's signature asks for and the caller
        # never set (ABI hypothesis input).
        return 'other', 'register-argument-never-set'
    return 'other', 'entry-input' if not called_before else 'expression'


def main():
    root, stem, image, bits = Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3]), int(sys.argv[4])
    binary = Path(os.environ['VERIFY1_BIN'])
    folder = root / stem
    raw_classes = collections.Counter()
    raw_functions = collections.Counter()
    counts = collections.Counter()
    by_class = collections.Counter()
    by_class_done = collections.Counter()
    sub = collections.Counter()
    diagnosed = collections.Counter()
    examples = collections.defaultdict(list)
    functions_with = {'done': set(), 'partial': set()}
    s_funcs = []
    with gzip.open(folder / 'rows.jsonl.gz', 'rt', encoding='utf-8') as stream:
        rows = [json.loads(line) for line in stream]
    for row in rows:
        status = 'done' if row.get('done') else 'partial'
        counts[f'functions:{status}'] += 1
        if not row.get('has_c'):
            counts[f'no_c:{status}'] += 1
            continue
        raw = row['compile']
        kinds = set()
        slots = set()
        for m in raw['messages']:
            if m['severity'] != 'error':
                continue
            ident = re.search(r"undeclared (?:identifier|function) '([^']+)'", m['message'])
            if not ident:
                kinds.add('other-error')
                continue
            name = ident[1]
            if re.fullmatch(r's(_m)?\d+', name):
                kinds.add('frame-slot')
                slots.add(name)
            elif name.startswith('sub_'):
                kinds.add('callee')
            else:
                kinds.add('other-identifier:' + name)
        for k in kinds:
            raw_functions[f'{k}:{status}'] += 1
        counts[f'raw_compile_{"pass" if raw["returncode"] == 0 else "fail"}:{status}'] += 1
        if slots:
            s_funcs.append({'addr': row['addr'], 'name': row.get('name'), 'done': row.get('done'),
                            'slots': sorted(slots)})
        cpath = folder / 'c' / f'{row["addr"]:X}.c'
        lines, msgs, shift = flow_compile(cpath, bits, slots)
        if any(m['severity'] == 'error' for m in msgs):
            counts[f'flow_errors:{status}'] += 1
        warned = {}
        for m in msgs:
            if m['option'] in UNINIT:
                var = re.search(r"variable '([^']+)'", m['message'])
                if var and var[1] not in warned:
                    warned[var[1]] = m['line'] - 1
        if not warned:
            continue
        functions_with[status].add(row['addr'])
        origin = origins(binary, image, row['addr'], folder / 'c')
        diag_text = json.dumps(row.get('diagnostics') or [], ensure_ascii=False)
        for var, index in warned.items():
            line = lines[index] if 0 <= index < len(lines) else ''
            defined = any(re.match(rf'\s*{var} = ', l) for l in lines) or \
                any(re.match(rf'\s*uint\d+_t {var} = ', l) for l in lines)
            cls, detail = classify(var, index, lines, origin.get(var), defined)
            by_class[cls] += 1
            by_class_done[f'{cls}:{status}'] += 1
            sub[f'{cls}:{detail}:{status}'] += 1
            named = re.search(rf'\b{var}\b', diag_text) is not None
            diagnosed[f'{"named_in_diagnostics" if named else "undiagnosed"}:{status}'] += 1
            if len(examples[f'{cls}:{status}']) < 5:
                examples[f'{cls}:{status}'].append({'addr': f'{row["addr"]:#x}', 'done': row.get('done'), 'var': var,
                                      'origin': origin.get(var), 'line': line.strip()[:160]})
    report = {'image': str(image), 'counts': counts, 'raw_error_functions': raw_functions,
              'frame_slot_functions': s_funcs,
              'functions_with_undefined_reads': {k: len(v) for k, v in functions_with.items()},
              'pairs_by_class': by_class, 'pairs_by_class_and_status': by_class_done,
              'detail_split': sub, 'diagnosed': diagnosed, 'examples': examples}
    (folder / 'classify.json').write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print(json.dumps({k: v for k, v in report.items() if k not in ('examples', 'frame_slot_functions')},
                     ensure_ascii=False, indent=1))
    print('frame-slot functions:', [(f['addr'] and hex(f['addr']), f['name'], f['done']) for f in s_funcs])


if __name__ == '__main__':
    main()
