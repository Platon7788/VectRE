"""Full emitted-C screen. Name-only normalization retained as a separate profile.
Undeclared external calls tolerated ONLY for screening internal C control/data flow.
This is not an ABI or link witness, and no target DLL is loaded or executed.
"""
import collections
import re
import subprocess
import time
from common import ROOT, save
from review_common import rows, c_source


def compile_c(path, mode):
    cmd = ['clang', '-target', 'i686-pc-windows-msvc' if mode == 'x86' else 'x86_64-pc-windows-msvc',
           '-std=c11', '-ffreestanding', '-fsyntax-only', '-Wall', '-Wextra', '-Wuninitialized',
           '-Wno-implicit-function-declaration', '-Wno-int-conversion', '-Wno-unused-variable',
           '-Wno-unused-parameter', '-Wno-unused-but-set-variable', '-ferror-limit=0', str(path)]
    p = subprocess.run(cmd, capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=20)
    messages = [{'line':int(m[1]), 'column':int(m[2]), 'severity':m[3], 'message':m[4], 'option':m[5] or None}
                for m in re.finditer(r':(\d+):(\d+): (warning|error): (.*?)(?: \[(-W[^\]]+)\])?\n', p.stderr)]
    return {'returncode':p.returncode, 'messages':messages, 'stderr':p.stderr, 'command':cmd}


if __name__ == '__main__':
    started = time.monotonic()
    out = ROOT/'compiler'
    out.mkdir(exist_ok=True)
    all_rows = list(rows())
    invalid_names = sorted({row['name'] for row in all_rows if row['name'] and not re.fullmatch(r'[A-Za-z_]\w*', row['name'])}, key=len, reverse=True)
    counts = {mode: collections.Counter() for mode in ('x86','x64')}
    result_rows = []
    for index, row in enumerate(all_rows):
        name = f"{row['mode']}-{row['addr']:X}"
        source = c_source(row)
        path = out/(name+'.raw.c')
        path.write_text(source, encoding='utf-8')
        raw = compile_c(path, row['mode'])
        normalized = source
        changes = []
        for old in invalid_names:
            if old in normalized:
                new = 'probe_symbol_' + __import__('hashlib').sha256(old.encode()).hexdigest()[:16]
                normalized = normalized.replace(old,new)
                changes.append({'from':old, 'to':new})
        profile = raw
        if changes:
            path = out/(name+'.names.c')
            path.write_text(normalized, encoding='utf-8')
            profile = compile_c(path,row['mode'])
        done = row['results']['decompile']['data']['done']
        summary = {'mode':row['mode'], 'addr':row['addr'], 'name':row['name'], 'done':done,
                   'raw':raw, 'name_normalized':profile, 'changes':changes}
        result_rows.append(summary)
        count = counts[row['mode']]
        for label, receipt in [('raw',raw),('name_normalized',profile)]:
            status = 'done' if done else 'partial'
            count[f'{label}:{status}:total'] += 1
            count[f'{label}:{status}:compile_' + ('pass' if receipt['returncode']==0 else 'error')] += 1
            undef = [m for m in receipt['messages'] if m['option'] in ('-Wuninitialized','-Wsometimes-uninitialized')]
            count[f'{label}:{status}:uninitialized_scopes'] += bool(undef)
        if index % 100 == 0:
            print('COMPILER',index+1,len(all_rows), round(time.monotonic()-started,1), flush=True)
            save('compiler-progress.json', {'completed':index+1, 'counts':counts})
    save('compiler-review.json', {'elapsed_s':time.monotonic()-started, 'counts':counts, 'rows':result_rows,
        'profiles':'raw report wrapper removed; optional symbol identifier normalization only; missing external call declarations permitted for flow screen, not standalone/link acceptance.'})
    print('COMPILER COMPLETE', dict(counts['x86']), dict(counts['x64']), flush=True)
