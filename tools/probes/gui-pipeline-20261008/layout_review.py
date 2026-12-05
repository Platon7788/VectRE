"""Independent Clang sizeof/offset diagnostics of PDB/source and printed layout.
Identifier/declaration-order repairs isolate layout ONLY; not an accepted C fix.
"""
import os
import re
import subprocess
from pathlib import Path
from common import REPO,ROOT,load,save

out=ROOT/'layout';out.mkdir(exist_ok=True)
source=ROOT/'compiler/x64-180022BF0.raw.c'
text=source.read_text(encoding='utf-8')
defs=text.split('uint64_t sub_',1)[0]
main=re.search(r'struct hde64s \{(.*?)\n\};',defs,re.S)[1]
extras=re.findall(r'struct <unnamed-tag> \{(.*?)\n\};',defs,re.S)
assert len(extras)==2
disp,imm=extras
main=main.replace('struct <unnamed-tag> imm','struct printed_imm imm').replace('struct <unnamed-tag> disp','struct printed_disp disp')
variant='#include <stdint.h>\n#include <stddef.h>\n'+f'struct printed_imm {{{imm}\n}};\nstruct printed_disp {{{disp}\n}};\nstruct printed_hde64s {{{main}\n}};\n'
hde64_h=Path(os.environ.get('VECTRE_PROBE_HDE64_H', REPO/'target/private-inputs/hde64.h')).resolve().as_posix()
reference='#include <stddef.h>\n#include "'+hde64_h+'"\n'
receipts=[]
for name,code,ty in [('reference',reference,'hde64s'),('printed_names_order_only',variant,'struct printed_hde64s')]:
    code+=f'_Static_assert(sizeof({ty})==37,"PDB/source size 37");\n_Static_assert(offsetof({ty},imm)==21,"PDB/source imm at 21");\n_Static_assert(offsetof({ty},disp)==29,"PDB/source disp at 29");\n_Static_assert(offsetof({ty},flags)==33,"PDB/source flags at 33");\n'
    path=out/(name+'.c');path.write_text(code,encoding='utf-8')
    cmd=['clang','-target','x86_64-pc-windows-msvc','-std=c11','-fsyntax-only','-Xclang','-fdump-record-layouts',str(path)]
    p=subprocess.run(cmd,capture_output=True,text=True,encoding='utf-8',errors='replace')
    receipts.append({'label':name,'command':cmd,'code':p.returncode,'stdout':p.stdout,'stderr':p.stderr})
    print('LAYOUT',name,p.returncode,p.stderr[-1800:],flush=True)
source_record=next(r for r in load('x64/pdb-truth.json')['source_files'] if r['path'].lower().endswith('hde64.h'))
save('layout-review.json',{'receipts':receipts,'normalizations':['separate anonymous tag identifiers','dependency declaration order'],
    'expressions_not_changed':True,'source_record':source_record,
    'limits':'Layout witness only. Raw emitted C itself fails parsing earlier. No reinterpretation of anonymous unions or added packing performed in diagnostic variant.'})
