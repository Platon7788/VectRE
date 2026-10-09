"""Fresh complete x86 caller/callee closure; compare AL boolean, not upper EAX."""
import re
import pefile
from common import SAMPLES,load,save
from review_common import rows,c_source
from semantic_review import compile_helpers,machine,run,bind,DATA

mode='x86'
all_rows={r['addr']:r for r in rows() if r['mode']==mode}
root=next(r for r in all_rows.values() if r['name']=='load::ends_with_bin_wide')
given,seen,todo=[],set(),[root['addr']]
while todo:
    addr=todo.pop()
    if addr in seen:continue
    seen.add(addr)
    row=all_rows[addr];given.append(row)
    calls={int(m,16) for m in re.findall(r'\bsub_([A-F0-9]+)\(',c_source(row))}
    todo += sorted(calls-seen)
print('INTERPROC CLOSURE',[(hex(r['addr']),r['name'],r['results']['decompile']['data']['done']) for r in given],flush=True)
original=machine(pefile.PE(str(SAMPLES[mode])),mode)
compiled={opt:compile_helpers(mode,given,opt,'interproc') for opt in (0,2)}
machines={opt:machine(pe,mode) for opt,(pe,_) in compiled.items()}
cases=[None,'','.bin','.BIN','a.BiN','a.txt','.bix','bin','x.bin.y','x'*100+'.bin','x'*100+'.txt']
results=[]
for s in cases:
    args=[0 if s is None else DATA]
    data=b'' if s is None else s.encode('utf-16le')+b'\0\0'
    expected=int(s is not None and s.lower().endswith('.bin'))
    a=run(original,mode,root['addr'],args,data)
    assert 'error' not in a and a['rax']&255==expected
    for opt,u in machines.items():
        b=run(u,mode,compiled[opt][1][f"sub_{root['addr']:X}"],bind(root,args),data)
        equal='error' not in b and b['rax']&255==expected and b['memory']==a['memory']
        results.append({'input':s,'opt':opt,'pass':equal,'expected_AL':expected,'original':a,'emitted':b})
save('interproc-review.json',{'mode':mode,'addr':root['addr'],'closure':[{'addr':r['addr'],'name':r['name']} for r in given],
    'cases':len(cases),'comparisons':len(results),'issues':sum(not r['pass'] for r in results),'results':results,
    'limits':'Finite suffix caller/callee closure only, AL plus memory; ECX/EDX extra signature inputs explicitly bound. Historical different image/emission results not rewritten.'})
print('INTERPROC',len(results),'issues',sum(not r['pass'] for r in results),flush=True)
