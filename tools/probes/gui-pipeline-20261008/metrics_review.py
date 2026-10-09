import collections
import re
from common import ROOT,load,save
from review_common import rows,c_source

out={}
for mode in ('x86','x64'):
    saved=[r for r in rows() if r['mode']==mode]
    details=[]
    for r in saved:
        source=c_source(r)
        details.append({'addr':r['addr'],'name':r['name'],'done':r['results']['decompile']['data']['done'],
                        'source_bytes':len(source.encode()),'source_lines':len(source.splitlines()),
                        'locals':len(re.findall(r'^    (?:u?int\d+_t|float|double) \w+(?: = [^;]+)?;',source,re.M)),
                        'gotos':len(re.findall(r'\bgoto ',source)),'self_assignments':len(re.findall(r'\b(\w+) = \1;',source)),
                        'max_repeat':collections.Counter(line.strip() for line in source.splitlines() if line.strip() and line.strip() not in ('{','}','} else {')).most_common(1)})
    compiler=[r for r in load('compiler-review.json')['rows'] if r['mode']==mode]
    complete_errors=[{'addr':r['addr'],'name':r['name'],'errors':[m for m in r['raw']['messages'] if m['severity']=='error']} for r in compiler if r['done'] and r['raw']['returncode']]
    frame_undefined=[{'addr':r['addr'],'name':r['name'],'done':r['done']} for r in compiler if any(m['message']=="use of undeclared identifier 's0'" for m in r['raw']['messages'])]
    confirmed_count=[{'addr':r['addr'],'name':r['name'],'reported':r['results']['signature']['data']['confirmed'],
                      'actual_confirmed':sum(p['confidence']=='confirmed' for p in r['results']['signature']['data']['params'])}
                     for r in saved if r['results']['signature']['data']['confirmed'] != sum(p['confidence']=='confirmed' for p in r['results']['signature']['data']['params'])]
    out[mode]={'largest':sorted(details,key=lambda r:r['source_bytes'],reverse=True)[:15],
               'functions_with_gotos':sum(r['gotos']>0 for r in details),'goto_statements':sum(r['gotos'] for r in details),
               'source_locals':sum(r['locals'] for r in details),'source_self_assignments':sum(r['self_assignments'] for r in details),
               'complete_compile_errors':complete_errors,'undeclared_s0':frame_undefined,'confirmed_count_discrepancies':confirmed_count}
    graph=load(f'{mode}/graph-review.json')
    print('GRAPH KEYS',mode,graph.keys())
    print('METRICS',mode,{k:len(v) if isinstance(v,list) else v for k,v in out[mode].items()})
    print('LARGEST',mode,out[mode]['largest'][0])
    sem=load(f'{mode}/semantic-review.json')
    print('SEMANTIC TOTAL',mode,sum(r['stats']['cases'] for r in sem['helpers']))
save('quality-metrics.json',out)
