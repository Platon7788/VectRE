from common import load
report=load('stability-review.json')
print('STABILITY ISSUES',report['issues'])
for mode in ('x86','x64'):
    for pat in ('90','E8'):
        r=load(f'{mode}/find-bytes-{pat}.json')
        print('FIND',mode,pat,'hits',len(r['items']), 'pages',len(r['responses']),
              'totals',[x['data']['total'] for x in r['responses']], 'truncated',[x['data']['truncated'] for x in r['responses']])
for key in ('context_before','context_after'):
    print(key,{k:report[key].get(k) for k in ('version','view_version','current')})
errors=[]
for r in load('xref-adapters.json'):
    for tool,expected_key in [('callers','from'),('callees','to')]:
        data=r['receipts'][tool].get('data') or {}
        expected=[x['addr'] for x in r['xrefs'][expected_key]]
        if data.get('items')!=expected:
            errors.append({'mode':r['mode'],'addr':r['addr'],'tool':tool,'expected':expected,'actual':data})
print('XREF ADAPTERS',len(errors),errors[:2])
from common import save
save('xref-adapter-review.json',{'requests':len(load('xref-adapters.json'))*2,'issues':errors})
