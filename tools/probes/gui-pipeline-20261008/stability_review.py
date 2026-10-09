"""Repeated reads and public xref adapters; no GUI navigation or mutation."""
import collections
import concurrent.futures
import hashlib
import json
import time
import pefile
from common import ROOT,SAMPLES,client,close_clients,failed,load,save
from review_common import rows
from search_review import byte_truth


def stable(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,ensure_ascii=False).encode()).hexdigest()


def adapters(row):
    c=client()
    args={'image':SAMPLES[row['mode']].name,'addr':row['addr']}
    receipts={name:c.call(name,args) for name in ('callers','callees')}
    return {'mode':row['mode'],'addr':row['addr'],'xrefs':row['results']['xrefs']['data'],'receipts':receipts}


if __name__=='__main__':
    old=ROOT/'stability-review.json'
    red=ROOT/'stability-code-scope-oracle-red.json'
    if old.exists() and not red.exists():red.write_bytes(old.read_bytes())
    started=time.monotonic()
    given=list(rows())
    try:
        c=client()
        context=c.call('gui_context')
        save('stability-context-before.json',context)
        save('perf-before.json',c.call('perf',{'limit':64}))
        print('ADAPTERS START',len(given),flush=True)
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            outputs=list(pool.map(adapters,given))
        save('xref-adapters.json',outputs)
        print('ADAPTERS COMPLETE',len(outputs),flush=True)
        repetitions,issues=[],[]
        for mode,path in SAMPLES.items():
            available=[r for r in given if r['mode']==mode]
            selected=sorted(available,key=lambda r:len(r['results']['decompile']['data']['text']),reverse=True)[:5]
            selected += [r for r in available if r['name'] in ('AppendStr','X_GetPeb','load::read16')]
            selected += available[::max(1,len(available)//12)]
            unique={r['addr']:r for r in selected}
            for r in unique.values():
                for stage in ('cfg','disasm','xrefs','ssa','high','structure','decompile','deobf','signature','frame','types'):
                    original=r['results'][stage]['data']
                    for repeat in range(3):
                        reply=c.call(stage,{'image':path.name,'addr':r['addr']})
                        ok=not failed(reply) and stable(reply['data'])==stable(original)
                        repetitions.append({'mode':mode,'addr':r['addr'],'stage':stage,'repeat':repeat,'pass':ok,
                            'sha256':stable(reply.get('data')),'elapsed_ms':reply['elapsed_ms']})
                        if not ok:issues.append(repetitions[-1])
            for name in ('functions','strings'):
                reply=c.pages(name,path.name)
                old=load(f'{mode}/{name}.json')
                ok=stable(reply['items'])==stable(old['items'])
                repetitions.append({'mode':mode,'tool':name,'pass':ok})
                if not ok:issues.append(repetitions[-1])
            # Byte endpoint boundaries and find_bytes pagination with independent mapped oracle.
            pe=pefile.PE(str(path))
            for pattern in ('90','E8 ?? ?? ?? ??'):
                answer={'items':[],'responses':[]}
                cursor=None
                seen=set()
                while True:
                    reply=c.call('find_bytes',{'image':path.name,'pattern':pattern,'limit':10000,**({'cursor':cursor} if cursor else {})})
                    answer['responses'].append(reply)
                    if failed(reply):break
                    answer['items'].extend(reply['data']['hits'])
                    cursor=reply['data'].get('next_cursor')
                    if not cursor:break
                    assert cursor not in seen
                    seen.add(cursor)
                save(f'{mode}/find-bytes-{pattern.split()[0]}.json',answer)
                addresses=[r if isinstance(r,int) else r['addr'] for r in answer['items']]
                ok=addresses==byte_truth(pe,pattern,exec_only=True)
                repetitions.append({'mode':mode,'tool':'find_bytes','pattern':pattern,'pass':ok})
                if not ok:issues.append(repetitions[-1])
            for label,args in [('length above maximum',{'addr':pe.OPTIONAL_HEADER.ImageBase,'len':4097})]:
                reply=c.call('bytes',{'image':path.name,**args})
                ok=failed(reply)
                repetitions.append({'mode':mode,'tool':'bytes','label':label,'pass':ok,'receipt':reply})
                if not ok:issues.append(repetitions[-1])
            # Missing bytes (including overflow) are holes, not request rejection.
            reply=c.call('bytes',{'image':path.name,'addr':2**64-1,'len':2})
            repetitions.append({'mode':mode,'tool':'bytes','label':'address overflow hole','receipt':reply})
            save(f'{mode}/heaps-on-pe.json',c.call('heaps',{'image':path.name}))
        final_context=c.call('gui_context')
        save('stability-context-after.json',final_context)
        save('perf-after.json',c.call('perf',{'limit':64}))
        save('changes-audit.json',c.call('changes',{'limit':1000}))
        save('server-after-stability.json',c.call('server_info'))
        save('stability-review.json',{'elapsed_s':time.monotonic()-started,'repetitions':repetitions,'issues':issues,
            'xref_adapter_requests':len(outputs)*2,'context_before':context['data'],'context_after':final_context['data'],
            'limits':'Warm same-process observations. User may navigate during full audit; context window here contains only read calls. No cold restart, native renderer or infinite/99.99% reliability claim.'})
        print('STABILITY',len(repetitions),'issues',len(issues),'seconds',round(time.monotonic()-started,1),flush=True)
    finally:close_clients()
