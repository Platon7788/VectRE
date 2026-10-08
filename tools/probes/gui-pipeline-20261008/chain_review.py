"""Localize compiler/semantic failures across saved stages and PDB ABI facts."""
import collections
import re
from common import ROOT,load,save
from review_common import rows

given=list(rows())
selected=[r for r in given if r['addr'] in (0x10001055,0x1000a890,0x18000a670,0x180009fc0,0x180022bf0,0x10008650,0x10002770)]
out=ROOT/'chain';out.mkdir(exist_ok=True)
for row in selected:
    for stage,receipt in row['results'].items():
        (out/f"{row['mode']}-{row['addr']:X}-{stage}.txt").write_text(receipt.get('data',{}).get('text',receipt.get('text','')),encoding='utf-8')
abi_rows=[]
for mode in ('x86','x64'):
    pdb=load(f'{mode}/pdb-truth.json')
    by_addr={r['addr']:r for r in given if r['mode']==mode}
    for p in pdb['procedures']:
        if not p['executable'] or p['addr'] not in by_addr:continue
        type_node=pdb['types'].get(p.get('type'))
        if not type_node or type_node['tag']!='LF_PROCEDURE':continue
        text='\n'.join(type_node['lines'])
        result=re.search(r'return type = (0x[0-9a-fA-F]+) \((.*?)\)',text)
        args=re.search(r'# args = (\d+)',text)
        if not result or not args:continue
        sig=by_addr[p['addr']]['results']['signature']['data']
        primitive={'0x0003':('void',0),'0x0030':('bool',1),'0x0021':('unsigned short',2),'0x0075':('unsigned',4),'0x0074':('int',4),'0x0012':('long',4),'0x0022':('unsigned long',4),'0x0077':('unsigned __int64',8),'0x0076':('__int64',8)}
        expected=primitive.get(result[1].lower())
        entry={'mode':mode,'addr':p['addr'],'name':p['name'],'pdb_args':int(args[1]),'pdb_return':result[2],
               'signature_params':len(sig['params']),'signature_confirmed_params':sum(x['confidence']=='confirmed' for x in sig['params']),
               'signature_confidence':sig['confidence'],'convention':sig['convention'],'ret':sig['ret'],'done':sig['done']}
        if expected:
            ret=sig['ret']
            entry['return_mismatch']= (ret is not None) if expected[1]==0 else ret is None or ret['size']!=expected[1]
            entry['expected_return_bytes']=expected[1]
        entry['param_count_mismatch']=len(sig['params'])!=int(args[1])
        abi_rows.append(entry)
    print('ABI',mode,'procedures',sum(r['mode']==mode for r in abi_rows),'count mismatches',sum(r['mode']==mode and r['param_count_mismatch'] for r in abi_rows),
          'return mismatches',sum(r['mode']==mode and r.get('return_mismatch',False) for r in abi_rows))
save('abi-pdb-review.json',{'rows':abi_rows,'limits':'Direct LF_PROCEDURE/compiler evidence only. Hypothesis alternatives are coverage gaps; not every mismatch is independently proved wrong. PDB ABI types are not automatically whole interprocedural truth.'})
for mode in ('x86','x64'):
    pdb=load(f'{mode}/pdb-truth.json')
    print('HDE SOURCE',mode,[(r['path'],r['state']) for r in pdb['source_files'] if 'hde' in r['path'].lower()])
    for i,node in pdb['types'].items():
        if node['tag']=='LF_UNION' and any('unnamed-tag' in line for line in node['lines']):print('PDB UNION',mode,i,node['lines'][:4])
description=load('tools-list.json')['tools'][0]['description']
print('UTF8',{'cyrillic':sum('\u0400'<=c<='\u04ff' for c in description),'replacement':description.count('\ufffd')})
