"""Remaining exact name surfaces, real semantic falsifier and source identity."""
import importlib.metadata
import pefile
from common import ROOT,REPO,SAMPLES,client,close_clients,digest,load,save
from semantic_review import machine,run

receipts=[]
try:
    c=client()
    for mode,path in SAMPLES.items():
        surface=load(f'{mode}/surface.json')
        for row in surface['imports']['data']['imports']:
            name=row['name'] if row['name'] is not None else 'Ord'+str(row['ordinal'])
            query=row['dll']+'!'+name
            reply=c.call('search',{'image':path.name,'mode':'name','query':query,'whole':True,'case_sensitive':True,'limit':10000})
            receipts.append({'mode':mode,'label':'import full name','query':query,'pass':row['iat_addr'] in {x['addr'] for x in reply['data']['items']},'reply':reply})
        for row in surface['exports']['data']['exports']:
            reply=c.call('search',{'image':path.name,'mode':'name','query':row['name'],'whole':True,'case_sensitive':True,'limit':10000})
            receipts.append({'mode':mode,'label':'export name','query':row['name'],'pass':row['addr'] in {x['addr'] for x in reply['data']['items']},'reply':reply})
        pe=pefile.PE(str(path));alignment=pe.OPTIONAL_HEADER.SectionAlignment
        expected=[{'name':s.Name.rstrip(b'\0').decode(),'start':pe.OPTIONAL_HEADER.ImageBase+s.VirtualAddress,
                   'end':pe.OPTIONAL_HEADER.ImageBase+s.VirtualAddress+((max(s.Misc_VirtualSize,s.SizeOfRawData)+alignment-1)//alignment)*alignment,
                   'executable':bool(s.Characteristics&0x20000000)} for s in pe.sections]
        receipts.append({'mode':mode,'label':'raw PE sections geometry','pass':expected==surface['sections']['data']['sections'],'expected':expected})
        selected=next(row for row in load('selected-witnesses.json') if row['mode']==mode and row['name']=='load::wchar_lower')
        original=run(machine(pe,mode),mode,selected['addr'],[65])
        receipts.append({'mode':mode,'label':'semantic changed-reference falsifier','original':original,
                         'pass':'error' not in original and original['rax']&0xffff == 97 and original['rax']&0xffff != 65,'changed_reference':65})
    baseline=load('baseline.json')
    source_changed=[name for name,sha in baseline['source_hashes'].items() if digest(REPO/name)!=sha]
    binary_changed=[name for name,sha in baseline['release_hashes'].items() if digest(REPO/'target/release'/name)!=sha]
    inputs_changed=[mode for mode,path in SAMPLES.items() if digest(path)!=baseline['inputs'][mode]['sha256'] or digest(path.with_suffix('.pdb'))!=baseline['inputs'][mode]['pdb_sha256']]
    save('additional-review.json',{'receipts':receipts,'issues':[r for r in receipts if not r['pass']],
        'source_changed':source_changed,'binary_changed':binary_changed,'inputs_changed':inputs_changed,
        'python_packages':{name:importlib.metadata.version(name) for name in ('requests','pefile','capstone','unicorn')}})
    print('ADDITIONAL',len(receipts),'issues',sum(not r['pass'] for r in receipts),'source changes',source_changed,'binary changes',binary_changed,'input changes',inputs_changed)
finally:close_clients()
