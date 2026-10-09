"""Fresh GUI/CLI mirrors and bounded malformed PE reader controls.
Only run vectre.exe analyser. Never start sample DLL/EXE or GUI processes.
"""
import collections
import gzip
import re
import struct
import subprocess
import time
import pefile
from common import ROOT,REPO,SAMPLES,digest,load,save
from review_common import rows,c_source

CLI=REPO/'target/release/vectre.exe'


def invoke(args,stem,seconds=20):
    start=time.monotonic()
    try:
        p=subprocess.run([str(CLI),*map(str,args)],capture_output=True,timeout=seconds)
        stdout=p.stdout.decode('utf-8',errors='replace')
        stderr=p.stderr.decode('utf-8',errors='replace')
        code=p.returncode
        timed=False
    except subprocess.TimeoutExpired as e:
        stdout=(e.stdout or b'').decode('utf-8',errors='replace')
        stderr=(e.stderr or b'').decode('utf-8',errors='replace')
        code=None;timed=True
    out=ROOT/'cli';out.mkdir(exist_ok=True)
    with gzip.open(out/(stem+'.stdout.txt.gz'),'wt',encoding='utf-8') as stream:stream.write(stdout)
    (out/(stem+'.stderr.txt')).write_text(stderr,encoding='utf-8')
    return {'command':[str(CLI),*map(str,args)],'code':code,'timed_out':timed,
            'stdout':stdout,'stderr':stderr,'elapsed_ms':(time.monotonic()-start)*1000,
            'panic':any(s in stderr for s in ('panicked at','fatal runtime error','stack overflow'))}


def mirrors(given):
    results=[]
    for mode,path in SAMPLES.items():
        selected=[r for r in given if r['mode']==mode and (r['addr'] in (0x10001140,0x1800014b0) or r['name'] in ('AppendStr','X_GetPeb','hde64_disasm','load::read16'))]
        for r in selected:
            for stage in ('cfg','xrefs','ssa','signature','frame','high','types','structure','decompile','deobf'):
                reply=invoke([stage,path,hex(r['addr'])],f"mirror-{mode}-{r['addr']:X}-{stage}")
                expected=r['results'][stage]['text']
                # Plain C is anonymous in both channels; named CLI project mode is outside this slice.
                equal=reply['code']==0 and reply['stdout'].replace('\r\n','\n')==expected.replace('\r\n','\n')
                result={'mode':mode,'addr':r['addr'],'stage':stage,'pass':equal,**reply}
                results.append(result)
                if not equal:print('MIRROR DIFFERENCE',mode,hex(r['addr']),stage,reply['code'],flush=True)
        print('MIRROR COMPLETE',mode,len(results),flush=True)
    save('cli-mirror-review.json',{'binary_sha256':digest(CLI),'results':results,'issues':[r for r in results if not r['pass']]})


def mutants():
    given=[]
    out=ROOT/'malformed-pe';out.mkdir(exist_ok=True)
    for name,raw in [('empty',b''),('MZ-only',b'MZ'),('random',b'x'*512),('short-DOS',b'MZ'+b'\0'*62)]:
        path=out/(name+'.dll');path.write_bytes(raw);given.append((name,path))
    for mode,path in SAMPLES.items():
        raw=path.read_bytes();pe=pefile.PE(data=raw);nt=pe.DOS_HEADER.e_lfanew
        tests=[]
        def patch(label,offset,value,width=4):
            changed=bytearray(raw)
            changed[offset:offset+width]=value.to_bytes(width,'little')
            tests.append((label,bytes(changed)))
        patch('bad-PE-signature',nt,0x12345678)
        patch('bad-optional-magic',nt+24,0xffff,2)
        patch('max-section-count',nt+6,0xffff,2)
        patch('max-e_lfanew',0x3c,0xffffffff)
        patch('image-size-small',pe.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfImage'),0x1000)
        patch('max-image-base',pe.OPTIONAL_HEADER.get_field_absolute_offset('ImageBase'),(1<<(32 if mode=='x86' else 64))-1,4 if mode=='x86' else 8)
        sec=pe.sections[0]
        patch('max-section-VA',sec.get_field_absolute_offset('VirtualAddress'),0xfffffff0)
        patch('max-section-vsize',sec.get_field_absolute_offset('Misc_VirtualSize'),0xfffffff0)
        patch('max-section-raw-offset',sec.get_field_absolute_offset('PointerToRawData'),0xfffffff0)
        tests += [('truncated-headers',raw[:nt+25]),('truncated-first-code',raw[:sec.PointerToRawData+8])]
        for label,changed in tests:
            dest=out/(mode+'-'+label+'.dll');dest.write_bytes(changed);given.append((mode+'-'+label,dest))
    receipts=[]
    for label,path in given:
        reply=invoke(['functions',path],label,15)
        receipts.append({'label':label,'sample_sha256':digest(path),**reply})
        print('MALFORMED',label,'code',reply['code'],'timeout',reply['timed_out'],'panic',reply['panic'],'ms',round(reply['elapsed_ms']),flush=True)
    save('malformed-pe-review.json',{'results':receipts,'panics':[r['label'] for r in receipts if r['panic']],
        'timeouts':[r['label'] for r in receipts if r['timed_out']],
        'limits':'26 header/truncation controls, 15s per owned CLI subprocess bound; not fuzz exhaustiveness, GUI refusal or shipped hostile SLA. Accepted malformed variants require interpretation, not automatic defects.'})


if __name__=='__main__':
    mirrors(list(rows()))
    mutants()
