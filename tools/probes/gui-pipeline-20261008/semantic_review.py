"""Independent source/original/emitted-C helper witnesses in Unicorn x86/x64.
Only our generated C is compiled. Neither original nor emitted DLL is loaded natively.
Emitted inputs bound through advertised signature locations; not guessed positional ABI.
"""
import collections
import random
import re
import subprocess
import time
import pefile
import unicorn
from unicorn.x86_const import *
from common import ROOT,SAMPLES,load,save,digest
from review_common import c_source

NAMES={'load::wchar_lower','load::read16','load::write32','load::align_up','load::wchar_len','AppendChar','AppendStr','X_GetPeb','xhook_iabs64'}
STACK,STOP,DATA,AUX=0x108000,0x200000,0x300000,0x300800
SEED=0x12345678
REGS32=[UC_X86_REG_EAX,UC_X86_REG_EBX,UC_X86_REG_ECX,UC_X86_REG_EDX,UC_X86_REG_ESI,UC_X86_REG_EDI,UC_X86_REG_EBP]
REGS64=[UC_X86_REG_RAX,UC_X86_REG_RBX,UC_X86_REG_RCX,UC_X86_REG_RDX,UC_X86_REG_RSI,UC_X86_REG_RDI,UC_X86_REG_RBP,UC_X86_REG_R8,UC_X86_REG_R9,UC_X86_REG_R10,UC_X86_REG_R11,UC_X86_REG_R12,UC_X86_REG_R13,UC_X86_REG_R14,UC_X86_REG_R15]


def compile_helpers(mode,given,opt,folder='semantic'):
    out=ROOT/folder/mode/f'O{opt}'
    out.mkdir(parents=True,exist_ok=True)
    objects,receipts=[],[]
    prototypes=[]
    for row in given:
        source=c_source(row)
        header=next(line for line in source.splitlines() if re.match(r'(?:uint\d+_t|void) sub_[A-F0-9]+\(',line))
        prototypes.append(header.rsplit('{',1)[0].strip()+';')
    # Forward type names permit declarations without transplanting/changing inferred types.
    forwards=sorted({m for row in given for m in re.findall(r'\bstruct (\w+)',c_source(row))})
    preamble='#include <stdint.h>\n'+''.join(f'struct {s};\n' for s in forwards)+'\n'.join(prototypes)+'\n'
    for row in given:
        source=c_source(row)
        path=out/f"{row['addr']:X}.c"
        path.write_text(preamble+source,encoding='utf-8')
        obj=path.with_suffix('.obj')
        cmd=['clang','-target','i686-pc-windows-msvc' if mode=='x86' else 'x86_64-pc-windows-msvc',
             '-std=c11','-ffreestanding','-fno-stack-protector',f'-O{opt}', '-Wall','-Wuninitialized',
             '-Wno-int-conversion','-c',str(path),'-o',str(obj)]
        p=subprocess.run(cmd,capture_output=True,text=True,encoding='utf-8',errors='replace')
        receipts.append({'command':cmd,'returncode':p.returncode,'stderr':p.stderr,'source_sha256':digest(path)})
        if p.returncode:raise RuntimeError(p.stderr)
        objects.append(str(obj))
    dll=out/'emitted.dll'
    cmd=['lld-link','/dll','/noentry','/nodefaultlib','/base:0x400000','/out:'+str(dll),*objects,
         *[f"/export:sub_{row['addr']:X}" for row in given]]
    p=subprocess.run(cmd,capture_output=True,text=True,encoding='utf-8',errors='replace')
    receipts.append({'command':cmd,'returncode':p.returncode,'stderr':p.stderr})
    save(f'{folder}/{mode}/O{opt}/compile.json',receipts)
    if p.returncode:raise RuntimeError(p.stderr)
    pe=pefile.PE(str(dll))
    exports={s.name.decode():pe.OPTIONAL_HEADER.ImageBase+s.address for s in pe.DIRECTORY_ENTRY_EXPORT.symbols}
    return pe,exports


def machine(pe,mode):
    u=unicorn.Uc(unicorn.UC_ARCH_X86,unicorn.UC_MODE_32 if mode=='x86' else unicorn.UC_MODE_64)
    u.mem_map(pe.OPTIONAL_HEADER.ImageBase,(pe.OPTIONAL_HEADER.SizeOfImage+4095)&~4095)
    u.mem_write(pe.OPTIONAL_HEADER.ImageBase,pe.get_memory_mapped_image())
    for addr,size in [(0,0x1000),(0x100000,0x10000),(STOP,0x1000),(DATA,0x1000)]:u.mem_map(addr,size)
    if mode=='x64':u.reg_write(UC_X86_REG_GS_BASE,0)
    return u


def run(u,mode,addr,args,data=b'',aux=b'',env=0x55667788):
    bits=32 if mode=='x86' else 64
    width=bits//8
    u.mem_write(0x100000,b'\xA5'*0x10000)
    u.mem_write(DATA,b'\xCC'*0x1000)
    u.mem_write(DATA,data)
    u.mem_write(AUX,aux)
    u.mem_write(0x30,env.to_bytes(4,'little'))
    u.mem_write(0x60,env.to_bytes(8,'little'))
    for reg in REGS32 if mode=='x86' else REGS64:u.reg_write(reg,SEED)
    stack=[STOP]
    if mode=='x86':stack+=args
    else:
        for reg,value in zip((UC_X86_REG_RCX,UC_X86_REG_RDX,UC_X86_REG_R8,UC_X86_REG_R9),args):u.reg_write(reg,value)
        stack += [0,0,0,0]+args[4:]
    u.mem_write(STACK,b''.join((value&((1<<bits)-1)).to_bytes(width,'little') for value in stack))
    u.reg_write(UC_X86_REG_ESP if mode=='x86' else UC_X86_REG_RSP,STACK)
    try:
        u.emu_start(addr,STOP,count=20000)
        if u.reg_read(UC_X86_REG_EIP if mode=='x86' else UC_X86_REG_RIP)!=STOP:return {'error':'instruction budget 20000'}
        return {'rax':u.reg_read(UC_X86_REG_EAX if mode=='x86' else UC_X86_REG_RAX),
                'memory':bytes(u.mem_read(DATA,256)).hex(),'aux':bytes(u.mem_read(AUX,128)).hex()}
    except unicorn.UcError as error:return {'error':str(error)}


def bind(row,args):
    mode=row['mode']
    values=[]
    for p in row['results']['signature']['data']['params']:
        loc=p['loc']
        if mode=='x64' and loc in ('rcx','rdx','r8','r9'):
            i=('rcx','rdx','r8','r9').index(loc)
            values.append(args[i] if i<len(args) else SEED)
        elif mode=='x86' and loc in ('ecx','edx'):
            values.append(SEED)
        elif re.fullmatch(r'\[esp\+\d+\]',loc):
            i=int(loc[5:-1])//4-1
            values.append(args[i] if i<len(args) else 0xA5A5A5A5)
        else:raise ValueError((row['name'],loc))
    return values


def cases(name,mode):
    rng=random.Random(647 if mode=='x64' else 327)
    if name=='load::wchar_lower':
        for x in range(65536):yield [x],b'',b'',x+32 if 65<=x<=90 else x,True
    elif name=='load::read16':
        for x in range(65536):yield [DATA],x.to_bytes(2,'little'),b'',x,True
    elif name=='load::align_up':
        values=[0,1,2,3,16,31,0x7fffffff,0x80000000,0xffffffff]
        for x,y in [(x,y) for x in values for y in values]+[(rng.getrandbits(32),rng.getrandbits(32)) for _ in range(1000)]:
            expected=x if y==0 else ((x+y-1)&~(y-1))&0xffffffff
            yield [x,y],b'',b'',expected,True
    elif name=='load::write32':
        for x in [0,1,0x7fffffff,0x80000000,0xffffffff]+[rng.getrandbits(32) for _ in range(1000)]:
            yield [DATA,x],b'\xCC'*128,b'',x,False
    elif name=='load::wchar_len':
        yield [0],b'',b'',0,True
        for s in ['','a','ABCD','x'*100,'\uFFFF'*10]:yield [DATA],s.encode('utf-16le')+b'\0\0',b'',len(s),True
    elif name in ('AppendStr','AppendChar'):
        for cap in [0,1,2,8,20]:
            for pos in [0,1,3,7]:
                for arg in ([b'\0',b'A\0',b'ABCDE\0'] if name=='AppendStr' else [0,65,255]):
                    dst=bytearray(b'hello\0'+b'\xCC'*122)
                    p=pos
                    if name=='AppendStr':
                        if cap>0:
                            for ch in arg[:-1]:
                                if p>=cap-1:break
                                dst[p]=ch;p+=1
                            dst[p]=0
                        yield [DATA,cap,pos,AUX],b'hello\0',arg,(p,bytes(dst)),True
                    else:
                        if p<cap-1:dst[p]=arg;p+=1;dst[p]=0
                        yield [DATA,cap,pos,arg],b'hello\0',b'',(p,bytes(dst)),True
    elif name=='X_GetPeb':
        for env in [0x55667788,0x99aabbcc]:yield [],b'',b'',env,True
    elif name=='xhook_iabs64':
        for x in [0,1,0xffffffffffffffff,0x8000000000000000,0x7fffffffffffffff]+[rng.getrandbits(64) for _ in range(1000)]:
            signed=x-(1<<64) if x&(1<<63) else x
            expected=min(abs(signed),0x7fffffffffffffff)
            yield [x],b'',b'',expected,True


def inspect(mode,given):
    compiled={opt:compile_helpers(mode,given,opt) for opt in (0,2)}
    original=machine(pefile.PE(str(SAMPLES[mode])),mode)
    machines={opt:machine(p,mode) for opt,(p,_) in compiled.items()}
    summaries=[]
    for row in given:
        stats=collections.Counter()
        examples=[]
        name=row['name']
        for index,(args,data,aux,expected,returns) in enumerate(cases(name,mode)):
            env=expected if name=='X_GetPeb' else 0x55667788
            orig=run(original,mode,row['addr'],args,data,aux,env)
            stats['cases']+=1
            want=expected[0] if isinstance(expected,tuple) else expected
            source_ok='error' not in orig and (not returns or (orig['rax']&0xffffffff if name!='xhook_iabs64' else orig['rax']) == want)
            if name=='load::write32':source_ok &= 'memory' in orig and bytes.fromhex(orig['memory'])[:4] == expected.to_bytes(4,'little')
            if isinstance(expected,tuple):source_ok &= 'memory' in orig and bytes.fromhex(orig['memory'])[:128] == expected[1]
            stats['source_original_mismatches']+=not source_ok
            for opt,u in machines.items():
                cargs=bind(row,args)
                emitted=run(u,mode,compiled[opt][1][f"sub_{row['addr']:X}"],cargs,data,aux,env)
                mask=0xffffffffffffffff if name=='xhook_iabs64' else 0xffffffff
                equal='error' not in orig and 'error' not in emitted and orig['memory']==emitted['memory'] and orig['aux']==emitted['aux'] and (not returns or orig['rax']&mask == emitted['rax']&mask)
                stats[f'O{opt}_mismatches']+=not equal
                stats[f'O{opt}_errors']+='error' in emitted
                if not equal and len(examples)<8:examples.append({'case':index,'opt':opt,'source_args':args,'emitted_args':cargs,'input':data.hex(),'aux_input':aux.hex(),'expected_return':want,'original':orig,'emitted':emitted})
            if index and index%16384==0:print('SEMANTIC PROGRESS',mode,name,index,flush=True)
        summary={'mode':mode,'addr':row['addr'],'name':name,'done':row['results']['decompile']['data']['done'],'stats':stats,'examples':examples,
                 'binding':row['results']['signature']['data']['params']}
        summaries.append(summary)
        save(f'{mode}/semantic-progress.json',summaries)
        print('SEMANTIC',mode,name,dict(stats),flush=True)
    lower=next(row for row in given if row['name']=='load::wchar_lower')
    control=run(original,mode,lower['addr'],[65])
    assert 'error' not in control and control['rax']&0xffff==97
    save(f'{mode}/semantic-review.json',{'helpers':summaries,'falsifier':{'original_for_65':control,'changed_reference':65,'detected':control['rax']&0xffff!=65},
        'limits':'Defined helper inputs only; EAX32 except iabs64; no flags/preserved-register/stack-effect/real Windows or WOW64 claim. Unicorn controlled FS/GS base 0 for environment helper; compiled exact expressions with added forward declarations.'})


if __name__=='__main__':
    selected=load('selected-witnesses.json')
    for mode in SAMPLES:
        inspect(mode,[r for r in selected if r['mode']==mode and r['name'] in NAMES])
