"""Search all six modes, all options, independent byte/string/instruction witnesses.
No overlay or user project mutations; comment positive-project coverage excluded.
"""
import collections
import re
import time
import pefile
from common import SAMPLES, client, close_clients, failed, load, save
from review_common import rows


def matches(text, query, case=False, whole=False):
    text, query = (text,query.strip()) if case else (text.lower(),query.strip().lower())
    return text == query if whole else query in text


def collect(c, args, limit):
    receipts, items, seen, cursor = [], [], set(), None
    while True:
        reply = c.call('search',{**args,'limit':limit,**({'cursor':cursor} if cursor else {})})
        receipts.append(reply)
        if failed(reply):
            break
        d = reply['data']
        assert len(d['items']) <= limit and d['total'] == len(d['items'])
        assert bool(d.get('next_cursor')) == d['truncated']
        items.extend(d['items'])
        cursor = d.get('next_cursor')
        if not cursor:
            break
        if cursor in seen:
            raise AssertionError('cursor cycle')
        seen.add(cursor)
    return {'items':items, 'responses':receipts}


def byte_truth(pe, pattern, exec_only=False):
    tokens = pattern.split()
    expression = b''.join(b'.' if t == '??' else re.escape(bytes.fromhex(t)) for t in tokens)
    found = set()
    for section in pe.sections:
        if exec_only and not section.Characteristics & 0x20000000:continue
        # Query contract is mapped PE section bytes, including aligned zero tails.
        alignment = pe.OPTIONAL_HEADER.SectionAlignment
        mapped_size = ((max(section.Misc_VirtualSize,section.SizeOfRawData)+alignment-1)//alignment)*alignment
        raw = section.get_data().ljust(mapped_size,b'\x00')
        for match in re.finditer(b'(?=('+expression+b'))',raw,re.DOTALL):
            found.add(pe.OPTIONAL_HEADER.ImageBase+section.VirtualAddress+match.start())
    return sorted(found)


def string_truth(given, query, case=False, whole=False):
    taken, hits = [], set()
    for s in sorted(given,key=lambda s:s['addr']):
        if not matches(s['text'],query,case,whole):
            continue
        text, q = (s['text'],query.strip()) if case else (s['text'].lower(),query.strip().lower())
        off = 0 if whole else text.index(q)
        width = 1 if s['kind'] == 'ascii' else 2
        lo,hi = s['addr']+off*width,s['addr']+(off+len(q))*width
        if any(lo < e and b < hi for b,e in taken):
            continue
        taken.append((lo,hi))
        hits.add(s['addr'])
    return sorted(hits)


def inspect(mode,path,recorded):
    started=time.monotonic()
    c=client()
    pe=pefile.PE(str(path))
    cases,issues=[],[]
    image=path.name
    def check(label,args,expected=None,limit=10000):
        answer=collect(c,{'image':image,**args},limit)
        addresses=[s['addr'] for s in answer['items']]
        case={'label':label,'args':args,'limit':limit,'result':answer,'expected':expected,
              'pass':not any(failed(r) for r in answer['responses']) and (expected is None or addresses == expected)}
        cases.append(case)
        if not case['pass']:
            issues.append({'label':label,'missing': sorted(set(expected or [])-set(addresses))[:30],
                           'extra':sorted(set(addresses)-set(expected or []))[:30]})
        if addresses != sorted(set(addresses)):
            issues.append({'label':label,'what':'order_or_duplicates'})
        return answer
    strings=load(f'{mode}/strings-min4.json')['items']
    for query in ['.dll','a','NotPresent_5b1744']:
        expected=string_truth(strings,query)
        answer=check('string '+query,{'mode':'string','query':query},expected,127)
        check('string page maximum '+query,{'mode':'string','query':query},expected,10000)
    witness=next(s for s in strings if 'dll' in s['text'].lower())
    for case in [False,True]:
        for whole in [False,True]:
            q=witness['text'].swapcase()
            args={'mode':'string','query':q,'case_sensitive':case,'whole':whole}
            check('string rules '+str((case,whole)),args,string_truth(strings,q,case,whole),2)
    for mode_name,query in [('hex','90'),('hex','00 00 00 00'),('pattern','E8 ?? ?? ?? ??'),('pattern','?? 00 00'),('hex','FF FE FD FC FB FA')]:
        check(mode_name+' '+query,{'mode':mode_name,'query':query},byte_truth(pe,query),251)
    selected=max(recorded,key=lambda row:sum(len(b['insns']) for b in row['results']['disasm']['data']['blocks']))
    listing=selected['results']['disasm']['data']['blocks']
    addr=selected['addr']
    for case,whole,query in [(False,False,'MOV'),(True,False,'MOV'),(False,True,'ret'),(True,True,'ret')]:
        expected=sorted({s['addr'] for b in listing for s in b['insns'] if matches(s['text'],query,case,whole)})
        check('insn rules '+str((case,whole)),{'mode':'insn','query':query,'addr':addr,'case_sensitive':case,'whole':whole},expected,13)
    ranges=[(b['start'],b['end']) for b in selected['results']['cfg']['data']['blocks']]
    inside=lambda a:any(b <= a < e for b,e in ranges)
    for mode_name,query in [('hex','90'),('pattern','E8 ?? ?? ?? ??'),('string','a')]:
        full=byte_truth(pe,query) if mode_name != 'string' else string_truth(strings,query)
        check('scoped '+mode_name,{'mode':mode_name,'query':query,'scope':addr},[a for a in full if inside(a)],5)
    expected=sorted({s['addr'] for b in listing for s in b['insns'] if matches(s['text'],'mov')})
    check('insn scope-only',{'mode':'insn','query':'mov','scope':addr},expected,7)
    name=next(row for row in load(f'{mode}/functions.json')['items'] if row['name']=='load::wchar_lower')
    exact=check('name exact',{'mode':'name','query':name['name'],'case_sensitive':True,'whole':True},None,1)
    if name['addr'] not in {r['addr'] for r in exact['items']}:
        issues.append({'what':'primary_name_missing','addr':name['addr']})
    check('name case exact miss',{'mode':'name','query':name['name'].upper(),'case_sensitive':True,'whole':True},[],1)
    insensitive=check('name case exact hit',{'mode':'name','query':name['name'].upper(),'whole':True},None,2)
    if sorted(r['addr'] for r in insensitive['items']) != sorted(r['addr'] for r in exact['items']):
        issues.append({'what':'name_case_fold'})
    pdb=load(f'{mode}/pdb-truth.json')
    names=collections.defaultdict(set)
    for r in pdb['procedures']+pdb['publics']:
        if r['executable'] and ('size' in r or 'function' in r.get('flags','').lower()):
            names[r['name']].add(r['addr'])
    alias_receipts=[]
    alias_missing=[]
    for query,expected_set in names.items():
        answer=collect(c,{'image':image,'mode':'name','query':query,'whole':True,'case_sensitive':True},10000)
        found={r['addr'] for r in answer['items']}
        missing=sorted(expected_set-found)
        alias_receipts.append({'query':query,'expected':sorted(expected_set),'found':sorted(found),'missing':missing,
                               'failed':any(failed(r) for r in answer['responses'])})
        if missing:
            alias_missing.append(alias_receipts[-1])
    save(f'{mode}/search-aliases.json',alias_receipts)
    # Positive comments require a disposable project. This live read-only pass does not create one.
    check('comment empty',{'mode':'comment','query':'NotPresent_5b1744'},[],1)
    control=check('cursor witness',{'mode':'hex','query':'90'},byte_truth(pe,'90'),10000)
    first=c.call('search',{'image':image,'mode':'hex','query':'90','limit':1})
    token=first['data'].get('next_cursor')
    errors=[]
    if token:
        # Limit can change without invalidating a cursor; request identity cannot.
        suffix=collect(c,{'image':image,'mode':'hex','query':'90','cursor':token},10000)
        assert [x['addr'] for x in suffix['items']]==byte_truth(pe,'90')[1:]
        for change in [{'mode':'pattern'},{'query':'91'},{'case_sensitive':True},{'whole':True},{'scope':addr},
                       {'image':SAMPLES['x64' if mode=='x86' else 'x86'].name}]:
            reply=c.call('search',{'image':image,'mode':'hex','query':'90','cursor':token,**change})
            errors.append({'label':'foreign cursor '+str(change),'reply':reply,'pass':failed(reply)})
    for args in [{'mode':'bad','query':'x'},{'mode':'hex','query':'ZZ'},{'mode':'hex','query':'0'},
                 {'mode':'pattern','query':'E8 ? 00'},{'mode':'insn','query':'ret'},
                 {'mode':'hex','query':'90','scope':pe.OPTIONAL_HEADER.ImageBase},
                 {'mode':'name','query':'x','cursor':'garbage'},
                 {'mode':'name','query':'x','limit':0},{'mode':'name','query':'x','limit':10001}]:
        reply=c.call('search',{'image':image,**args})
        errors.append({'label':str(args),'reply':reply,'pass':failed(reply)})
    check('empty query',{'mode':'name','query':'  '},[],1)
    issues += [{'what':'negative_not_rejected','label':r['label']} for r in errors if not r['pass']]
    result={'cases':cases,'negative_cases':errors,'alias_queries':len(names),'alias_pairs':sum(map(len,names.values())),
            'alias_missing':alias_missing,'issues':issues,'elapsed_s':time.monotonic()-started,
            'comment_positive_unchecked':True,'stale_version_without_mutation_unchecked':True,
            'negative_expected_address_control': bool(control['items']) and control['items'][0]['addr']+1 not in {r['addr'] for r in control['items']}}
    save(f'{mode}/search-review.json',result)
    print('SEARCH',mode,'cases',len(cases),'negatives',len(errors),'aliases',len(names),'missing aliases',len(alias_missing),'issues',len(issues),'elapsed',round(result['elapsed_s'],1),flush=True)


if __name__=='__main__':
    from common import ROOT
    for mode in SAMPLES:
        old=ROOT/mode/'search-review.json'
        red=ROOT/mode/'search-raw-file-oracle-red.json'
        if old.exists() and not red.exists():red.write_bytes(old.read_bytes())
    recorded=collections.defaultdict(list)
    for row in rows():recorded[row['mode']].append(row)
    try:
        for mode,path in SAMPLES.items():inspect(mode,path,recorded[mode])
    finally:
        close_clients()
