import collections
from common import ROOT,load,save
from review_common import rows,c_source

for mode in ('x86','x64'):
    s=load(f'{mode}/search-review.json')
    print('SEARCH ISSUES',mode,s['issues'])
    for row in s['negative_cases']:
        if not row['pass']:print('UNREJECTED',row)
selected=[]
for r in rows():
    if r['name'] in ('load::wchar_lower','load::read16','load::write32','load::align_up','load::wchar_len','AppendChar','AppendStr','load::ends_with_bin_wide','xhook_current_tid','xhook_peb','X_GetPeb','xhook_get_src','xhook_iabs64') or r['addr'] in (0x10001055,0x180022bf0):
        selected.append(r)
        print('WITNESS',r['mode'],hex(r['addr']),r['name'],len(c_source(r)),r['results']['decompile']['data']['done'])
        print('HEADER', next(line for line in c_source(r).splitlines() if line.startswith(('uint','void ')) and '(' in line))
        print('SIGNATURE',r['results']['signature']['data'])
        if r['name'] in ('X_GetPeb','xhook_get_src','xhook_iabs64'):
            print(c_source(r))
save('selected-witnesses.json',selected)
