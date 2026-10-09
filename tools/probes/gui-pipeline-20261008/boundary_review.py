"""Literal u64 boundaries, GUI long-poll timeout, paging and channel contracts."""
import time
from common import SAMPLES,client,close_clients,failed,load,save

if __name__=='__main__':
    receipts=[]
    issues=[]
    try:
        c=client()
        for mode,path in SAMPLES.items():
            for addr,length in [(2**64-1,0),(2**64-1,1),(2**64-1,2),(2**64-2,4),(0,4)]:
                reply=c.call('bytes',{'image':path.name,'addr':addr,'len':length})
                receipts.append({'mode':mode,'args':{'addr':addr,'len':length},'reply':reply})
                data=reply.get('data') or {}
                # Inspect returned API field names, no fabricated count assertion.
                for field,value in data.items():
                    if isinstance(value,list):
                        for span in value:
                            if isinstance(span,dict) and 'start' in span and 'end' in span and span['end'] <= span['start']:
                                issues.append({'mode':mode,'args':{'addr':addr,'len':length},'what':'wrapped_or_empty_missing_span','field':field,'span':span})
            first=c.call('find_bytes',{'image':path.name,'pattern':'E8 ?? ?? ?? ??','limit':1})
            token=first['data'].get('next_cursor')
            full=c.call('find_bytes',{'image':path.name,'pattern':'E8 ?? ?? ?? ??','limit':10000})
            if token:
                rest=c.call('find_bytes',{'image':path.name,'pattern':'E8 ?? ?? ?? ??','cursor':token,'limit':10000})
                ok=first['data']['hits']+rest['data']['hits']==full['data']['hits']
                receipts.append({'mode':mode,'label':'find_bytes page1 continuation','pass':ok,'first':first,'rest':rest})
                if not ok:issues.append({'mode':mode,'what':'find_bytes_continuation'})
                wrong=c.call('find_bytes',{'image':path.name,'pattern':'90','cursor':token})
                receipts.append({'mode':mode,'label':'find_bytes foreign pattern','pass':failed(wrong),'reply':wrong})
                if not failed(wrong):issues.append({'mode':mode,'what':'find_bytes_foreign_cursor_accepted'})
        context=c.call('gui_context')
        before=time.monotonic()
        watched=c.call('gui_context',{'since':context['data']['view_version'],'watch':'view','timeout_ms':100})
        receipts.append({'label':'view long-poll unchanged','reply':watched,'elapsed_ms':(time.monotonic()-before)*1000})
        save('boundary-review.json',{'receipts':receipts,'issues':issues})
        print('BOUNDARY',issues,flush=True)
        print('BYTES MAX',receipts[1]['reply'],flush=True)
    finally:close_clients()
