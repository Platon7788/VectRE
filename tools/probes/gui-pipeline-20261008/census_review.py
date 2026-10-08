"""Sequential isolated live lift/SSA censuses; never alter configured budgets."""
import time
from common import SAMPLES, client, close_clients, failed, load, save


if __name__ == '__main__':
    started = time.monotonic()
    try:
        c = client()
        for mode,path in SAMPLES.items():
            for name,args in [('census',{'intrinsics':True,'top':500}), ('ssa_census',{'states':32})]:
                print('CENSUS START',mode,name,flush=True)
                result = c.call(name,{'image':path.name,**args},timeout=600)
                save(f'{mode}/{name}.json',result)
                data=result.get('data') or {}
                print('CENSUS END',mode,name,'error',failed(result),'ms',round(result['elapsed_ms']),
                      {k:(len(v) if isinstance(v,list) else v) for k,v in data.items() if k not in ('text','by_code')},flush=True)
        save('census-summary.json',{'elapsed_s':time.monotonic()-started})
    finally:
        close_clients()
