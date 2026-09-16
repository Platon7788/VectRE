# Аудит качества перед merge G (2026-09-16)

Не ворота merge. Сводка по закрытым фазам. Правки — только ямы, не кампания «нулить leftover».

## Что держит планку B1

| Фаза | Ворота | Честный leftover |
|---|---|---|
| A/F | PE/CFG/SSA/MCP зеркало | — |
| B0–B1 | тотальность, signature/frame | Fastcall ложные, .pdata-фрагменты, noreturn не режет CFG |
| B2/leftover High | unnamed 2′ **0**, named **11** | lua-x64-O2 dump-backed |
| B3 | unnamed 2″ **0**, named **4**; lua Goto 104 named | switch table bodies; For=While |
| B4 | cond/loops 3=0; lua compile 94% | switch-* skip; goto O1/O2 ×12; lua 3same ~10% |
| C | PDB struct, minidump Image, ординалы | dump IAT пустой; Var.ty; unmetered infer |
| D | redb, overlay, undo, MCP 30 | addr-only overlay; нет comments/redo |
| G | opaque/flatten/vm oracle3=0; MCP 31 | см. ямы ниже |

dll/exe: PE. `.sys`: Native subsystem, тот же парсер. dmp: rdex Image, mapped pages. Графы: CFG, `call_graph`, SSA, High. Коммерческий VMP / процесс / hash-IAT — H, не дыра G.

## Ямы (чинить до merge G)

1. Recovered flatten/vm оставляют мёртвые `high.vars` → мусор в C.
2. Нет пина 2′ live_out EAX на `trap_flatten`/`trap_vm` (спека просила).
3. `table_targets` глобален на функцию — лишние рёбра CFG на multi-switch.
4. switch-* skip 3 мог протухнуть после jump-table edges — измерить.

## Не трогать в этом патче

leftover High 11, named 2″ 4, lua Goto 104, Fastcall/.pdata, comments, egg, trap_indirect obj, UI, remu64.
