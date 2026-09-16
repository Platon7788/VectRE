# Jump-table case bodies

Дата: 2026-09-16. G в master: CFG-рёбра таблицы есть, High `BranchInd` всё ещё `Return dest`. `emit_table_arm` печатает адрес слота, не `return 10`.

**Ворота:** `switch-{x64,x86}-Od.exe` конструкторы `dense`/`sparse`/`fall`/`ranges`/`chained` — oracle3 = 0 (EAX, 32 состояния, `cl`). Skip только именной, если 3≠0 (O1/O2).

**Правило:** рука таблицы = High-блок по `block_at(dest)`, не `Region::Return` адреса. Диспетчерный `Return dest` не seq в руку (это `Left` адреса). Нет блока — старый dummy, Partial.

Не UI. leftover High 11 / 2″ unnamed 0 не раздувать. flatten/vm oracle3 остаётся 0.
