//! UI-5 (UIB-7): строки окна «Кучи» и ответа «где этот адрес» о кучах.
//! Продолжение таблицы `keys.rs` через `notice_keys!`: тот же формат
//! `Имя => ("ru", "en")`.

/// Дописать строки этой темы (и `$more`) к таблице `$then!` вслед за
/// `notice_keys!`.
macro_rules! heap_keys {
    ($then:ident $(, $($more:tt)*)?) => {
        emulate_keys! { $then,
    PaneHeaps => ("Кучи", "Heaps"),
    HeapsToolTip => (
        "Кучи процесса (только минидамп): блоки, «где этот адрес», объект блока по RTTI — Ctrl+Shift+H",
        "Process heaps (minidump only): blocks, «where is this address», a block's object by RTTI — Ctrl+Shift+H",
    ),
    HeapsWindowTitle => ("Кучи — {name}", "Heaps — {name}"),
    SurfaceHeaps => ("Кучи", "Heaps"),
    HeapsWalking => ("Обход куч… {secs} с", "Walking the heaps… {secs} s"),
    HeapsCancel => ("Остановить", "Stop"),
    HeapsCancelled => (
        "Обход куч остановлен — частичного ответа нет.",
        "The heap walk was stopped — there is no partial answer.",
    ),
    HeapsRetry => ("Обойти снова", "Walk again"),
    HeapsFailed => ("Обход куч не выполнен: {err}", "The heap walk was not done: {err}"),
    HeapsNotADump => (
        "Кучи есть только у процесса: этот образ — PE-файл.",
        "Heaps belong to a process: this image is a PE file.",
    ),
    HeapsTotals => (
        "{heaps} куч · {blocks} блоков · занято {busy} · свободно {free}",
        "{heaps} heaps · {blocks} blocks · {busy} busy · {free} free",
    ),
    HeapsRefusalsN => ("отказов: {n} — ответ частичный", "{n} refusal(s) — the answer is partial"),
    HeapsNotesN => ("заметок: {n}", "{n} note(s)"),
    HeapsWalkTook => ("обход {ms} мс", "walk {ms} ms"),
    HeapsColNode => ("Куча", "Heap"),
    HeapsColInfo => ("Сведения", "Details"),
    HeapsNotListed => ("найдена, не в списке куч ⚠", "found, on no heap list ⚠"),
    HeapsSegments => ("сегментов {n}", "{n} segment(s)"),
    HeapsCounts => (
        "занято {busy} · свободно {free} · внутр. {internal}",
        "busy {busy} · free {free} · internal {internal}",
    ),
    HeapsSegment => ("сегмент {i}", "segment {i}"),
    HeapsGap => ("зазор", "gap"),
    HeapsRefusal => ("⚠ отказ", "⚠ refusal"),
    HeapsWorldRefusal => ("⚠ отказ, мир {bits} бит", "⚠ refusal, {bits}-bit world"),
    HeapsNote => ("заметка", "note"),
    HeapsColSize => ("Размер", "Size"),
    HeapsColState => ("Состояние", "State"),
    HeapsColUser => ("Польз.", "User"),
    HeapsColWhere => ("Где", "Where"),
    HeapsColProof => ("Доказательство", "Proof"),
    HeapsStateAll => ("Все", "All"),
    HeapsStateBusy => ("занят", "busy"),
    HeapsStateFree => ("свободен", "free"),
    HeapsStateInternal => ("внутренний", "internal"),
    HeapsFilterHint => ("Фильтр: адрес, состояние, где…", "Filter: address, state, where…"),
    HeapsFilterState => ("Состояние:", "State:"),
    HeapsMinSize => ("Размер ≥", "Size ≥"),
    HeapsMinSizeTip => (
        "Только блоки не меньше этого размера (байт, по размеру блока)",
        "Only blocks at least this large (bytes, by block size)",
    ),
    HeapsCrtOnly => ("CRT debug", "CRT debug"),
    HeapsCrtOnlyTip => (
        "Только блоки с заголовком отладочной CRT (_CrtMemBlockHeader)",
        "Only blocks with a debug CRT header (_CrtMemBlockHeader)",
    ),
    HeapsPickHeap => ("Выберите кучу слева.", "Pick a heap on the left."),
    HeapsNoBlocks => (
        "У кучи нет доказанных блоков — почему, в её отказах слева.",
        "The heap has no proven blocks — why is in its refusals on the left.",
    ),
    HeapsSorting => ("сортировка…", "sorting…"),
    HeapsPickBlock => ("Выберите блок в таблице.", "Pick a block in the table."),
    HeapsBlockTitle => ("Блок {addr}", "Block {addr}"),
    HeapsDetailUser => ("польз. {range}", "user {range}"),
    HeapsDetailNoUser => (
        "польз. диапазон: доказательство его не устанавливает",
        "user range: not established by the proof",
    ),
    HeapsDetailProof => ("доказательство", "proof"),
    HeapsDetailCrt => (
        "CRT debug: {use}, запрос #{req}, строка {line}",
        "CRT debug: {use}, request #{req}, line {line}",
    ),
    HeapsObjectPending => ("объект: читается…", "object: reading…"),
    HeapsObjectNotBusy => (
        "объект: только у занятого блока с доказанным польз. адресом",
        "object: only for a busy block with a proven user address",
    ),
    HeapsObjectNoWord => ("объект: первое слово не захвачено дампом", "object: the first word is not captured"),
    HeapsObjectNotInModule => (
        "объект: первое слово {word} не указывает в модуль — не vptr",
        "object: the first word {word} points into no module — not a vptr",
    ),
    HeapsObjectNoTypes => (
        "объект: слово {word} в {module}, но RTTI модуля не восстановлен",
        "object: the word {word} is in {module}, whose RTTI was not recovered",
    ),
    HeapsObjectNotVtable => (
        "объект: слово {word} в {module} — не vftable известного класса",
        "object: the word {word} in {module} is no known class's vftable",
    ),
    HeapsObjectCensusNone => (
        "объект: перепись не нашла объекта на этом адресе",
        "object: the census reports no object at this address",
    ),
    HeapsObject => ("объект: {name}", "object: {name}"),
    HeapsTierVptr => (
        "по слову vptr: vftable RTTI (без переписи — кандидат)",
        "by the vptr word: an RTTI vftable (no census — a candidate)",
    ),
    HeapsTierVptrSub => (
        "по слову vptr: vftable подобъекта — класс не полный",
        "by the vptr word: a subobject's vftable — not the complete class",
    ),
    HeapsTierCensus => (
        "перепись rdex: {tier}, класс {exact}, {state}{life} · {proofs}",
        "rdex census: {tier}, class {exact}, {state}{life} · {proofs}",
    ),
    HeapsLifecycle => ("время жизни {l}", "lifecycle {l}"),
    HeapsCensusRun => ("Перепись объектов", "Object census"),
    HeapsCensusTip => (
        "Перепись живых объектов C++ всего дампа (rdex K2): RTTI и карты функций всех модулей, стеки нитей.
Цена: ≈ 25–30 с на большом дампе (L2Reborn: ~20 тыс. объектов), один раз на вкладку; идёт в фоне, «Остановить» прерывает.
Что даёт: объект блока — по переписи (ступень доказательства, точный класс, состояние, время жизни) вместо кандидата RTTI по vptr без доказательства.",
        "A census of the whole dump's live C++ objects (rdex K2): RTTI and function maps of every module, thread stacks.
Cost: ≈ 25–30 s on a large dump (L2Reborn: ~20k objects), once per tab; runs in the background, «Stop» interrupts it.
What it gives: a block's object from the census (proof tier, exact class, state, lifecycle) instead of an unproven RTTI candidate by vptr.",
    ),
    HeapsCensusRunning => ("перепись… {secs} с", "census… {secs} s"),
    HeapsCensusReady => (
        "перепись: {n} объектов, {refusals} отказов, {secs} с",
        "census: {n} objects, {refusals} refusals, {secs} s",
    ),
    HeapsCensusFailed => ("перепись не выполнена: {err}", "census not done: {err}"),
    HeapsCensusStopped => ("перепись остановлена", "census stopped"),
    HeapsActHex => ("Hex", "Hex"),
    HeapsActListing => ("Листинг", "Listing"),
    HeapsActRefs => ("Ссылки на блок", "Refs to block"),
    HeapsActRefsTip => (
        "Поиск указателя на начало блока по всей памяти дампа (окно «Поиск», hex). Указатели внутрь блока не ищутся.",
        "Search the whole dump memory for a pointer to the block's start (the Search window, hex). Pointers into the block are not searched.",
    ),
    HeapsActCopy => ("Копировать", "Copy"),
    WhereHeapBlock => (
        "куча {heap}, блок {block} ({state}), +0x{off}",
        "heap {heap}, block {block} ({state}), +0x{off}",
    ),
    WhereHeapGap => ("куча {heap}, зазор {kind}", "heap {heap}, gap {kind}"),
    WhereHeapRefused => (
        "куча {heap}, обход не закончен: {code}",
        "heap {heap}, the walk did not finish: {code}",
    ),
    WhereHeapOutside => ("вне куч", "in no heap"),
    WhereHeapWalking => ("кучи ещё обходятся", "heaps are still being walked"),
    WhereOpenHeaps => ("Открыть в «Кучах»", "Open in Heaps"),
            $($($more)*)?
        }
    };
}
