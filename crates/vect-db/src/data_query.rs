//! Ссылки кода на данные — запросом, и имена данных по правилам IDA.
//!
//! [`function_data_refs`] — запрос по функции: каждый адрес образа, который
//! инструкция её CFG берёт как значение (`push offset s`, `lea rcx, [g]`,
//! `mov eax, 401000h`) или по которому обращается к памяти (`mov eax,
//! [g]`, `call [iat]`, `jmp [table+ecx*4]`) или начало таблицы данных,
//! которую читает по индексу (`mov al, [eax+table]`, LST-4). Байты — через [`PageSource`],
//! как у [`crate::listing`] и [`crate::direct_calls`]: после патча
//! пересчитываются только тронутые функции. [`data_refs`] — свёртка по
//! `functions` (как [`crate::call_graph`]), отсортированная по цели: листинг
//! спрашивает «кто ссылается на этот адрес» и «где следующая цель после
//! этого» двоичным поиском.
//!
//! Что лежит по адресу (строка, указатель, таблица) — решает потребитель,
//! у которого есть байты; здесь только факт ссылки и ширина доступа.
//! Граница с rdex: rdex говорит, что за байты в файле (RTTI, заголовки);
//! «на это место ссылается код программы» — программный вывод, он здесь.

use vect_analysis::CodeSource;

use crate::queries::{Function, cfg, disassembler, functions};
use crate::{Db, ImageInput, PageSource};

/// Как инструкция ссылается на адрес.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DataRefKind {
    /// Адрес взят как значение: `push offset s`, `lea`, `mov r, imm`.
    Offset,
    /// Обращение к памяти по адресу: чтение, запись, `call [iat]`.
    Access,
    /// Слот данных держит адрес (`off_X dd offset aHello`): `from` — слот,
    /// не инструкция ([`crate::data_pointer_refs`]).
    Pointer,
    /// Поле структуры держит 32-битный RVA от базы модуля (`dd rva …`: поля
    /// RTTI x64, записи `.pdata`): `from` — поле ([`crate::module_rva_refs`]).
    Rva,
}

/// Одна ссылка: куда, откуда, как и какой ширины доступ (`0` — не
/// известна или это [`DataRefKind::Offset`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DataRef {
    pub to: u64,
    pub from: u64,
    pub kind: DataRefKind,
    pub size: u8,
}

/// Ссылки функции `f` на адреса внутри секций образа — по `(to, from)`,
/// без дублей. Цель перехода/вызова сюда не входит (это граф вызовов и
/// CFG); `push` адреса функции — входит: это значение, а не переход.
pub fn function_data_refs<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
) -> &'db Vec<DataRef> {
    &function_refs(db, img, f).refs
}

/// Ссылки функции и её чтения таблиц в исполняемой секции (см.
/// [`FunctionRefs::code_tables`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct FunctionRefs {
    refs: Vec<DataRef>,
    /// LST-4: `[reg+X]`, где `X` — в исполняемой секции: таблица ли там,
    /// решает [`data_refs`], которому видны все функции, — если `X` не в
    /// коде ни одной из них (дамп `Engine.dll`: код и данные слиты в одну
    /// исполняемую `.ncg0`; таблицы индексов `switch` MSVC — в `.text`).
    code_tables: Vec<DataRef>,
}

#[salsa::tracked(returns(ref))]
fn function_refs<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> FunctionRefs {
    let image = img.parsed(db);
    let dis = disassembler(image.bits());
    let src = PageSource::new(db, img);
    let graph = cfg(db, img, f);
    // RV-B (3): двоичный поиск по индексу секций, не обход всех секций на
    // каждую инструкцию (у дампа их 10^4–10^5).
    let index = crate::layout_query::section_index(db, img);
    let in_image = |a: u64| crate::layout_query::section_at(index, a).is_some();
    let section = |a: u64| crate::layout_query::section_at(index, a);
    let mut out = Vec::new();
    let mut code_tables = Vec::new();
    for (_, block) in graph.blocks() {
        let mut at = block.start;
        while at < block.end {
            let Some(bytes) = src.bytes_at(at, dis.max_insn_len()) else { break };
            let bytes: &[u8] = &bytes;
            let i = dis.decode_insn(bytes, at);
            if let Some(v) = i.value_ref
                && i.target != Some(v)
                && in_image(v)
            {
                out.push(DataRef { to: v, from: at, kind: DataRefKind::Offset, size: 0 });
            }
            if let Some(m) = i.mem_ref
                && in_image(m)
            {
                out.push(DataRef { to: m, from: at, kind: DataRefKind::Access, size: i.mem_size });
            }
            // LST-4: `[eax+6322DAC4h]` — чтение таблицы данных по индексу:
            // смещение внутри образа — её начало (`byte_6322DAC4[eax]` у
            // IDA); поле структуры (`[ecx+10h]`) в секции не лежит. В
            // неисполняемой секции байты — данные наверняка; в исполняемой —
            // если не код (решает `data_refs`).
            if let Some(b) = i.based_disp
                && let Some(s) = section(b)
            {
                let r = DataRef { to: b, from: at, kind: DataRefKind::Access, size: i.mem_size };
                if s.executable { code_tables.push(r) } else { out.push(r) }
            }
            let next = i.next_addr();
            if next <= at {
                break;
            }
            at = next;
        }
    }
    out.sort_unstable();
    out.dedup();
    FunctionRefs { refs: out, code_tables }
}

/// Все ссылки кода образа на данные, по `(to, from)`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DataRefs {
    refs: Vec<DataRef>,
}

impl DataRefs {
    /// Собрать из готового списка (тесты, дампы без discovery).
    pub fn from_refs(mut refs: Vec<DataRef>) -> Self {
        refs.sort_unstable();
        refs.dedup();
        Self { refs }
    }

    /// Все ссылки по возрастанию цели.
    pub fn all(&self) -> &[DataRef] {
        &self.refs
    }

    /// Ссылки на ровно этот адрес.
    pub fn to(&self, addr: u64) -> &[DataRef] {
        let lo = self.refs.partition_point(|r| r.to < addr);
        let hi = self.refs.partition_point(|r| r.to <= addr);
        &self.refs[lo..hi]
    }

    /// Есть ли ссылка на адрес.
    pub fn is_target(&self, addr: u64) -> bool {
        !self.to(addr).is_empty()
    }

    /// Ближайшая цель строго после `addr` и строго до `before`.
    pub fn next_target(&self, addr: u64, before: u64) -> Option<u64> {
        let i = self.refs.partition_point(|r| r.to <= addr);
        self.refs.get(i).map(|r| r.to).filter(|&t| t < before)
    }

    /// Наибольшая ширина доступа к адресу (`0` — только `offset` или не
    /// известна).
    pub fn access_size(&self, addr: u64) -> u8 {
        self.to(addr)
            .iter()
            .filter(|r| r.kind == DataRefKind::Access)
            .map(|r| r.size)
            .max()
            .unwrap_or(0)
    }
}

/// Свёртка [`function_data_refs`] по `functions`; у образа без единой
/// релокации — и слоты данных, указывающие на функции и строки
/// ([`crate::layout_query::fallback_pointer_refs`]; с релокациями такие
/// ссылки — [`crate::data_pointer_refs`], от discovery не зависящие).
#[salsa::tracked(returns(ref))]
pub fn data_refs(db: &dyn Db, img: ImageInput) -> DataRefs {
    let funcs = functions(db, img);
    let mut refs = Vec::new();
    let mut tables = Vec::new();
    let mut code: Vec<(u64, u64)> = Vec::new();
    for &f in funcs {
        // MEM-1b: мемо `cfg` пробу не опрашивает — отмена задания фактов
        // образа (выход, закрытие вкладки) — здесь, на функцию.
        crate::cancel::poll(db);
        let f = Function::new(db, f);
        let r = function_refs(db, img, f);
        refs.extend_from_slice(&r.refs);
        if !r.code_tables.is_empty() {
            tables.extend_from_slice(&r.code_tables);
        }
        code.extend(cfg(db, img, f).blocks().map(|(_, b)| (b.start, b.end)));
    }
    // LST-4: таблица в исполняемой секции — если её начало не в блоке ни
    // одной найденной функции.
    if !tables.is_empty() {
        code.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(code.len());
        for (s, e) in code {
            match merged.last_mut() {
                Some(last) if s <= last.1 => last.1 = last.1.max(e),
                _ => merged.push((s, e)),
            }
        }
        let in_code = |a: u64| {
            let i = merged.partition_point(|&(s, _)| s <= a);
            i > 0 && a < merged[i - 1].1
        };
        refs.extend(tables.into_iter().filter(|r| !in_code(r.to)));
    }
    refs.extend(crate::layout_query::fallback_pointer_refs(
        db,
        img,
        funcs,
        crate::strings(db, img),
    ));
    DataRefs::from_refs(refs)
}

/// Наибольшая длина имени строки — как у IDA по умолчанию
/// (`aGetprocaddress`, `aCclientsocketO`).
pub const STRING_LABEL_MAX: usize = 15;

/// Имя строки по правилу IDA: `a` + слова текста (буквы и цифры) — каждое с
/// заглавной, остальное строчными, — не длиннее [`STRING_LABEL_MAX`].
/// `"Hello, world"` → `aHelloWorld`, `"CClientSocket::OnUserConnect"` →
/// `aCclientsocketO`. Текст без букв и цифр — `asc_<addr>`.
pub fn string_label(text: &str, addr: u64) -> String {
    let mut out = String::from("a");
    let mut word_start = true;
    for c in text.chars() {
        if out.len() >= STRING_LABEL_MAX {
            break;
        }
        if c.is_ascii_alphanumeric() {
            if word_start {
                out.push(c.to_ascii_uppercase());
            } else {
                out.push(c.to_ascii_lowercase());
            }
            word_start = false;
        } else {
            word_start = true;
        }
    }
    if out.len() == 1 { format!("asc_{addr:X}") } else { out }
}

/// Имена строк образа — по одному на запись [`crate::all_strings`], в том же
/// порядке, и все разные, как у IDA: первая строка с именем `aFoo` — `aFoo`,
/// следующие по адресу — `aFoo_0`, `aFoo_1`, … Имя без суффикса, совпавшее
/// с чужим суффиксным, тоже получает суффикс — дубликатов нет вовсе.
#[salsa::tracked(returns(ref))]
pub fn string_labels(db: &dyn Db, img: ImageInput) -> Vec<String> {
    unique_labels(crate::all_strings(db, img).iter().map(|s| string_label(&s.text, s.addr)))
}

/// Имена строк [`crate::listing_strings`] — в том же порядке. Имена строк
/// скана — ровно [`string_labels`] (анализ образа не переименовывает
/// `aFoo` в `aFoo_0`); строки по ссылке получают имена после них, с
/// суффиксом при совпадении.
#[salsa::tracked(returns(ref))]
pub fn listing_string_labels(db: &dyn Db, img: ImageInput) -> Vec<String> {
    let scan = crate::all_strings(db, img);
    let scan_labels = string_labels(db, img);
    let by_ref = crate::referenced_strings(db, img);
    let mut taken: std::collections::HashSet<String> = scan_labels.iter().cloned().collect();
    let ref_labels =
        unique_labels_after(by_ref.iter().map(|s| string_label(&s.text, s.addr)), &mut taken);
    crate::strings_query::listing_order(scan, by_ref)
        .into_iter()
        .map(|(r, i)| if r { ref_labels[i].clone() } else { scan_labels[i].clone() })
        .collect()
}

fn unique_labels(names: impl Iterator<Item = String>) -> Vec<String> {
    unique_labels_after(names, &mut std::collections::HashSet::new())
}

/// [`unique_labels`], не занимая имён из `taken` (и дописывая туда свои).
fn unique_labels_after(
    names: impl Iterator<Item = String>,
    taken: &mut std::collections::HashSet<String>,
) -> Vec<String> {
    let mut next: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    let mut out = Vec::new();
    for base in names {
        let name = if taken.contains(&base) {
            let n = next.entry(base.clone()).or_insert(0);
            loop {
                let cand = format!("{base}_{n}");
                *n += 1;
                if !taken.contains(&cand) {
                    break cand;
                }
            }
        } else {
            base
        };
        taken.insert(name.clone());
        out.push(name);
    }
    out
}

/// Префикс имени данных по ширине доступа, как у IDA: `byte_`, `word_`,
/// `dword_`, `qword_`, `xmmword_`; иначе `unk_`.
pub fn sized_prefix(size: u8) -> &'static str {
    match size {
        1 => "byte_",
        2 => "word_",
        4 => "dword_",
        8 => "qword_",
        10 => "tbyte_",
        16 => "xmmword_",
        32 => "ymmword_",
        _ => "unk_",
    }
}

/// Самое длинное имя, которое стоит отдавать демангеру: длиннее — не имя,
/// а мусор, похожий на имя (строки дампа).
const DEMANGLE_MAX: usize = 1024;

/// Имя MSVC / Itanium / Rust в читаемом виде (`.?AVCClientSocket@@` →
/// `class CClientSocket`, `?f@@YAXH@Z` → `void __cdecl f(int)`) — через
/// демангер rdex `rdex::facts::any` (его ограничения длины, глубины и
/// стека; в фасаде с блока 10, R18). `None` — не имя или демангер отказал.
pub fn demangle(name: &str) -> Option<String> {
    if name.len() > DEMANGLE_MAX {
        return None;
    }
    let mangled = name.starts_with('?')
        || name.starts_with(".?A")
        || name.starts_with("_Z")
        || name.starts_with("_R");
    if !mangled {
        return None;
    }
    rdex::facts::any(name).ok().map(|d| d.name).filter(|d| !d.is_empty() && d != name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn string_labels_follow_the_ida_rule() {
        assert_eq!(string_label("CClientSocket::OnUserConnect", 0), "aCclientsocketO");
        assert_eq!(string_label("Hello, world", 0), "aHelloWorld");
        assert_eq!(string_label("GetProcAddress", 0), "aGetprocaddress");
        assert_eq!(string_label("kernel32.dll", 0), "aKernel32Dll");
        assert_eq!(string_label("%s\n", 0), "aS");
        assert_eq!(string_label("!!!!", 0x1234), "asc_1234");
    }

    #[test]
    fn string_labels_are_unique_with_ida_suffixes() {
        let names = ["aFoo", "aFoo", "aFoo_0", "aBar", "aFoo"].map(String::from);
        assert_eq!(
            unique_labels(names.into_iter()),
            ["aFoo", "aFoo_0", "aFoo_0_0", "aBar", "aFoo_1"].map(String::from)
        );
    }

    #[test]
    fn refs_answer_by_target_and_next_target() {
        let r = |to, from, kind, size| DataRef { to, from, kind, size };
        let refs = DataRefs::from_refs(vec![
            r(0x30, 1, DataRefKind::Access, 4),
            r(0x10, 2, DataRefKind::Offset, 0),
            r(0x30, 3, DataRefKind::Access, 8),
            r(0x10, 2, DataRefKind::Offset, 0),
        ]);
        assert_eq!(refs.all().len(), 3, "duplicates collapse");
        assert_eq!(refs.to(0x30).len(), 2);
        assert!(refs.to(0x20).is_empty());
        assert_eq!(refs.next_target(0x10, 0x100), Some(0x30));
        assert_eq!(refs.next_target(0x10, 0x30), None, "the bound is exclusive");
        assert_eq!(refs.next_target(0, 0x100), Some(0x10));
        assert_eq!(refs.access_size(0x30), 8);
        assert_eq!(refs.access_size(0x10), 0);
    }

    #[test]
    fn demangle_reads_rtti_and_symbols_and_refuses_plain_text() {
        assert_eq!(demangle(".?AVCClientSocket@@").as_deref(), Some("class CClientSocket"));
        assert!(demangle("?f@@YAXH@Z").is_some_and(|d| d.contains("f(int)")));
        assert_eq!(demangle("UObject"), None);
        assert_eq!(demangle("?"), None);
    }

    /// UND-1: демангер rdex — `rdex-undname` в стиле dbghelp
    /// (`UnDecorateSymbolName(UNDNAME_COMPLETE)` без ` __ptr64`). Два
    /// adjustor thunk одного метода с разными сдвигами — разные функции и
    /// теперь разные имена (`msvc-demangler` печатал оба без сдвига, одним
    /// именем); `__unaligned` рисуется, а не отказ `PE0040`.
    #[test]
    fn demangle_speaks_dbghelp_and_keeps_adjustor_thunks_apart() {
        let t8 = demangle("?f@B@@W7EAAXXZ").expect("thunk +8");
        let t16 = demangle("?f@B@@WBA@EAAXXZ").expect("thunk +16");
        assert_eq!(t8, "[thunk]:public: virtual void __cdecl B::f`adjustor{8}' (void)");
        assert_eq!(t16, "[thunk]:public: virtual void __cdecl B::f`adjustor{16}' (void)");
        // Имя → адрес по демангленному тексту держит обе функции.
        let by_name: std::collections::BTreeMap<String, u64> =
            [(t8, 0x1000), (t16, 0x1010)].into_iter().collect();
        assert_eq!(by_name.len(), 2, "distinct thunks no longer share a name");
        assert_eq!(
            demangle("??_GFoo@@UEAAPEAXI@Z").as_deref(),
            Some("public: virtual void * __cdecl Foo::`scalar deleting destructor'(unsigned int)")
        );
        assert_eq!(
            demangle("?g@@YAXPEAUX@@H@Z").as_deref(),
            Some("void __cdecl g(struct X *,int)")
        );
        assert_eq!(
            demangle(".?AV?$vector@HV?$allocator@H@std@@@std@@").as_deref(),
            Some("class std::vector<int,class std::allocator<int> >")
        );
        assert_eq!(
            demangle("?h@@YAXPEFAU_ITEMIDLIST@@@Z").as_deref(),
            Some("void __cdecl h(struct _ITEMIDLIST __unaligned *)")
        );
    }
}
