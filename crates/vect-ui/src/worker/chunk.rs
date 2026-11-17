//! Кусок листинга: заголовки функций, имена данных, секции документа, развёртка и метки чанка.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use egui_listing::Line;
use vect_db::Cfg;
use vect_db::queries::{Function, functions as functions_of};
use vect_db::{
    CallGraph, NameDisplay, abi_of, call_graph, data_refs, frame_facts, local_signature, signature,
};
use vect_decomp::abi::{Abi, Convention};
use vect_decomp::signature::{Confidence, ParamLoc, ValueKind};
use vect_disasm::Flow;

mod frame;
mod header_xrefs;

pub(super) use frame::frame_operands;

use super::Opened;
use super::banner::banner_lines;
use super::name_views::{View, imports_shown, name_view};
use crate::chunk_build::{ChunkCtx, OVERFLOW, walk_chunk};
use crate::data_items::{ChunkTip, DataIndex};
use crate::line_build;
use crate::listing_doc::{ChunkArrow, DocSection, ListingDoc};
use crate::listing_look::ListingLook;

// Только для ссылок в доках (`cargo doc --document-private-items`).
#[cfg(doc)]
use super::snapshot::xrefs_of;

/// Слово по соглашению — совпадает с CLI `vect_print::signature`.
fn convention_word(c: Convention) -> &'static str {
    match c {
        Convention::Win64 => "win64",
        Convention::Cdecl => "cdecl",
        Convention::Stdcall => "stdcall",
        Convention::Fastcall => "fastcall",
        Convention::Thiscall => "thiscall",
        Convention::Vectorcall => "vectorcall",
        Convention::Unknown => "unknown",
    }
}

fn confidence_word(c: Confidence) -> &'static str {
    match c {
        Confidence::Confirmed => "confirmed",
        Confidence::Hypothesis => "hypothesis",
        Confidence::Unknown => "unknown",
    }
}

fn type_word(kind: ValueKind, size: u16) -> String {
    // Простой C-like тип по kind+size. Уточнить сможет типовой вывод
    // (`vect_types`) — здесь ровно то, что уже знает сигнатура.
    match kind {
        ValueKind::Int => match size {
            1 => "int8_t".into(),
            2 => "int16_t".into(),
            4 => "int32_t".into(),
            8 => "int64_t".into(),
            _ => format!("int{}_t", size * 8),
        },
        ValueKind::Float => match size {
            4 => "float".into(),
            8 => "double".into(),
            _ => format!("float{}", size * 8),
        },
    }
}

fn param_name(loc: ParamLoc, abi: &Abi, index: usize) -> String {
    // Регистровому параметру даём имя регистра из ABI (rcx/rdx/…), стековому —
    // `arg_N` как у IDA (LST-2): `N` — смещение от первого стекового
    // (`[esp+4]` на входе — `arg_0`), то же имя, что в операндах листинга.
    match loc {
        ParamLoc::Reg(vn) => abi.name(vn).map_or_else(|| format!("a{}", index + 1), str::to_owned),
        ParamLoc::Stack { offset } => format!("arg_{:X}", offset - i64::from(abi.ptr)),
    }
}

/// Заголовок функции для листинга (B2) — блок строк над `FunctionHeader`:
///
/// 1. `Comment` с сигнатурой в C-стиле: `int fastcall parse(int rcx, int rdx)   ; confirmed`;
///    до прогрева (MEM-1a, `worker::warm`) — локальная, с `· local`.
/// 2. `Comment` с preserved/frame/returns: `preserved: rbx rbp · frame: balanced · returns: 3 · tails: 0`.
/// 3. Перекрёстные ссылки ([`header_xrefs::header_xrefs`]): `CODE XREF:
///    main+1A↑p` по месту вызова, `DATA XREF`, `CALL:` — до предела
///    настройки «Листинг».
/// 4. Обычная строка `FunctionHeader` (`name proc near`, у entry — «entry point»).
/// 5. LST-2: определения переменных кадра (`var_8 = dword ptr -8`), если
///    имена кадра включены.
///
/// Всё считается через salsa (`signature`/`frame`/`call_graph`/`abi_of`) —
/// memoized. Вызывается из [`build_chunk_with_tips`] только по полному пути
/// (`functions_final=true`): линейная развёртка (D3) заголовков не рисует.
///
/// LST-1: `name` — показанное имя (строка `proc`), `sig_name` — имя для C
/// в подписи (`Foo::bar`, без параметров демангла).
#[allow(clippy::too_many_arguments)]
fn function_header_lines(
    slot: &Opened,
    addr: u64,
    name: &str,
    sig_name: &str,
    segment: &str,
    is_entry: bool,
    graph: &CallGraph,
    data: &DataIndex<'_>,
    look: ListingLook,
) -> Vec<Line> {
    let f = Function::new(&slot.db, addr);
    // MEM-1a: листинг не ждёт межпроцедурного анализа — полная сигнатура,
    // только если прогрета (`worker::warm`), иначе локальная с пометкой.
    let local = !slot.sig_ready.contains(addr);
    let sig = if local {
        local_signature(&slot.db, slot.img, f)
    } else {
        signature(&slot.db, slot.img, f)
    };
    // L1-итог кадра, не сам кадр (L2): заголовков в чанке бывает больше
    // рабочего набора, и кадры вытеснялись бы на каждом показе (RV-C 5).
    let fr = frame_facts(&slot.db, slot.img, f);
    let abi = abi_of(&slot.db, slot.img);

    let mut out = Vec::with_capacity(4);

    // 1. Signature line: `ret conv name(params)   ; confidence`
    let s = &sig.value;
    let ret_text =
        s.ret.as_ref().map(|r| type_word(r.kind, r.size)).unwrap_or_else(|| "void".to_string());
    let params_text: Vec<String> = s
        .params
        .iter()
        .map(|p| format!("{} {}", type_word(p.kind, p.size), param_name(p.loc, &abi, p.index)))
        .collect();
    let sig_text = format!(
        "{ret_text} {} {sig_name}({})   ; {}{}{}",
        convention_word(s.convention),
        params_text.join(", "),
        confidence_word(s.confidence),
        if s.noreturn { " · noreturn" } else { "" },
        if local { " · local" } else { "" }
    );
    out.extend(line_build::header_meta_wrapped(addr, segment, &sig_text));

    // 2. Preserved / frame / returns / tails
    let preserved_text: Vec<String> = s
        .preserved
        .iter()
        .map(|vn| abi.name(*vn).map_or_else(|| format!("{vn}"), str::to_owned))
        .collect();
    // `done` у Partial: `true` — кадр сошёлся целиком; `false` — что-то не
    // добралось (бюджет, обфускация — подробности в CLI `frame`).
    let frame_word = if fr.balanced { "balanced" } else { "not balanced" };
    let meta_text = format!(
        "preserved: {} · frame: {frame_word} · returns: {} · tails: {}",
        if preserved_text.is_empty() { "none".to_string() } else { preserved_text.join(" ") },
        fr.returns,
        fr.tails,
    );
    out.extend(line_build::header_meta_wrapped(addr, segment, &meta_text));

    // 3. LST-2: CODE XREF (места вызовов), DATA XREF, CALL: — с пределом.
    out.extend(header_xrefs::header_xrefs(slot, addr, segment, graph, data, look.cap()));

    // 4. Собственно `name proc near`.
    out.push(line_build::function_header(addr, name, segment, is_entry));
    // 5. LST-2: переменные кадра, как у IDA (`var_8 = dword ptr -8`).
    if look.frame_names {
        out.extend(frame::frame_definitions(slot, addr, segment));
    }
    out
}

/// Имена данных образа для `Ctrl+G`: метки строк — те же, что рисует
/// листинг (`vect_db::string_labels`), и имена структур rdex образа PE
/// (у дампа структуры считаются по модулю лениво — в имена не входят), и
/// имена экспортов — все имена слота (F14).
pub(super) fn data_names(slot: &Opened) -> crate::listing_source::DataNames {
    // STR-2: после discovery — и строки по ссылке.
    let (strings, labels) = if slot.functions_final.load(Ordering::Relaxed) {
        (
            vect_db::listing_strings(&slot.db, slot.img),
            vect_db::listing_string_labels(&slot.db, slot.img),
        )
    } else {
        (vect_db::all_strings(&slot.db, slot.img), vect_db::string_labels(&slot.db, slot.img))
    };
    let mut pairs: Vec<(Box<str>, u64)> =
        labels.iter().zip(strings.iter()).map(|(l, s)| (l.as_str().into(), s.addr)).collect();
    let parsed = slot.img.parsed(&slot.db);
    if parsed.modules().len() == 1
        && let Some(layout) = vect_db::layout_near(&slot.db, slot.img, parsed.base())
    {
        pairs.extend(layout.all().iter().map(|x| (x.symbol.as_str().into(), x.start)));
    }
    // F14: все имена каждого слота экспорта (главное и псевдонимы).
    let exports: Vec<(Box<str>, u64)> = parsed
        .exports_slice()
        .iter()
        .flat_map(|e| e.names().map(move |n| (n.into(), e.addr)))
        .collect();
    crate::listing_source::DataNames::new(with_forms(pairs), with_forms(exports))
}

/// LST-1: искажённое имя находится и по своим формам — короткой, полной и
/// имени для C (`Ctrl+G`, переход по импорту в режиме имён).
fn with_forms(mut names: Vec<(Box<str>, u64)>) -> Vec<(Box<str>, u64)> {
    let extra: Vec<(Box<str>, u64)> = names
        .iter()
        .filter_map(|(n, a)| vect_db::name_forms(n).map(|f| (f, *a)))
        .flat_map(|(f, a)| {
            [f.short.as_str(), f.full.as_str(), f.bare.as_str()].map(|s| (Box::<str>::from(s), a))
        })
        .collect();
    names.extend(extra);
    names
}

/// Секции образа как их видит непрерывный листинг — по возрастанию начала
/// (у дампа `Image::sections` держит модули впереди, а поиск секции по
/// адресу везде двоичный); регионы модулей дампа — по таблице секций модуля
/// (`Image::listing_sections`: права страниц дампа бывают угаданы).
pub(crate) fn doc_sections(image: &vect_image::Image) -> Vec<DocSection> {
    let mut out: Vec<DocSection> = image
        .listing_sections()
        .iter()
        .filter(|s| s.end > s.start)
        .map(|s| DocSection {
            name: s.name.clone(),
            start: s.start,
            end: s.end,
            executable: s.executable,
        })
        .collect();
    out.sort_by_key(|s| s.start);
    out
}

/// [`doc_sections`] слота — один раз на слот.
pub(super) fn slot_sections(slot: &Opened) -> &[DocSection] {
    slot.doc_sections.get_or_init(|| doc_sections(slot.img.parsed(&slot.db)))
}

/// Сколько байт до чанка смотрит окно инструкций функций.
const LOOKBACK: u64 = 2 * crate::listing_doc::CHUNK;

/// Откуда чанк берёт CFG функций (MEM-1b, модуль `worker::facts`): мемо
/// `cfg`, когда факты образа готовы, иначе `local_cfg` (без
/// межпроцедурного, не мемо) — по разу на функцию за чанк. Готовность
/// читается один раз в начале чанка: весь чанк — одним способом.
pub(super) struct Code<'a> {
    slot: &'a Opened,
    local: Option<RefCell<HashMap<u64, Rc<Cfg>>>>,
}

impl<'a> Code<'a> {
    /// Способ чанка слота: идущее задание фактов чанк ждёт не дольше
    /// `FIRST_SHOW_WAIT` (модуль `worker::facts`). До конца discovery
    /// (`full == false`) функций нет, и спрашивать не о чем.
    pub(super) fn of(slot: &'a Opened, full: bool) -> Self {
        let ready = !full || slot.facts.ready_within(super::facts::FIRST_SHOW_WAIT);
        Self { slot, local: (!ready).then(RefCell::default) }
    }

    /// Факты образа готовы: CFG — мемо `cfg`, у заголовков — сигнатуры и
    /// перекрёстки.
    fn analysed(&self) -> bool {
        self.local.is_none()
    }

    /// Инструкции CFG функции `f` в адресах `range` — для сборки чанка.
    ///
    /// Листинг не мемоизируется базой (`vect_db::listing` — вычисление по
    /// запросу, модель памяти `docs/architecture/2026-09-25-memory-model.md`):
    /// сборке нужны инструкции у границы чанка и в его окне, а не вся
    /// функция — в обфусцированном коде одна функция покрывает десятки тысяч
    /// инструкций. `listing_in` разбирает только блоки, задевающие `range`.
    fn listing(&self, f: u64, range: std::ops::Range<u64>) -> vect_db::Listing {
        let (db, img) = (&self.slot.db, self.slot.img);
        match &self.local {
            None => vect_db::listing_in(db, img, Function::new(db, f), range),
            Some(cache) => {
                let g = Rc::clone(
                    cache
                        .borrow_mut()
                        .entry(f)
                        .or_insert_with(|| Rc::new(vect_db::queries::local_cfg(db, img, f))),
                );
                vect_db::listing_in_cfg(db, img, &g, range)
            }
        }
    }
}

/// Инструкция CFG, пересекающая границу чанков `boundary` (начало строго
/// раньше, конец строго позже), — `(начало, конец)`. Функции — последняя
/// с началом раньше `boundary - LOOKBACK` и все с началом в
/// `[boundary - LOOKBACK, boundary)`: набор зависит только от границы, и
/// оба чанка по её сторонам получают один ответ (без этого функции,
/// перемешанные с чужими, давали чанку-соседу инструкцию, которой другой
/// не видел, — байты рисовались дважды). Из нескольких — с меньшим адресом.
pub(super) fn crossing_insn(code: &Code<'_>, funcs: &[u64], boundary: u64) -> Option<(u64, u64)> {
    let from = boundary.saturating_sub(LOOKBACK);
    let first = funcs.partition_point(|&a| a < from);
    let last = funcs.partition_point(|&a| a < boundary);
    // Инструкции у границы: самая длинная x86 — 15 байт, так что всё, что
    // может перекрыть последние байты до границы, начинается не раньше 32.
    let near = boundary.saturating_sub(32);
    let mut insns: Vec<(u64, u64)> = Vec::new();
    for &f in &funcs[first.saturating_sub(1)..last] {
        let l = code.listing(f, near..boundary);
        for b in &l.blocks {
            let i = b.insns.partition_point(|i| i.addr < near);
            insns.extend(
                b.insns[i..]
                    .iter()
                    .take_while(|i| i.addr < boundary)
                    .map(|i| (i.addr, i.addr.saturating_add((i.bytes.len() as u64).max(1)))),
            );
        }
    }
    insns.sort_unstable();
    insns.dedup_by_key(|x| x.0);
    // Как обход чанка: инструкция, начатая внутри предыдущей, не рисуется.
    let mut reached_end = 0u64;
    let mut crossing = None;
    for (a, e) in insns {
        if a < reached_end {
            continue;
        }
        reached_end = e;
        crossing = (e > boundary).then_some((a, e));
    }
    crossing
}

/// Начало инструкции CFG функции, в которой по правилу «ближайшая функция
/// с началом не выше» лежит `addr`. Правило глобальное, не от чанка: имя
/// `loc_X` у ссылки и метка у цели в чужом чанке сходятся.
fn is_code_insn(code: &Code<'_>, funcs: &[u64], addr: u64) -> bool {
    let Some(f) = funcs.partition_point(|&a| a <= addr).checked_sub(1).map(|i| funcs[i]) else {
        return false;
    };
    let l = code.listing(f, addr..addr.saturating_add(1));
    l.blocks.iter().any(|b| b.insns.binary_search_by_key(&addr, |i| i.addr).is_ok())
}

/// Строки чанка `key` (spec §2) и его переходы (стрелки) парами адресов.
/// Обход и классификация байтов — [`crate::chunk_build::walk_chunk`]; здесь
/// — что знает анализ.
///
/// **До конца discovery** (D3, `functions_final = false`) `functions_of`
/// заблокировался бы в salsa на всё её время: функций, заголовков (кроме
/// точки входа), меток и ссылок кода нет — только факты о байтах (строки,
/// импорты, релокации, структуры rdex, набивка) и линейная развёртка кода.
///
/// **После** — инструкции CFG функций окна `[start - CHUNK, end + CHUNK)`
/// (края чанка решаются по соседям, см. `chunk_build::lead_in`), заголовки
/// функций, метки `loc_X:` целей переходов и таблиц `switch` внутри своей
/// функции, ссылки кода на данные (`data_refs`).
/// Инструкции известных функций декодируются заново по байтам из запроса
/// `listing` (тот же декодер, те же байты — тот же текст): нужны токены.
#[cfg(test)]
pub(super) fn build_chunk(
    slot: &Opened,
    key: u64,
    raw_names: &Arc<BTreeMap<u64, String>>,
    comments: &BTreeMap<u64, String>,
    display: NameDisplay,
    look: ListingLook,
) -> (Vec<Line>, Vec<ChunkArrow>) {
    let (lines, arrows, _) = build_chunk_with_tips(slot, key, raw_names, comments, display, look);
    (lines, arrows)
}

/// Чанк, как его описывает `build_chunk` выше (у тестов — без подсказок),
/// и подсказки строк данных с типом из карты данных (F21): адрес → вид,
/// тип, ступень и доказательство rdex.
pub(super) fn build_chunk_with_tips(
    slot: &Opened,
    key: u64,
    raw_names: &Arc<BTreeMap<u64, String>>,
    comments: &BTreeMap<u64, String>,
    display: NameDisplay,
    look: ListingLook,
) -> (Vec<Line>, Vec<ChunkArrow>, Vec<ChunkTip>) {
    let _prof = prof_core::profile_scope!("worker::build_chunk", "{:#x}", key);
    // LST-1: имена функций и метки импортов — в режиме показа.
    let shown = name_view(slot, raw_names, View::Shown, display);
    let names: &BTreeMap<u64, String> = &shown;
    let imports = imports_shown(slot, display);
    let parsed = slot.img.parsed(&slot.db);
    let sections = slot_sections(slot);
    let Some((start, end)) = ListingDoc::range_of_chunk(sections, key) else {
        return (Vec::new(), Vec::new(), Vec::new());
    };
    let dis = vect_db::queries::disassembler(slot.bits);
    let full = slot.functions_final.load(Ordering::Relaxed);
    // MEM-1b: до фактов образа — первый показ (модуль `worker::facts`).
    let code_src = Code::of(slot, full);
    let analysed = full && code_src.analysed();

    // D1-F1 (аудит 2026-09-23): `functions_of` — `#[tracked(returns(ref))]`,
    // уже отсортированный `Vec<u64>`: срез, без клона и сортировки.
    let funcs: &[u64] = if full { functions_of(&slot.db, slot.img).as_slice() } else { &[] };
    debug_assert!(
        funcs.windows(2).all(|w| w[0] < w[1]),
        "functions_of должен возвращать отсортированный уникальный Vec"
    );
    // Окно инструкций: чанк, `LOOKBACK` до него и `OVERFLOW` после (края
    // строк и структур, см. `chunk_build::lead_in`).
    let window = (start.saturating_sub(LOOKBACK), end.saturating_add(OVERFLOW));
    // Инструкция на общей границе с соседом — одним правилом с обеих сторон.
    let lead_insn = crossing_insn(&code_src, funcs, start);
    let tail_insn = crossing_insn(&code_src, funcs, end);
    let code = owned_and_labels(&code_src, funcs, names, window.0, window.1, &dis);
    let code_labels = &code.labels;
    let labels: std::collections::BTreeSet<u64> = code_labels.range(start..end).copied().collect();
    // LST-2: имена кадра — только для функций, чей код рисует чанк.
    let frame = if look.frame_names && analysed {
        frame::frame_operands(slot, &code.funcs, start, end)
    } else {
        BTreeMap::new()
    };

    let refs = analysed.then(|| data_refs(&slot.db, slot.img));
    let code_at = |addr: u64| full && is_code_insn(&code_src, funcs, addr);
    let data = DataIndex {
        image: parsed,
        sections,
        // STR-2: после анализа — и строки по ссылке (короткие, в коде,
        // иероглифы без каны); имена строк скана при этом те же.
        strings: if analysed {
            vect_db::listing_strings(&slot.db, slot.img)
        } else {
            vect_db::all_strings(&slot.db, slot.img)
        },
        string_labels: if analysed {
            vect_db::listing_string_labels(&slot.db, slot.img)
        } else {
            vect_db::string_labels(&slot.db, slot.img)
        },
        imports: &imports,
        refs,
        ptr_refs: vect_db::data_pointer_refs(&slot.db, slot.img),
        relocs: &vect_db::pointer_relocations(&slot.db, slot.img).sites,
        layout: vect_db::layout_near(&slot.db, slot.img, start),
        rva_refs: vect_db::rva_refs_near(&slot.db, slot.img, start),
        unwind: vect_db::unwind_infos(&slot.db, slot.img),
        funcs,
        names,
        code_labels,
        code_at: &code_at,
        ptr: (slot.bits / 8) as usize,
        display,
        xref_cap: look.cap(),
        // F21: карта данных модуля — только готовая (`worker::data_maps`).
        data_types: vect_db::module_base_of(parsed, start)
            .filter(|&b| slot.data_maps.is_ready(b))
            .map(|b| {
                vect_db::module_data_types(
                    &slot.db,
                    slot.img,
                    vect_db::ModuleBase::new(&slot.db, b),
                )
            }),
    };
    let ctx = ChunkCtx {
        image: parsed,
        sections,
        dis: &dis,
        names: data.names,
        funcs,
        owned: &code.owned,
        labels: &labels,
        data: &data,
        comments,
        dim_gaps: full,
        lead_insn,
        tail_insn,
        frame: &frame,
        jumps: &code.jumps,
        ends: &code.ends,
    };
    // B5: баннер документа — над первой строкой первого чанка первой
    // секции; читается из разобранного образа, доступен и до discovery.
    let prefix = if sections.first().is_some_and(|s| ListingDoc::chunk_key(s.start) == key) {
        banner_lines(slot)
    } else {
        Vec::new()
    };
    let graph = analysed.then(|| call_graph(&slot.db, slot.img));
    let mut headers = |at: u64, segment: &str, is_entry: bool| -> Vec<Line> {
        if full && graph.is_none() && funcs.binary_search(&at).is_ok() {
            let name = names.get(&at).cloned().unwrap_or_else(|| format!("sub_{at:X}"));
            return first_show_header(at, &name, segment, is_entry);
        }
        match graph {
            Some(graph) if funcs.binary_search(&at).is_ok() => {
                let name = names.get(&at).cloned().unwrap_or_else(|| format!("sub_{at:X}"));
                let sig_name = raw_names
                    .get(&at)
                    .map_or_else(|| name.clone(), |raw| vect_db::c_name(raw, display).into_owned());
                function_header_lines(
                    slot, at, &name, &sig_name, segment, is_entry, graph, &data, look,
                )
            }
            _ if is_entry => vec![line_build::function_header(at, "start", segment, true)],
            _ => Vec::new(),
        }
    };
    let (mut lines, arrows) = walk_chunk(&ctx, start, end, prefix, &mut headers);
    if analysed {
        excluded_region_bands(slot, start, end, &mut lines);
    }
    let mut tips: Vec<ChunkTip> = Vec::new();
    if data.data_types.is_some() {
        for a in lines.iter().filter_map(|l| l.address).filter(|a| (start..end).contains(a)) {
            if tips.last().is_some_and(|t| t.0 == a) {
                continue;
            }
            if let Some(row) = data.typed_at(a) {
                tips.push((a, row.clone()));
            }
        }
        tips.dedup_by_key(|t| t.0);
    }
    (lines, arrows, tips)
}

/// MEM-1b: полоса под баннером области кода, исключённой из межпроцедурного
/// анализа (`vect_db::region_plausibility`), — почему и где это сменить.
fn excluded_region_bands(slot: &Opened, start: u64, end: u64, lines: &mut Vec<Line>) {
    for r in vect_db::region_plausibility(&slot.db, slot.img).iter() {
        if !r.excluded || !(start..end).contains(&r.start) {
            continue;
        }
        // Под баннером секции (`═══ … ═══`) у начала области.
        let Some(at) = lines.iter().position(|l| {
            l.address == Some(r.start)
                && l.comment.as_ref().is_some_and(|c| c.text.starts_with("═══"))
        }) else {
            continue;
        };
        let text = format!(
            "region excluded from interprocedural analysis — {}; Diagnostics → Code regions to change",
            r.proof()
        );
        let band = line_build::header_meta_wrapped(r.start, &r.name, &text);
        lines.splice(at + 1..at + 1, band);
    }
}

/// MEM-1b: заголовок функции первого показа — до фактов образа (модуль
/// `worker::facts`): имя и строка о том, что сигнатура и перекрёстки
/// придут; чанк пересоберётся, когда факты будут готовы.
fn first_show_header(addr: u64, name: &str, segment: &str, is_entry: bool) -> Vec<Line> {
    let mut out = line_build::header_meta_wrapped(addr, segment, FIRST_SHOW_NOTE);
    out.push(line_build::function_header(addr, name, segment, is_entry));
    out
}

/// Строка заголовка первого показа (MEM-1b).
pub(crate) const FIRST_SHOW_NOTE: &str =
    "signature, xrefs: pending · image facts are being computed";

/// Что знает о коде окно чанка ([`owned_and_labels`]).
struct CodeWindow {
    /// Инструкции CFG в окне `(адрес, байты)`, по адресу, без повторов.
    owned: Vec<(u64, Vec<u8>)>,
    /// Метки `loc_X` внутри функций окна.
    labels: std::collections::BTreeSet<u64>,
    /// LST-2: метка → места переходов на неё (по возрастанию).
    jumps: BTreeMap<u64, Vec<u64>>,
    /// LST-2: последняя инструкция функции в её области → начало функции.
    ends: BTreeMap<u64, u64>,
    /// Функции, чей CFG разобран.
    funcs: Vec<u64>,
}

/// Инструкции CFG функций, лежащие в `[start, end)` (по адресу, без
/// повторов), и метки внутри этих функций: цели прямых переходов и
/// преемники косвенного `jmp` (таблица `switch`), кроме начал функций и
/// именованных адресов, с местами переходов на них. Функции — начинающиеся
/// в чанке и последняя перед ним.
///
/// LST-2, `endp`: конец функции — её последняя инструкция CFG в её области
/// (от начала до начала следующей функции или конца секции). Блоки CFG вне
/// области (хвост за чужой функцией, общий с другой функцией код) рисуются
/// там, где лежат, и второго `endp` не дают: область у адреса одна, и
/// `endp` тоже один, как у IDA для основного куска функции.
fn owned_and_labels(
    code: &Code<'_>,
    funcs: &[u64],
    names: &BTreeMap<u64, String>,
    start: u64,
    end: u64,
    dis: &vect_disasm::Disassembler,
) -> CodeWindow {
    let mut owned: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut labels = std::collections::BTreeSet::new();
    let mut jumps: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    let mut ends: BTreeMap<u64, u64> = BTreeMap::new();
    if funcs.is_empty() {
        return CodeWindow { owned, labels, jumps, ends, funcs: Vec::new() };
    }
    let parsed = code.slot.img.parsed(&code.slot.db);
    let first = funcs.partition_point(|&a| a < start);
    let mut consider: Vec<u64> = Vec::new();
    if first > 0 {
        consider.push(funcs[first - 1]);
    }
    consider.extend(funcs[first..].iter().take_while(|&&a| a < end).copied());
    // Функция, в которой стоит адрес: от её начала до начала следующей или
    // конца секции; функция из другой секции адресом не владеет.
    let function_of = |addr: u64| -> Option<std::ops::Range<u64>> {
        let i = funcs.partition_point(|&a| a <= addr).checked_sub(1)?;
        let f_start = funcs[i];
        let sec = parsed.sections().iter().find(|s| (s.start..s.end).contains(&f_start))?;
        if !(sec.start..sec.end).contains(&addr) {
            return None;
        }
        let f_end = funcs.get(i + 1).copied().unwrap_or(sec.end).min(sec.end);
        Some(f_start..f_end)
    };
    let labelable = |t: u64, from: u64, range: &Option<std::ops::Range<u64>>| {
        !names.contains_key(&t)
            && funcs.binary_search(&t).is_err()
            && range.as_ref().is_some_and(|r| r.contains(&t) && r.contains(&from))
    };
    for &f in &consider {
        let range = function_of(f);
        // Нужны инструкции окна (`owned`) и своей области функции (метки:
        // `from` и цель — в ней); остальное тело функции не разбираем.
        // Переход, кончающий блок вне этих адресов, меток не даёт и так:
        // его `from` не в области.
        let need = match &range {
            Some(r) => start.min(r.start)..end.max(r.end),
            None => start..end,
        };
        let l = code.listing(f, need);
        let mut last: Option<u64> = None;
        for b in &l.blocks {
            let mut last_flow = None;
            for i in &b.insns {
                if i.addr >= start && i.addr < end {
                    owned.push((i.addr, i.bytes.clone()));
                }
                let d = dis.decode_insn(&i.bytes, i.addr);
                if let Some(t) = d.target
                    && matches!(d.flow, Flow::Jump | Flow::CondJump)
                    && labelable(t, i.addr, &range)
                {
                    labels.insert(t);
                    jumps.entry(t).or_default().push(i.addr);
                }
                if range.as_ref().is_some_and(|r| r.contains(&i.addr)) {
                    last = last.max(Some(i.addr));
                }
                last_flow = Some((d.flow, i.addr));
            }
            // Таблица `switch`: преемники косвенного перехода — метки,
            // на них указывают слоты `dd offset loc_X`.
            if let Some((Flow::IndirectJump, from)) = last_flow {
                for &s in &b.succs {
                    if labelable(s, from, &range) {
                        labels.insert(s);
                        jumps.entry(s).or_default().push(from);
                    }
                }
            }
        }
        if let Some(last) = last {
            ends.insert(last, f);
        }
    }
    owned.sort_by_key(|o| o.0);
    owned.dedup_by_key(|o| o.0);
    for froms in jumps.values_mut() {
        froms.sort_unstable();
        froms.dedup();
    }
    CodeWindow { owned, labels, jumps, ends, funcs: consider }
}

/// Перекрёстные ссылки адреса для панели `X`: «на адрес» — места вызовов
/// из функций-вызывающих (по графу вызовов, с точным адресом `call` и
/// подписью `имя+смещение`) для начала функции, а для адреса внутри функции
/// — переходы на него из той же функции; «из строки» — цель инструкции по
/// `addr` (`call`/`jmp`/`jcc`).
/// Ссылки на адрес как на данные — три набора, которые смотрит и панель
/// `X` ([`xrefs_of`]), и счёт окна «Строки» ([`string_xref_counts`]):
/// инструкции (`push offset`, `mov eax,[g]`), слоты данных (`dd offset g`)
/// и поля-RVA модуля (`dd rva g`). Один источник — счёт в окне не
/// расходится со списком панели.
pub(super) fn data_ref_sets(slot: &Opened, addr: u64) -> [Option<&vect_db::DataRefs>; 3] {
    [
        Some(data_refs(&slot.db, slot.img)),
        Some(vect_db::data_pointer_refs(&slot.db, slot.img)),
        vect_db::rva_refs_near(&slot.db, slot.img, addr),
    ]
}

/// STR-UI: число мест, ссылающихся на каждую строку образа как на данные
/// (различные `from` из [`data_ref_sets`]) — в порядке
/// `vect_db::strings_with_refs` (строки окна после анализа, STR-2).
/// Все три набора — memo salsa, на строку — три двоичных поиска: mshtml.dll
/// (275 тыс. строк) — 74 мс в release. Если `data_refs` образа ещё никто не
/// строил (листинг данных, панель `X`), первое задание строит его — у
/// mshtml 6,5 с на потоке пула, UI не ждёт. Переходов на строку
/// (цель `jmp`/`call`) не считаем: у данных их нет, а панель `X` ищет их
/// разбором функции — это уже не «дёшево на все строки».
pub(super) fn string_xref_counts(slot: &Opened) -> Vec<u32> {
    let _prof = prof_core::profile_scope!("worker::string_xref_counts", category = "job");
    let mut froms: Vec<u64> = Vec::new();
    vect_db::strings_with_refs(&slot.db, slot.img)
        .iter()
        .map(|(s, _)| {
            froms.clear();
            for refs in data_ref_sets(slot, s.addr).into_iter().flatten() {
                froms.extend(refs.to(s.addr).iter().map(|r| r.from));
            }
            froms.sort_unstable();
            froms.dedup();
            u32::try_from(froms.len()).unwrap_or(u32::MAX)
        })
        .collect()
}
