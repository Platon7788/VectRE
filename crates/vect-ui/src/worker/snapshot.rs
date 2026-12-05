//! Снимок функции и каталоги: перекрёстные ссылки, инструкции листинга с CFG, метки импорта, поиск, импорт/экспорт/типы.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Arc;

use egui_listing::{Xref, XrefKind};
use vect_db::queries::{Function, cfg as cfg_of, functions as functions_of};
use vect_db::{
    Database, ImageInput, Listing, SearchMode, SearchQuery, call_graph, decompile_with_names,
    listing, search_with as search_db,
};
use vect_disasm::Flow;
use vect_print::decompile_text;

use super::chunk::{data_ref_sets, slot_sections};
use super::name_views::{View, imports_shown, name_view};
use super::opened::open_job_image;
use super::{Catalog, Opened};
use crate::analysis::AnalysisPhase;
use crate::line_build::{self, NameCtx, hex_bytes};
use crate::view::{
    CSpan, CSymbol, CfgBlock, ExportRow, FunctionSnapshot, ImportRow, ListingInsn, LocalTypeKind,
    SearchHit, TypeRow, XrefRow, rva_of,
};

pub(super) fn xrefs_of(
    slot: &Opened,
    addr: u64,
    names: &BTreeMap<u64, String>,
) -> (Vec<Xref>, Vec<Xref>) {
    let dis = vect_db::queries::disassembler(slot.bits);
    // D1-F1 (аудит 2026-09-23): срез вместо clone + sort_unstable.
    let funcs: &[u64] = functions_of(&slot.db, slot.img).as_slice();
    let name_of = |f: u64| names.get(&f).cloned().unwrap_or_else(|| format!("sub_{f:X}"));
    let label_at = |site: u64| -> String {
        let i = funcs.partition_point(|&a| a <= site).checked_sub(1);
        match i.map(|i| funcs[i]) {
            Some(f) if f == site => name_of(f),
            Some(f) => format!("{}+{:X}", name_of(f), site - f),
            None => format!("{site:X}"),
        }
    };
    let kind_of = |flow: Flow| match flow {
        Flow::Call => XrefKind::Call,
        Flow::Jump | Flow::CondJump => XrefKind::Jump,
        _ => XrefKind::Read,
    };
    // Инструкции функции `f`, ссылающиеся ровно на `addr`.
    let sites_in = |f: u64, to: &mut Vec<Xref>| {
        let l = listing(&slot.db, slot.img, Function::new(&slot.db, f));
        for b in &l.blocks {
            for i in &b.insns {
                let d = dis.decode_at(&i.bytes, i.addr);
                if d.target == Some(addr) && i.addr != addr {
                    to.push(Xref {
                        addr: i.addr,
                        kind: kind_of(d.flow),
                        label: label_at(i.addr).into(),
                    });
                }
            }
        }
    };

    let mut to = Vec::new();
    if funcs.binary_search(&addr).is_ok() {
        let graph = call_graph(&slot.db, slot.img);
        for &caller in graph.callers.get(&addr).map(Vec::as_slice).unwrap_or(&[]) {
            let before = to.len();
            sites_in(caller, &mut to);
            if to.len() == before {
                // Вызов есть по графу, а места не нашли (косвенный): хотя бы
                // начало вызывающей функции.
                to.push(Xref { addr: caller, kind: XrefKind::Call, label: name_of(caller).into() });
            }
        }
    } else if let Some(i) = funcs.partition_point(|&a| a <= addr).checked_sub(1) {
        sites_in(funcs[i], &mut to);
    }
    // Ссылки на адрес как на данные: инструкции (`push offset`, `mov
    // eax,[g]`), слоты данных (`dd offset g`) и поля-RVA (`dd rva g`).
    for r in data_ref_sets(slot, addr).into_iter().flatten().flat_map(|refs| refs.to(addr)) {
        let (kind, label) = match r.kind {
            vect_db::DataRefKind::Access => (XrefKind::Read, label_at(r.from)),
            vect_db::DataRefKind::Offset => (XrefKind::Offset, label_at(r.from)),
            vect_db::DataRefKind::Pointer | vect_db::DataRefKind::Rva => {
                (XrefKind::Offset, format!("{:X}", r.from))
            }
        };
        to.push(Xref { addr: r.from, kind, label: label.into() });
    }
    to.sort_by_key(|x| x.addr);
    to.dedup_by_key(|x| x.addr);

    let mut from = Vec::new();
    if let Some(i) = funcs.partition_point(|&a| a <= addr).checked_sub(1) {
        let l = listing(&slot.db, slot.img, Function::new(&slot.db, funcs[i]));
        if let Some(insn) = l.blocks.iter().flat_map(|b| b.insns.iter()).find(|i| i.addr == addr) {
            let d = dis.decode_at(&insn.bytes, insn.addr);
            if let Some(t) = d.target
                && t != addr
            {
                from.push(Xref { addr: t, kind: kind_of(d.flow), label: label_at(t).into() });
            }
        }
    }
    (to, from)
}

/// Снимок функции `addr`: листинг, CFG, C, перекрёстки — имена в режиме
/// `display` (LST-1).
#[allow(clippy::too_many_arguments)]
pub(super) fn snapshot_of<F>(
    slot: &Opened,
    addr: u64,
    prev_addr: Option<u64>,
    next_addr: Option<u64>,
    light: bool,
    names: &Arc<BTreeMap<u64, String>>,
    display: vect_db::NameDisplay,
    frame_names: bool,
    report: &mut F,
) -> Result<FunctionSnapshot, String>
where
    F: FnMut(AnalysisPhase, Option<f32>, String),
{
    let _prof = prof_core::profile_scope!("worker::snapshot_of", "{:#x}", addr);
    let f = Function::new(&slot.db, addr);
    if light {
        // Автоанализ — прогрев L1 (CFG функции в базе), а не снимок для
        // показа: ни листинга, ни hex, ни текста. Их строили на каждую
        // функцию, и снимок с ними жил в кэше `ViewState` — на
        // обфусцированном образе это гигабайты (модель памяти,
        // `docs/architecture/2026-09-25-memory-model.md`). Клик по функции
        // просит полный снимок — он и строит представление.
        report(AnalysisPhase::Cfg, Some(0.78), format!("cfg 0x{addr:X}"));
        let _summary = vect_db::function_summary(&slot.db, slot.img, f);
        return Ok(FunctionSnapshot { light: true, ..FunctionSnapshot::default() });
    }
    report(AnalysisPhase::Listing, Some(0.65), format!("listing 0x{addr:X}"));
    let listing = &listing(&slot.db, slot.img, f);
    let listing_text = listing_text(addr, listing);
    // LST-1: имена — в режиме показа: метки импортов, функций, C.
    let imports_arc = imports_shown(slot, display);
    let imports = &*imports_arc;
    let shown = name_view(slot, names, View::Merged, display);
    let mut listing_insns = listing_insns(slot, listing, imports);
    let (listing_prev, listing_prev_name) = neighbor_listing(slot, prev_addr, imports, &shown);
    let (listing_next, listing_next_name) = neighbor_listing(slot, next_addr, imports, &shown);
    report(AnalysisPhase::Cfg, Some(0.78), format!("cfg 0x{addr:X}"));
    let graph = cfg_of(&slot.db, slot.img, f);
    let cfg_entry = graph.entry().map(|id| id.index() as u32);
    let cfg: Vec<CfgBlock> = graph
        .blocks()
        .map(|(id, b)| CfgBlock {
            id: id.index() as u32,
            start: b.start,
            end: b.end,
            succs: b.succs.iter().map(|s| s.index() as u32).collect(),
        })
        .collect();
    let cfg_dis = vect_db::queries::disassembler(slot.bits);
    let conditional_starts: std::collections::BTreeSet<_> = listing
        .blocks
        .iter()
        .filter_map(|b| {
            let i = b.insns.last()?;
            (cfg_dis.decode_insn(&i.bytes, i.addr).flow == Flow::CondJump).then_some(b.start)
        })
        .collect();
    let cfg_conditional =
        cfg.iter().filter(|b| conditional_starts.contains(&b.start)).map(|b| b.id).collect();
    let base = slot.img.parsed(&slot.db).base();
    // MEM-1a: клик прогревает замыкание вызываемых снизу вверх (до
    // `CLOSURE_MAX`), прежде чем `high` спросит их сигнатуры: стек — на одну
    // компоненту, а не на цепочку вызовов.
    let _ = vect_db::warm_closure(&slot.db, slot.img, addr);
    // Stage G: deobf-диагностики из `high()` — только у полного снимка
    // (клик по функции); автоанализ их не строит (см. выше).
    let suspicious_kinds = suspicious_kinds_from_high(&slot.db, slot.img, f);
    // Карта с именами IAT-слотов, чтобы декомпилер подставил `Dll!Name`
    // вместо голого адреса, — собрана один раз на карту имён App и режим
    // (UI-C-19, LST-1), не клоном на каждый снимок. В C — имя без
    // параметров: `Foo::bar(a1)`, не `Foo::bar(int)(a1)`.
    let c_names = name_view(slot, names, View::MergedC, display);
    // Тело узлов CFG — токенами листинга.
    // LST-2: имена кадра — как в листинге; полный снимок и так считает
    // кадр (декомпиляция), L1 `frame_refs` поверх него дёшев.
    let frame = if frame_names {
        super::chunk::frame_operands(slot, &[addr], 0, u64::MAX)
    } else {
        BTreeMap::new()
    };
    attach_cfg_lines(slot, addr, listing, &cfg, &shown, imports, &frame, &mut listing_insns);
    report(AnalysisPhase::Decompile, Some(0.90), format!("decompile 0x{addr:X}"));
    let printed = decompile_with_names(&slot.db, slot.img, f, Some(&*c_names));
    let mut c = decompile_text(&slot.path, slot.bits, addr, &printed);
    let c_header_lines = 1;
    // RV-H H7: предел печати — текст режется по строке, спаны за срезом
    // отбрасываются (строка тела `line` 1-based, за баннером).
    let c_truncated = crate::c_view::truncate_c(&mut c, crate::c_view::C_PRINT_MAX_BYTES);
    let shown_body = c_truncated.map(|t| t.shown_lines.saturating_sub(c_header_lines));
    let spans = printed
        .value
        .spans
        .iter()
        .filter(|s| shown_body.is_none_or(|n| s.line <= n))
        .map(|s| CSpan { line: s.line, addrs: s.addrs.clone() })
        .collect();
    let c_symbols = printed
        .value
        .symbols
        .iter()
        .filter(|s| shown_body.is_none_or(|n| s.line <= n))
        .map(CSymbol::from)
        .collect();
    report(AnalysisPhase::Xrefs, Some(0.96), format!("xrefs 0x{addr:X}"));
    let graph = call_graph(&slot.db, slot.img);
    let xrefs_from =
        xref_rows(graph.callers.get(&addr).map(Vec::as_slice).unwrap_or(&[]), base, &shown);
    let xrefs_to =
        xref_rows(graph.callees.get(&addr).map(Vec::as_slice).unwrap_or(&[]), base, &shown);
    Ok(FunctionSnapshot {
        listing: listing_text,
        listing_insns,
        listing_prev,
        listing_prev_name,
        listing_next,
        listing_next_name,
        light: false,
        c,
        c_header_lines,
        c_truncated,
        spans,
        c_symbols,
        cfg,
        cfg_entry,
        cfg_conditional,
        xrefs_from,
        xrefs_to,
        suspicious_kinds,
        // Ставит `Job::Snapshot` (версия имён `names`).
        names_version: 0,
        // Ставит `ViewState::set_snapshot`.
        seq: 0,
    })
}

/// Битовая маска [`SuspiciousKind`](crate::view::SuspiciousKind) от `vect_deobf` через
/// `vect_db::high()`. Каждый бит установлен, если хотя бы одна
/// диагностика соответствующего рода найдена. `BudgetExhausted` не
/// считается — это про наш потолок, не про подозрительность кода.
fn suspicious_kinds_from_high(db: &Database, img: ImageInput, f: Function<'_>) -> u8 {
    use crate::view::SuspiciousKind;
    use vect_decomp::DiagnosticKind as K;
    let p = vect_db::high(db, img, f);
    let mut mask: u8 = 0;
    for d in &p.diagnostics {
        let bit = match d.kind {
            K::OpaquePredicate => SuspiciousKind::OpaquePredicate as u8,
            K::Flattening => SuspiciousKind::Flattening as u8,
            K::VmDispatcher => SuspiciousKind::VmDispatcher as u8,
            K::IndirectUnresolved => SuspiciousKind::IndirectUnresolved as u8,
            K::OverlappingInstructions => SuspiciousKind::OverlappingInstructions as u8,
            K::SelfModifying => SuspiciousKind::SelfModifying as u8,
            _ => continue,
        };
        mask |= bit;
    }
    mask
}

/// Listing-only for a neighbor function (no CFG / decompile).
fn neighbor_listing(
    slot: &Opened,
    addr: Option<u64>,
    imports: &BTreeMap<u64, String>,
    names: &BTreeMap<u64, String>,
) -> (Vec<ListingInsn>, String) {
    let Some(addr) = addr else {
        return (Vec::new(), String::new());
    };
    let f = Function::new(&slot.db, addr);
    let insns = listing_insns(slot, &listing(&slot.db, slot.img, f), imports);
    let name = names.get(&addr).cloned().unwrap_or_else(|| format!("{addr:#x}"));
    (insns, name)
}

fn xref_rows(addrs: &[u64], base: u64, names: &BTreeMap<u64, String>) -> Vec<XrefRow> {
    addrs
        .iter()
        .map(|&addr| XrefRow {
            addr,
            rva: rva_of(addr, base),
            name: names
                .get(&addr)
                .cloned()
                .unwrap_or_else(|| vect_print::folded_function_name(addr, None, None, None, None)),
        })
        .collect()
}

/// Карта VA IAT-слота → `Dll!Name` для аннотации операндов листинга.
/// Инициализируется один раз на слот (`Opened::imports_map`) — все
/// повторные вызовы возвращают ту же ссылку. См. поле в [`Opened`].
pub(super) fn import_labels(slot: &Opened) -> &BTreeMap<u64, String> {
    slot.imports_map.get_or_init(|| {
        slot.img
            .parsed(&slot.db)
            .imports_slice()
            .iter()
            .map(|imp| {
                let token = match (imp.name.as_deref(), imp.ordinal) {
                    (Some(name), _) => format!("{}!{name}", imp.dll),
                    (_, Some(ord)) => format!("{}!Ord{ord}", imp.dll),
                    _ => format!("{}!?", imp.dll),
                };
                (imp.iat_addr, token)
            })
            .collect()
    })
}

/// Метка слота IAT по адресу `at`, к которому обращается инструкция: имя
/// по двум путям (`vect_db::iat_name`, F24) в показе `imports` (там же —
/// `Dll!` и режим имён), иначе — как его записала таблица; у имени, которое
/// дал не тот путь, что у PE, — источник (`loader`, `dumper`, …).
fn slot_label(slot: &Opened, imports: &BTreeMap<u64, String>, at: u64) -> Option<String> {
    use vect_db::IatSource;
    let n = vect_db::iat_name(&slot.db, slot.img, at).ok()?;
    let shown = imports.get(&at).cloned().unwrap_or_else(|| n.token.clone());
    match n.source {
        IatSource::Both | IatSource::Table => Some(shown),
        IatSource::LoaderOverDumper(_) | IatSource::Loader | IatSource::Stub(_) => {
            Some(format!("{} [{}]", n.token, n.source.word()))
        }
        IatSource::Dumper => Some(format!("{shown} [{}]", n.source.word())),
    }
}

/// Адрес памяти, к которому обращается инструкция (`call [x]`, `mov r, [x]`,
/// `push [x]`…), — абсолютный или RIP-относительный.
pub(super) fn mem_of(dis: &vect_disasm::Disassembler, addr: u64, bytes: &[u8]) -> Option<u64> {
    dis.decode_at(bytes, addr).mem_ref
}

fn listing_insns(
    slot: &Opened,
    listing: &Listing,
    imports: &BTreeMap<u64, String>,
) -> Vec<ListingInsn> {
    let dis = vect_db::queries::disassembler(slot.bits);
    let mut out = Vec::new();
    for b in &listing.blocks {
        for i in &b.insns {
            let text =
                match mem_of(&dis, i.addr, &i.bytes).and_then(|at| slot_label(slot, imports, at)) {
                    Some(tok) if !i.text.contains(tok.as_str()) => format!("{}  {tok}", i.text),
                    _ => i.text.clone(),
                };
            out.push(ListingInsn { addr: i.addr, bytes: hex_bytes(&i.bytes), text, line: None });
        }
    }
    out
}

/// Токенизированные строки инструкций для тела узлов CFG: те же
/// `line_build::instruction`, что у листинга, поэтому граф красит токены
/// как листинг. `insns` — из [`listing_insns`] того же `listing` (порядок
/// совпадает). Прыжок на начало блока — `loc_X` (как заголовок узла), на
/// начало функции — `sub_X`/имя; импорт через IAT, которого нет в
/// операндах, — комментарием, как раньше в тексте.
#[allow(clippy::too_many_arguments)]
fn attach_cfg_lines(
    slot: &Opened,
    fn_addr: u64,
    listing: &Listing,
    cfg: &[CfgBlock],
    names: &BTreeMap<u64, String>,
    imports: &BTreeMap<u64, String>,
    frame: &BTreeMap<u64, vect_db::FrameOperand>,
    insns: &mut [ListingInsn],
) {
    let sections = slot_sections(slot);
    let dis = vect_db::queries::disassembler(slot.bits);
    let labels: std::collections::BTreeSet<u64> =
        cfg.iter().map(|b| b.start).filter(|&s| s != fn_addr).collect();
    let funcs = [fn_addr];
    let ctx = NameCtx { names, sections, funcs: &funcs, labels: &labels, data: None, frame };
    let raw = listing.blocks.iter().flat_map(|b| b.insns.iter());
    for (insn, i) in insns.iter_mut().zip(raw) {
        debug_assert_eq!(insn.addr, i.addr);
        let segment =
            crate::data_items::section_in(sections, i.addr).map_or("", |s| s.name.as_str());
        let d = dis.decode_at(&i.bytes, i.addr);
        let mut line = line_build::instruction(&d, &i.bytes, segment, &ctx);
        if let Some(tok) = d.mem_ref.and_then(|at| slot_label(slot, imports, at))
            && !line.operands.iter().any(|t| t.text.contains(tok.as_str()))
        {
            line.comment = Some(egui_listing::Token::new(&tok, egui_listing::TokenClass::Comment));
        }
        insn.line = Some(line);
    }
}

fn listing_text(addr: u64, listing: &Listing) -> String {
    if listing.blocks.is_empty() {
        return format!("{addr:#x}: не код\n");
    }
    let mut text = format!("{addr:#x}: {} blocks\n", listing.blocks.len());
    for b in &listing.blocks {
        let marker = if b.start == addr { "*" } else { " " };
        let succs: Vec<String> = b.succs.iter().map(|s| format!("{s:#x}")).collect();
        let _ = writeln!(text, "{marker} {:#x}..{:#x} -> [{}]", b.start, b.end, succs.join(", "));
        for i in &b.insns {
            let bytes = hex_bytes(&i.bytes);
            let _ = writeln!(text, "{:#018x}  {bytes:<30}  {}", i.addr, i.text);
        }
    }
    text
}

pub(super) fn search_of(
    slot: &Opened,
    mode: SearchMode,
    query: &str,
    addr: Option<u64>,
    options: &vect_db::SearchOptions,
    overlay: &BTreeMap<u64, String>,
    names: &BTreeMap<u64, String>,
) -> Result<Vec<SearchHit>, String> {
    let q = SearchQuery { mode, query, insn_addr: addr, names, overlay };
    let hits = search_db(&slot.db, slot.img, &q, options).map_err(|e| e.to_string())?;
    let image = slot.img.parsed(&slot.db);
    Ok(crate::search_window::rows_of(hits, image.base(), image.sections()))
}

pub(super) fn load_catalog(
    path: &std::path::Path,
    pdb: Option<&std::path::Path>,
) -> Result<Catalog, String> {
    let image = open_job_image(path).map_err(|e| format!("parsing {}: {e}", path.display()))?;
    // IMG-11: срезы образа, без промежуточной копии всего списка.
    let imports: Vec<ImportRow> = image
        .imports_slice()
        .iter()
        .map(|i| ImportRow {
            iat_addr: i.iat_addr,
            ordinal: i.ordinal,
            name: i.name.clone().unwrap_or_else(|| {
                i.ordinal.map(|o| format!("ord_{o}")).unwrap_or_else(|| "ord_?".into())
            }),
            library: i.dll.clone(),
            delay: i.delay,
            importer: i.importer.clone(),
        })
        .collect();
    let entry = image.entry_point();
    let mut exports: Vec<ExportRow> = image
        .exports_slice()
        .iter()
        .map(|e| ExportRow {
            name: e.name.clone(),
            aliases: e.aliases.clone(),
            addr: e.addr,
            ordinal: e.ordinal,
            is_entry: entry == Some(e.addr),
        })
        .collect();
    // IDA-parity: `AddressOfEntryPoint` из PE-заголовка — это не
    // экспорт из EAT, а «main entry» образа. IDA показывает его в
    // панели Exports отдельной строкой (`DllEntryPoint`/`start`) даже
    // у DLL с пустой export directory (типичный сценарий). Добавляем
    // синтетическую строку, если entry не совпадает ни с одним из
    // экспортов; имя выбираем по `IMAGE_FILE_DLL`.
    if let Some(ep) = entry
        && !exports.iter().any(|e| e.addr == ep)
    {
        let name = if image.is_dll() { "DllEntryPoint" } else { "EntryPoint" };
        exports.push(ExportRow {
            name: name.to_string(),
            aliases: Vec::new(),
            addr: ep,
            ordinal: 0,
            is_entry: true,
        });
    }
    let pdb_bytes = match pdb {
        Some(p) if vect_perf::recorded_path::is_own_file(p) => {
            vect_perf::recorded_path::read_own(p).ok()
        }
        _ => vect_db::sidecar_pdb_for_image(path, &image),
    };
    let types = match pdb_bytes {
        None => Ok(Vec::new()),
        Some(bytes) => match vect_db::validate_pdb(&image, Some(&bytes)) {
            vect_db::PdbStatus::Rejected(message) => Err(message),
            _ => match vect_types::TypeStore::from_pdb_types(&bytes) {
                Ok(store) => Ok(vect_print::local_type_entries(&store)
                    .into_iter()
                    .map(|(id, name, size, definition)| TypeRow {
                        id: id.0,
                        name,
                        size,
                        kind: LocalTypeKind::Struct,
                        definition,
                    })
                    .collect()),
                Err(e) => Err(e.to_string()),
            },
        },
    };
    Ok(Catalog { imports, exports, types })
}
