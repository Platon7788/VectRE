//! [`DocSource`] — `egui_listing::ListingSource` над [`ListingDoc`]: виджет
//! спрашивает строки по глобальному индексу, документ отдаёт сохранённые
//! (без повторной токенизации), адрес ↔ строка, версию, заголовок функции,
//! стрелки и прогресс. Имена для `Ctrl+G` — из таблицы функций вкладки.
//! Перекрёстные ссылки — из кэша ответов воркера на образ (`Job::Xrefs`):
//! отсутствие ответа — Pending; присутствующий пустой ответ — Ready.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::hash::{Hash, Hasher};

use egui_listing::{JumpArrow, LineBuilder, LineKind, LineMark, ListingSource, VisibleLines, Xref};

mod frame_tip;
#[cfg(test)]
mod source_validation;

use crate::listing_doc::ListingDoc;
use crate::view::FunctionRow;

/// Согласовать открытую панель с кэшем образа. Готовые векторы клонируются
/// только при завершении запроса; обычный Ready-кадр к ним не обращается.
/// Потребитель опрашивает `xrefs_request` после кадра, включая созданный здесь
/// токен после смены версии, а не только событие от клавиши X.
pub(crate) fn sync_xrefs(state: &mut egui_listing::ListingState, source: &dyn ListingSource) {
    use egui_listing::{XrefAvailability, XrefReply, XrefStatus};
    let Some(addr) = state.xrefs_popup().map(|popup| popup.addr) else { return };
    let version = source.version();
    state.invalidate_xrefs(version);
    let availability = source.xrefs_availability(addr);
    if availability == XrefAvailability::Ready && state.xrefs_status() == Some(&XrefStatus::Ready) {
        return;
    }
    let token = match state.xrefs_request() {
        Some(token) => token.clone(),
        None => {
            // Ошибка ждёт явного Retry; Stale восстанавливает Loading,
            // сохраняя прежние секции и scroll-id панели.
            if availability == XrefAvailability::Pending
                && matches!(state.xrefs_status(), Some(XrefStatus::Error(_)))
            {
                return;
            }
            let Ok(token) = state.refresh_xrefs_request(version) else { return };
            token
        }
    };
    if availability == XrefAvailability::Ready {
        let mut reply = XrefReply::default();
        source.xrefs_to(addr, &mut reply.to);
        if source.version() != version {
            state.invalidate_xrefs(source.version());
            return;
        }
        source.xrefs_from(addr, &mut reply.from);
        let current = source.version();
        // apply проверяет версию, scope и поколение; дрейф не публикует смесь.
        let _ = state.apply_xrefs_reply(&token, current, Ok(reply));
    }
}

/// Перекрёстные ссылки одного адреса, как их считает воркер: «на адрес»
/// (кто ссылается) и «из строки» (куда ведёт).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Xrefs {
    pub to: Vec<Xref>,
    pub from: Vec<Xref>,
}

/// Кэш перекрёстных ссылок образа по адресу.
pub(crate) type XrefCache = BTreeMap<u64, Xrefs>;

/// Имена данных образа, которые не выводятся из адреса: метки строк
/// (`aHelloWorld`, `aHello_0`) и имена структур rdex (`??_7Foo@@6B@`) — для
/// `Ctrl+G`. Автоимена с адресом (`dword_X`, `off_X`, `loc_X`) сюда не
/// входят: их адрес — в самом имени. Считает воркер (`Job::DataNames`) из
/// тех же запросов, что и листинг, — имя в строке и имя в `Ctrl+G` одно.
///
/// F14: и **все имена экспортов** (`ExportedSymbol::names`: главное и
/// псевдонимы слота) — `Ctrl+G` по псевдониму ведёт на адрес слота (строка
/// функций знает только главное имя), а переход по `mod!name` из C и
/// листинга ([`Self::export_named`]) связывает импорт с экспортом другой
/// вкладки по любому его имени.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct DataNames {
    /// По имени (точно, с регистром), для двоичного поиска.
    by_name: Vec<(Box<str>, u64)>,
    /// Имена экспортов (все имена каждого слота) → адрес, по имени.
    exports: Vec<(Box<str>, u64)>,
}

impl DataNames {
    /// `pairs` — метки данных, `exports` — имена экспортов; одно имя у
    /// нескольких адресов — меньший адрес.
    pub(crate) fn new(pairs: Vec<(Box<str>, u64)>, exports: Vec<(Box<str>, u64)>) -> Self {
        let sorted = |mut v: Vec<(Box<str>, u64)>| {
            v.sort_unstable();
            v.dedup_by(|a, b| a.0 == b.0);
            v
        };
        let exports = sorted(exports);
        let mut by_name = pairs;
        by_name.extend(exports.iter().cloned());
        Self { by_name: sorted(by_name), exports }
    }

    /// Адрес имени.
    pub(crate) fn lookup(&self, name: &str) -> Option<u64> {
        let i = self.by_name.binary_search_by(|(n, _)| (**n).cmp(name)).ok()?;
        Some(self.by_name[i].1)
    }

    /// Адрес экспорта с этим именем — любым именем слота; как у
    /// `GetProcAddress` по имени в `mod!name` — сначала точно, иначе без
    /// учёта регистра ASCII (как сверяет имена строк функций переход по
    /// импорту).
    pub(crate) fn export_named(&self, name: &str) -> Option<u64> {
        if let Ok(i) = self.exports.binary_search_by(|(n, _)| (**n).cmp(name)) {
            return Some(self.exports[i].1);
        }
        self.exports.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|&(_, a)| a)
    }
}

/// Источник строк листинга одного образа на один кадр.
pub(crate) struct DocSource<'a> {
    pub doc: &'a ListingDoc,
    /// Функции вкладки — для `resolve_symbol` (`main`, `main+0x10`).
    pub functions: &'a [FunctionRow],
    /// Версия имён/форм функций, в том числе промежуточных discovery-пачек.
    pub names_version: u64,
    /// LST-1: режим имён и язык — подсказка к имени функции.
    pub names: NameTips,
    /// Ход автоанализа `(сделано, всего)` — полоска внизу виджета.
    pub progress: Option<(u64, u64)>,
    /// Ответы воркера на `Job::Xrefs` для этого образа.
    pub xrefs: &'a XrefCache,
    /// Имена строк и структур для `Ctrl+G`; `None` — воркер ещё не ответил.
    pub data_names: Option<&'a DataNames>,
    /// MG-5: подсветка агента вкладки (`gui_highlight`) — отметка в поле
    /// строк кода и данных с этими адресами; `None` — подсветки нет.
    pub agent_marks: Option<&'a BTreeSet<u64>>,
    /// MCP-1: полоса агента вкладки — предложения, мигание изменённых
    /// агентом строк, подсказки «кто и когда»; `None` — ничего.
    pub lane: Option<&'a LaneMarks>,
}

/// MCP-1: что полоса агента рисует в листинге вкладки на этот кадр.
#[derive(Debug, Default)]
pub(crate) struct LaneMarks {
    /// Ревизия подсказок: меняется при каждой правке `hints`, без учёта мигания.
    pub hints_version: u64,
    /// Изменённые агентом строки, мигающие сейчас: адрес → цвет агента.
    pub flashing: BTreeMap<u64, egui::Color32>,
    /// Предложения агентов: адрес → цвет агента.
    pub suggested: BTreeMap<u64, egui::Color32>,
    /// Подсказка строки: адрес → «переименовано X в 12:03, было …».
    pub hints: BTreeMap<u64, String>,
}

/// LST-1: подсказка к ссылке на функцию — её прочие формы имени.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct NameTips {
    pub mode: vect_db::NameDisplay,
    pub loc: crate::i18n::Locale,
    /// LST-2: разрядность образа — операнд в машинном коде в подсказке над
    /// именем кадра; `0` — не известна (подсказки нет).
    pub bits: u32,
}

impl NameTips {
    /// Подсказка к токену со ссылкой на начало функции из `functions`
    /// (листинг и C). `false` — сказать нечего.
    pub(crate) fn hint(
        self,
        functions: &[FunctionRow],
        ctx: &egui_listing::LineContext<'_>,
        out: &mut egui_listing::Hint,
    ) -> bool {
        let Some(addr) = ctx.token.and_then(|t| t.symbol).map(|s| s.0) else { return false };
        self.function_hint(functions, addr, out)
    }

    /// Подсказка имени функции по адресу входа `addr` (листинг и панель C):
    /// формы имени в режиме имён; не функция или формы нет — `false`.
    pub(crate) fn function_hint(
        self,
        functions: &[FunctionRow],
        addr: u64,
        out: &mut egui_listing::Hint,
    ) -> bool {
        let Ok(i) = functions.binary_search_by_key(&addr, |r| r.addr) else { return false };
        let row = &functions[i];
        let tip = crate::vtable::name_tip(&row.name, row.forms.as_deref(), self.mode, self.loc);
        let Some(tip) = tip else { return false };
        out.title(row.shown(self.mode));
        for line in tip.lines() {
            out.push(egui_listing::HintKind::Text, line);
        }
        true
    }
}

/// Отметка подсветки агента в поле листинга: ромб цвета акцента — не
/// кружок закладки и не цвет пользователя.
fn agent_mark() -> LineMark {
    LineMark { color: crate::theme::accent(), glyph: Some('\u{25C6}') }
}

impl DocSource<'_> {
    /// Адрес, если он лежит внутри какой-нибудь секции документа.
    fn in_sections(&self, addr: u64) -> Option<u64> {
        self.doc.section_of(addr).map(|_| addr)
    }

    /// Имя функции (точно, с учётом регистра), метка строки или структуры
    /// ([`DataNames`]) или автоимя IDA с адресом — `sub_`/`loc_` кода,
    /// `off_`/`unk_`/`dword_`/… данных, `asc_` строки, `unwind_` — по адресу
    /// внутри секций.
    fn symbol_addr(&self, name: &str) -> Option<u64> {
        if let Some(row) = self.functions.iter().find(|r| r.is_named(name)) {
            return Some(row.addr);
        }
        if let Some(a) = self.data_names.and_then(|d| d.lookup(name)) {
            return Some(a);
        }
        let hex = AUTO_NAME_PREFIXES.iter().find_map(|p| name.strip_prefix(p))?;
        u64::from_str_radix(hex, 16).ok().and_then(|a| self.in_sections(a))
    }
}

/// Префиксы автоимён листинга, за которыми — адрес hex.
const AUTO_NAME_PREFIXES: [&str; 13] = [
    "sub_", "loc_", "off_", "unk_", "byte_", "word_", "dword_", "qword_", "tbyte_", "xmmword_",
    "ymmword_", "asc_", "unwind_",
];

/// Число из строки `Ctrl+G`: `0x…`, `…h`, голый hex.
fn parse_hex(text: &str) -> Option<u64> {
    let t = text.trim();
    let digits = t
        .strip_prefix("0x")
        .or_else(|| t.strip_prefix("0X"))
        .or_else(|| t.strip_suffix('h'))
        .or_else(|| t.strip_suffix('H'))
        .unwrap_or(t);
    if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(digits, 16).ok()
}

/// Host сохраняет переименование только стартов известных функций.
/// У прочих символов сохраняем текст, ссылки и подсветку, снимая edit role.
pub(crate) fn restrict_rename_tokens(line: &mut egui_listing::Line, functions: &[FunctionRow]) {
    use egui_listing::EditableRole;
    for token in line
        .prefix
        .iter_mut()
        .chain(line.mnemonic.iter_mut())
        .chain(line.operands.iter_mut())
        .chain(line.comment.iter_mut())
    {
        if token.editable == EditableRole::Label
            && !token.symbol.is_some_and(|symbol| {
                functions.binary_search_by_key(&symbol.0, |row| row.addr).is_ok()
            })
        {
            token.editable = EditableRole::None;
        }
    }
}

impl ListingSource for DocSource<'_> {
    fn line_count(&self) -> usize {
        self.doc.line_count()
    }

    fn build_line(&self, index: usize, out: &mut LineBuilder<'_>) {
        // Cow::Borrowed — быстрый путь (готовый чанк): клонировать обязательно.
        // Cow::Owned — pending-заглушка чанка, которого ещё нет: строку можно
        // забрать move-ом, экономя один клон SmolStr'ов внутри токенов.
        match self.doc.line(index) {
            Some(Cow::Borrowed(line)) => out.line_mut().clone_from(line),
            Some(Cow::Owned(line)) => *out.line_mut() = line,
            None => {}
        }
        restrict_rename_tokens(out.line_mut(), self.functions);
    }

    fn find_by_address(&self, addr: u64) -> Option<usize> {
        self.doc.line_of_addr(addr)
    }

    fn version(&self) -> u64 {
        let mut h = std::hash::DefaultHasher::new();
        self.doc.version().hash(&mut h);
        self.doc.generation().hash(&mut h);
        self.names_version.hash(&mut h);
        self.names.mode.hash(&mut h);
        (self.names.loc == crate::i18n::Locale::En).hash(&mut h);
        self.names.bits.hash(&mut h);
        self.lane.map_or(0, |lane| lane.hints_version).hash(&mut h);
        h.finish()
    }

    fn xrefs_availability(&self, addr: u64) -> egui_listing::XrefAvailability {
        if self.xrefs.contains_key(&addr) {
            egui_listing::XrefAvailability::Ready
        } else {
            egui_listing::XrefAvailability::Pending
        }
    }

    fn can_edit_comment(&self, index: usize) -> bool {
        // Только сохранённая строка элемента. Заглушки и служебные строки
        // не владеют пользовательским комментарием своего оценочного VA.
        // Поиск в дереве документа O(log чанков), без построения готовой строки.
        matches!(self.doc.line(index), Some(Cow::Borrowed(line))
            if line.address.is_some()
                && matches!(line.kind, LineKind::Instruction | LineKind::Data))
    }

    /// `main`, `main+0x10`, `main+10` (hex), `0x140001000`, `140001000h`,
    /// `140001000`, `sub_140001000`. Имена — точные, с регистром.
    fn resolve_symbol(&self, name: &str) -> Option<u64> {
        let name = name.trim();
        if name.is_empty() {
            return None;
        }
        // Имя целиком — раньше смещения: демангл бывает с `+`
        // (`Foo::operator+(int)`, LST-1).
        if let Some(a) = self.symbol_addr(name) {
            return Some(a);
        }
        if let Some((base, off)) = name.split_once('+') {
            let base = self.symbol_addr(base.trim())?;
            let off = parse_hex(off)?;
            return self.in_sections(base.checked_add(off)?);
        }
        parse_hex(name).and_then(|a| self.in_sections(a))
    }

    fn line_arrows(&self, visible: &VisibleLines, out: &mut Vec<JumpArrow>) {
        self.doc.extend_arrows_in(visible.lines.clone(), out);
    }

    fn function_header_line(&self, line: usize) -> Option<usize> {
        self.doc.function_header_before(line)
    }

    fn analysis_progress(&self) -> Option<(u64, u64)> {
        self.progress
    }

    /// MG-5: строка кода или данных с адресом из подсветки агента —
    /// отметка; заголовок функции и метка блока делят адрес с первой
    /// инструкцией, отметка у неё одной. Зовётся на видимые строки каждый
    /// кадр — смена подсветки видна без смены версии документа.
    ///
    /// MCP-1: строка, которую агент только что изменил, мигает кружком его
    /// цвета; предложение агента — стрелка его цвета; они главнее подсветки.
    fn line_mark(&self, index: usize) -> Option<LineMark> {
        let line = self.doc.line(index)?;
        if !matches!(line.kind, LineKind::Instruction | LineKind::Data) {
            return None;
        }
        let addr = line.address?;
        if let Some(lane) = self.lane {
            if let Some(&color) = lane.flashing.get(&addr) {
                return Some(LineMark { color, glyph: None });
            }
            if let Some(&color) = lane.suggested.get(&addr) {
                return Some(LineMark { color, glyph: Some('\u{25B6}') });
            }
        }
        self.agent_marks?.contains(&addr).then(agent_mark)
    }

    fn xrefs_to(&self, addr: u64, out: &mut Vec<Xref>) {
        out.clear();
        if let Some(x) = self.xrefs.get(&addr) {
            out.extend(x.to.iter().cloned());
        }
    }

    /// Готовый ответ authoritative, в том числе пустой; до ответа доступность Pending.
    fn xrefs_from(&self, addr: u64, out: &mut Vec<Xref>) {
        out.clear();
        if let Some(x) = self.xrefs.get(&addr) {
            out.extend(x.from.iter().cloned());
        }
    }

    fn hint(&self, ctx: &egui_listing::LineContext<'_>, out: &mut egui_listing::Hint) -> bool {
        let named = self.names.hint(self.functions, ctx, out) || self.names.frame_hint(ctx, out);
        // MCP-1: строка, которую менял агент, — кто, когда, что было.
        let lane = self.lane.zip(ctx.line.address).and_then(|(l, a)| l.hints.get(&a));
        if let Some(text) = lane {
            out.push(egui_listing::HintKind::Text, text.clone());
            return true;
        }
        // F21: строка данных с типом из карты данных — вид, тип, ступень и
        // доказательство rdex (только у строки элемента, не у продолжений).
        if !named
            && matches!(
                ctx.line.kind,
                egui_listing::LineKind::Data | egui_listing::LineKind::BlockLabel
            )
            && ctx.prev.is_none_or(|p| p.address != ctx.line.address)
            && let Some(tip) = ctx.line.address.and_then(|a| self.doc.tip_at(a))
        {
            let (title, lines) = crate::data_items::DataIndex::typed_tip(tip, self.names.loc);
            out.title(title);
            for (kind, l) in lines {
                out.push(kind, l);
            }
            return true;
        }
        named
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::listing_doc::{ChunkArrow, DocSection};
    use egui_listing::{ArrowKind, Line, LineKind, SymbolId, XrefKind};

    fn sec(name: &str, start: u64, end: u64) -> DocSection {
        DocSection { name: name.into(), start, end, executable: true }
    }

    fn row(name: &str, addr: u64) -> FunctionRow {
        FunctionRow {
            addr,
            rva: addr - 0x1_4000_0000,
            name: name.into(),
            bits: 64,
            unnamed: None,
            forms: None,
        }
    }

    fn rich_line() -> Line {
        let mut l = Line::default();
        LineBuilder::new(&mut l)
            .kind(LineKind::Instruction)
            .address(0x1_4000_1000)
            .segment(".text")
            .bytes(&[0xE8, 0x17, 0, 0, 0])
            .block_start()
            .mnemonic("call")
            .symbol_ref("busy", SymbolId(0x1_4000_101C), Some(0x1_4000_101C))
            .punct(", ")
            .keyword("short ")
            .label_ref("loc_140001010", SymbolId(0x1_4000_1010), 0x1_4000_1010)
            .comment("init");
        l
    }

    fn doc() -> ListingDoc {
        let mut d = ListingDoc::new(
            vec![
                sec(".text", 0x1_4000_1000, 0x1_4000_3000),
                sec(".data", 0x1_4000_3000, 0x1_4000_4000),
            ],
            "computing".into(),
        );
        let mut hdr = Line::default();
        LineBuilder::new(&mut hdr)
            .kind(LineKind::FunctionHeader)
            .address(0x1_4000_1000)
            .segment(".text")
            .label("main", SymbolId(0x1_4000_1000))
            .keyword(" proc near");
        let mut second = Line::default();
        LineBuilder::new(&mut second)
            .kind(LineKind::Instruction)
            .address(0x1_4000_1005)
            .segment(".text")
            .bytes(&[0x90])
            .mnemonic("nop");
        d.insert_chunk(
            0x1_4000_1000,
            vec![hdr, rich_line(), second],
            vec![ChunkArrow { from: 0x1_4000_1000, to: 0x1_4000_1005, kind: ArrowKind::Direct }],
        );
        d
    }

    #[test]
    fn build_line_preserves_stored_fields_and_applies_rename_permissions() {
        let d = doc();
        let cache = BTreeMap::new();
        let functions = [row("busy", 0x1_4000_101C)];
        let src = DocSource {
            doc: &d,
            functions: &functions,
            names_version: 0,
            names: NameTips::default(),
            progress: None,
            xrefs: &cache,
            data_names: None,
            agent_marks: None,
            lane: None,
        };
        let mut out = Line::default();
        // Мусор в скретче: builder чистит его сам.
        LineBuilder::new(&mut out).mnemonic("junk").register("rax");
        {
            let mut b = LineBuilder::new(&mut out);
            src.build_line(1, &mut b);
        }
        let mut expected = rich_line();
        expected
            .operands
            .iter_mut()
            .find(|t| t.symbol == Some(SymbolId(0x1_4000_1010)))
            .expect("block label")
            .editable = egui_listing::EditableRole::None;
        assert_eq!(out, expected);
        // Заглушка несчитанного чанка — с адресом начала чанка.
        let mut out = Line::default();
        {
            let mut b = LineBuilder::new(&mut out);
            src.build_line(3, &mut b);
        }
        assert_eq!(out.kind, LineKind::Comment);
        assert_eq!(out.address, Some(0x1_4000_2000));
        assert_eq!(out.comment.as_ref().map(|c| c.text.as_str()), Some("computing"));
        // За концом — строка остаётся пустой, без паники.
        let mut out = Line::default();
        {
            let mut b = LineBuilder::new(&mut out);
            src.build_line(src.line_count(), &mut b);
        }
        assert_eq!(out, Line::default());
    }

    /// MG-5: подсветка агента — отметка у строки кода с адресом из неё, не
    /// у заголовка функции с тем же адресом; без подсветки — ничего.
    #[test]
    fn the_agent_highlight_marks_code_lines_only() {
        let d = doc();
        let cache = BTreeMap::new();
        let marks = BTreeSet::from([0x1_4000_1000, 0x1_4000_1005]);
        let mut src = DocSource {
            doc: &d,
            functions: &[],
            names_version: 0,
            names: NameTips::default(),
            progress: None,
            xrefs: &cache,
            data_names: None,
            agent_marks: Some(&marks),
            lane: None,
        };
        assert_eq!(src.line_mark(0), None, "the header shares the address");
        assert_eq!(src.line_mark(1), Some(agent_mark()));
        assert_eq!(src.line_mark(2), Some(agent_mark()));
        assert_eq!(src.line_mark(src.line_count()), None, "past the end");
        src.agent_marks = None;
        assert_eq!(src.line_mark(1), None);
    }

    #[test]
    fn the_source_delegates_count_version_lookup_header_arrows_and_progress() {
        let d = doc();
        let cache = BTreeMap::new();
        let src = DocSource {
            doc: &d,
            functions: &[],
            names_version: 0,
            names: NameTips::default(),
            progress: Some((3, 10)),
            xrefs: &cache,
            data_names: None,
            agent_marks: None,
            lane: None,
        };
        // 3 посчитанные строки + оценки несчитанных чанков `.text` и `.data`.
        // Обе секции фикстуры исполняемые — оценка обеих по калиброванной
        // средней инструкции (после первого чанка с байтами `[0xE8,4×?]`+
        // `[0x90]`: avg = (5+1)/2 = 3).
        let code_chunk = crate::listing_doc::CHUNK.div_ceil(d.avg_insn_len()) as usize;
        assert_eq!(src.line_count(), 3 + code_chunk + code_chunk);
        let revision = src.version();
        assert_eq!(src.version(), revision, "source revision is stable");
        assert_eq!(src.find_by_address(0x1_4000_1002), Some(1), "inside the call");
        assert_eq!(src.find_by_address(0x1_4000_5000), None);
        assert_eq!(src.function_header_line(2), Some(0));
        assert_eq!(src.function_header_line(3 + code_chunk), None, "pending .data chunk");
        assert_eq!(src.analysis_progress(), Some((3, 10)));
        let mut arrows = Vec::new();
        let visible = VisibleLines { lines: 0..5, addresses: None };
        src.line_arrows(&visible, &mut arrows);
        assert_eq!(arrows, vec![JumpArrow { from_line: 1, to_line: 2, kind: ArrowKind::Direct }]);
    }

    #[test]
    fn xrefs_come_from_the_per_image_cache_and_are_empty_until_the_worker_answers() {
        let d = doc();
        let mut cache = BTreeMap::new();
        let mut out = vec![Xref { addr: 1, kind: XrefKind::Read, label: "stale".into() }];
        {
            let src = DocSource {
                doc: &d,
                functions: &[],
                names_version: 0,
                names: NameTips::default(),
                progress: None,
                xrefs: &cache,
                data_names: None,
                agent_marks: None,
                lane: None,
            };
            src.xrefs_to(0x1_4000_1000, &mut out);
            assert!(out.is_empty(), "nothing cached: the panel opens empty and fills later");
            src.xrefs_from(0x1_4000_1000, &mut out);
            assert!(out.is_empty());
        }
        cache.insert(
            0x1_4000_1000,
            Xrefs {
                to: vec![Xref { addr: 0x1_4000_2010, kind: XrefKind::Call, label: "f+10".into() }],
                from: vec![Xref {
                    addr: 0x1_4000_101C,
                    kind: XrefKind::Call,
                    label: "busy".into(),
                }],
            },
        );
        let src = DocSource {
            doc: &d,
            functions: &[],
            names_version: 0,
            names: NameTips::default(),
            progress: None,
            xrefs: &cache,
            data_names: None,
            agent_marks: None,
            lane: None,
        };
        src.xrefs_to(0x1_4000_1000, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(
            (out[0].addr, out[0].kind, out[0].label.as_str()),
            (0x1_4000_2010, XrefKind::Call, "f+10")
        );
        src.xrefs_from(0x1_4000_1000, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].addr, 0x1_4000_101C);
        src.xrefs_to(0x1_4000_1005, &mut out);
        assert!(out.is_empty(), "another address: its own entry or nothing");
    }

    /// Y верхних граней всех галлей-адресов кадра (`[сегмент:]hex`), по
    /// возрастанию. Шейпы могут лежать во вложенных `Shape::Vec`.
    fn address_rows(out: &egui::FullOutput) -> Vec<(f32, String)> {
        fn walk(s: &egui::Shape, acc: &mut Vec<(f32, String)>) {
            match s {
                egui::Shape::Vec(v) => v.iter().for_each(|s| walk(s, acc)),
                egui::Shape::Text(t) => {
                    let text = t.galley.text();
                    let hex = text.rsplit(':').next().unwrap_or(text);
                    if hex.len() == 16 && hex.bytes().all(|c| c.is_ascii_hexdigit()) {
                        acc.push((t.pos.y, text.to_owned()));
                    }
                }
                _ => {}
            }
        }
        let mut acc = Vec::new();
        for c in &out.shapes {
            walk(&c.shape, &mut acc);
        }
        acc.sort_by(|a, b| a.0.total_cmp(&b.0));
        acc
    }

    /// Регрессия (скриншот владельца, дамп ~1 ГБ, «Window.dll 110D6000»):
    /// переход далеко в документ из десятков миллионов строк рисовал по
    /// 2–8 строк на одном Y с пустыми полосами между группами. Каждая
    /// видимая строка обязана стоять на своём Y с шагом ровно `row_h` —
    /// и до прихода чанка (заглушки), и после.
    ///
    /// Причина — в `egui-listing`, не в документе: `ListingState::scroll_row`
    /// и Y строки (`Geometry::row_y`: `line as f32 * row_h - scroll_y`)
    /// считаются в f32 в координатах всего документа. На строке ≈ 69 M
    /// `line * 18` ≈ 1.25e9 px, шаг f32 там 128 px — строки ложатся группами
    /// по 7–8 на один Y, между группами пусто. Чанки не лечат: индекс строки
    /// остаётся тем же. Исправлено в egui-listing 2026-09-24 (`scroll_row`
    /// и геометрия строк в f64, отчёт в
    /// `../egui-custom-mods/docs/VECTRE-FEEDBACK.md`); тест — страж регрессии.
    #[test]
    fn a_far_jump_into_a_huge_document_paints_one_line_per_row() {
        // 264 МБ кода до цели: ≈ 69 M строк оценки (4 байта/строка) —
        // индекс строки за пределом точного целого в f32 (2^24).
        let mut d = ListingDoc::new(
            vec![
                DocSection {
                    name: "big".into(),
                    start: 0x0080_0000,
                    end: 0x1100_0000,
                    executable: true,
                },
                DocSection {
                    name: "Window.dll".into(),
                    start: 0x110D_6000,
                    end: 0x110D_C000,
                    executable: true,
                },
            ],
            "computing".into(),
        );
        let target = 0x110D_6000u64;
        assert!(d.line_of_addr(target).unwrap() > 1 << 26, "the jump lands past 2^26 lines");
        let cache = BTreeMap::new();
        let ctx = egui::Context::default();
        let input = || egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1000.0, 700.0),
            )),
            ..Default::default()
        };
        let mut state = egui_listing::ListingState::new();
        state.goto_address(target);
        let frame = |d: &ListingDoc, state: &mut egui_listing::ListingState| {
            let src = DocSource {
                doc: d,
                functions: &[],
                names_version: 0,
                names: NameTips::default(),
                progress: None,
                xrefs: &cache,
                data_names: None,
                agent_marks: None,
                lane: None,
            };
            let mut out = ctx.run_ui(input(), |ui| {
                crate::listing_pane::show(ui, 1, 64, &src, state);
            });
            // Текстур нет — дельты атласа применять некуда.
            out.textures_delta.clear();
            out
        };
        let row_h = crate::listing_pane::config(64).row_height(crate::listing_pane::FONT_SIZE);
        let check = |out: &egui::FullOutput, when: &str| {
            let rows = address_rows(out);
            assert!(rows.len() > 10, "{when}: too few rows painted: {}", rows.len());
            for w in rows.windows(2) {
                let dy = w[1].0 - w[0].0;
                assert!(
                    (dy - row_h).abs() < 0.5,
                    "{when}: rows {:?} and {:?} are {dy}px apart, want {row_h}",
                    w[0],
                    w[1]
                );
            }
        };
        // Кадр перехода + кадр, где виджет уже стоит на цели (заглушки).
        let _ = frame(&d, &mut state);
        let out = frame(&d, &mut state);
        check(&out, "pending chunk");
        // Приходит чанк цели: 1024 инструкции по 4 байта.
        let lines = (0..1024u64)
            .map(|i| {
                let mut l = Line::default();
                LineBuilder::new(&mut l)
                    .kind(LineKind::Instruction)
                    .address(target + i * 4)
                    .segment("Window.dll")
                    .bytes(&[0, 0, 0, 0])
                    .mnemonic("add");
                l
            })
            .collect();
        d.insert_chunk(target, lines, Vec::new());
        let _ = frame(&d, &mut state);
        let out = frame(&d, &mut state);
        check(&out, "chunk arrived");
    }

    #[test]
    fn resolve_symbol_knows_names_offsets_and_addresses() {
        let d = doc();
        let functions = [row("main", 0x1_4000_1000), row("sub_140001040", 0x1_4000_1040)];
        let cache = BTreeMap::new();
        let src = DocSource {
            doc: &d,
            functions: &functions,
            names_version: 0,
            names: NameTips::default(),
            progress: None,
            xrefs: &cache,
            data_names: None,
            agent_marks: None,
            lane: None,
        };
        assert_eq!(src.resolve_symbol("main"), Some(0x1_4000_1000));
        assert_eq!(src.resolve_symbol("main+0x10"), Some(0x1_4000_1010));
        assert_eq!(src.resolve_symbol("main+10"), Some(0x1_4000_1010), "offset is hex");
        assert_eq!(src.resolve_symbol("main + 10h"), Some(0x1_4000_1010));
        assert_eq!(src.resolve_symbol("sub_140001040"), Some(0x1_4000_1040));
        assert_eq!(src.resolve_symbol("sub_140001050"), Some(0x1_4000_1050), "sub_ by address");
        assert_eq!(src.resolve_symbol("dword_140003010"), Some(0x1_4000_3010), "data auto-name");
        assert_eq!(src.resolve_symbol("off_140009000"), None, "auto-name outside sections");
        assert_eq!(src.resolve_symbol("0x140001000"), Some(0x1_4000_1000));
        assert_eq!(src.resolve_symbol("140001000h"), Some(0x1_4000_1000));
        assert_eq!(src.resolve_symbol("140002000"), Some(0x1_4000_2000), "bare hex");
        assert_eq!(src.resolve_symbol("0x140009000"), None, "outside every section");
        assert_eq!(src.resolve_symbol("Main"), None, "case-sensitive");
        assert_eq!(src.resolve_symbol("nope"), None);
        assert_eq!(src.resolve_symbol("main+zz"), None);
        assert_eq!(src.resolve_symbol(""), None);
    }

    /// LST-1: `Ctrl+G` находит искажённое имя по любой форме — сырой,
    /// короткой, полной и имени для C; демангл с `+` — имя, не смещение.
    #[test]
    fn ctrl_g_knows_every_form_of_a_mangled_name() {
        let d = doc();
        let raw = "?GetBytesPerPixel@@YAHW4ETextureFormat@@H@Z";
        let plus = "??HFoo@@QEAA?AV0@H@Z";
        let functions = [
            FunctionRow::folded(0x1_4000_1000, 0x1_4000_0000, None, Some(raw)),
            FunctionRow::folded(0x1_4000_1040, 0x1_4000_0000, None, Some(plus)),
        ];
        let cache = BTreeMap::new();
        let src = DocSource {
            doc: &d,
            functions: &functions,
            names_version: 0,
            names: NameTips::default(),
            progress: None,
            xrefs: &cache,
            data_names: None,
            agent_marks: None,
            lane: None,
        };
        for name in [
            raw,
            "GetBytesPerPixel(ETextureFormat,int)",
            "int __cdecl GetBytesPerPixel(enum ETextureFormat,int)",
            "GetBytesPerPixel",
        ] {
            assert_eq!(src.resolve_symbol(name), Some(0x1_4000_1000), "{name}");
        }
        assert_eq!(src.resolve_symbol("GetBytesPerPixel+10"), Some(0x1_4000_1010));
        assert_eq!(src.resolve_symbol("Foo::operator+(int)"), Some(0x1_4000_1040));
    }

    /// F14: `Ctrl+G` по псевдониму экспорта (второе имя слота) — адрес
    /// слота; строка функций знает только главное имя. Имя строки функций
    /// побеждает имя экспорта; переход по импорту находит слот по любому
    /// имени, без учёта регистра, если точного нет.
    #[test]
    fn resolve_symbol_knows_every_name_of_an_export_slot() {
        let d = doc();
        let functions = [row("Alpha", 0x1_4000_1000)];
        let cache = BTreeMap::new();
        let names = DataNames::new(
            vec![("aHello".into(), 0x1_4000_3000)],
            vec![
                ("Alpha".into(), 0x1_4000_1000),
                ("Beta".into(), 0x1_4000_1000),
                ("main".into(), 0x1_4000_1040),
            ],
        );
        let src = DocSource {
            doc: &d,
            functions: &functions,
            names_version: 0,
            names: NameTips::default(),
            progress: None,
            xrefs: &cache,
            data_names: Some(&names),
            agent_marks: None,
            lane: None,
        };
        assert_eq!(src.resolve_symbol("Beta"), Some(0x1_4000_1000));
        assert_eq!(src.resolve_symbol("Beta+4"), Some(0x1_4000_1004));
        assert_eq!(src.resolve_symbol("Alpha"), Some(0x1_4000_1000));
        assert_eq!(src.resolve_symbol("aHello"), Some(0x1_4000_3000), "data labels stay");
        assert_eq!(src.resolve_symbol("beta"), None, "Ctrl+G is case-sensitive");
        assert_eq!(names.export_named("Beta"), Some(0x1_4000_1000));
        assert_eq!(names.export_named("BETA"), Some(0x1_4000_1000));
        assert_eq!(names.export_named("aHello"), None, "a data label is no export");
    }
}
