use super::*;
use egui_listing::{LineBuilder, LineKind, SymbolId};

/// UI-V-5: индекс, собранный за один проход по секциям, даёт те же
/// ключи и те же оценки высоты, что и прежний обход секций на чанк.
/// RV-H H4 (15): дерево строк отвечает как префиксные суммы.
#[test]
fn the_line_tree_matches_prefix_sums_under_updates() {
    let mut vals: Vec<usize> = (0..1000).map(|i| 1 + (i * 7919) % 97).collect();
    let mut t = LineTree::build(vals.iter().copied());
    let mut seed = 12345u64;
    let mut rnd = |m: usize| {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (seed >> 33) as usize % m
    };
    for _ in 0..500 {
        let si = rnd(vals.len());
        let new = 1 + rnd(300);
        t.replace(si, vals[si], new);
        vals[si] = new;
        let q = rnd(vals.len() + 1);
        assert_eq!(t.prefix(q), vals[..q].iter().sum::<usize>());
        let total: usize = vals.iter().sum();
        assert_eq!(t.total, total);
        let g = rnd(total);
        let want = vals
            .iter()
            .scan(0, |acc, v| {
                *acc += v;
                Some(*acc)
            })
            .position(|end| end > g);
        assert_eq!(t.find(g), want, "line {g}");
        assert_eq!(t.find(total), None);
    }
    assert_eq!(LineTree::build(std::iter::empty()).find(0), None);
}

/// RV-H H4 (15): у дампа из 20 000 регионов вставка чанка не
/// пересчитывает индекс (прежде — хвост индекса, 324k записей, 8 мс на
/// чанк), а секция адреса, строка-заглушка, доля скроллбара — двоичным
/// поиском и совпадают с прямым перебором.
#[test]
fn a_dump_index_takes_chunks_without_a_recount_and_finds_sections_by_search() {
    let sections: Vec<DocSection> = (0..20_000u64)
        .map(|i| {
            sec(
                &format!("r{i}"),
                0x1000_0000 + i * 0x2_0000,
                0x1000_0000 + i * 0x2_0000 + 0x1_0000,
                i % 10 == 0,
            )
        })
        .collect();
    let mut d = ListingDoc::new(sections.clone(), "…".into());
    // Калибровка: инструкции по 4 байта — средняя не меняется.
    let before = d.recounts;
    for i in 0..200u64 {
        let key = 0x1000_0000 + (i / 16) * 10 * 0x2_0000 + (i % 16) * CHUNK;
        d.insert_chunk(key, (0..50).map(|k| insn(key + k * 4, 4)).collect(), vec![]);
    }
    assert_eq!(d.recounts, before, "no full recount while the average holds");
    let naive_lines: usize = d.index.iter().map(|s| s.lines as usize).sum();
    assert_eq!(d.line_count(), naive_lines);
    for (n, s) in sections.iter().enumerate().step_by(997) {
        assert_eq!(d.section_of(s.start).map(|x| &x.name), Some(&s.name));
        assert_eq!(d.section_of(s.end - 1).map(|x| &x.name), Some(&s.name));
        assert!(d.section_of(s.end).is_none(), "the hole after region {n}");
        let f = d.fraction_of(s.start + 0x10);
        assert!(
            (f - (n as f32 * 0x1_0000 as f32 + 16.0) / (20_000.0 * 0x1_0000 as f32)).abs() < 1e-4
        );
        assert_eq!(
            d.fraction_of(s.end + 0x10),
            d.fraction_of(s.end),
            "a hole reads as the next start"
        );
        let a = d.addr_at_fraction(d.fraction_of(s.start + 0x8000)).expect("addr");
        assert_eq!(d.section_of(a).map(|x| &x.name), Some(&s.name));
        let line = d.line_of_addr(s.start).expect("line");
        assert_eq!(d.line(line).and_then(|l| l.address), Some(s.start));
    }
    assert_eq!(d.next_key(0x1000_0000 + 0xF000), Some(0x1002_0000), "over the hole");
}

/// Битый PE с перекрывающимися секциями: начало второй сдвигается за
/// конец первой — двоичный поиск секции адреса остаётся верным.
#[test]
fn overlapping_sections_are_clipped_to_stay_disjoint() {
    let d = ListingDoc::new(
        vec![
            sec("a", 0x1000, 0x3000, true),
            sec("b", 0x2000, 0x5000, false),
            sec("c", 0x2800, 0x2900, false),
        ],
        "…".into(),
    );
    let names: Vec<_> = d.sections().iter().map(|s| (s.name.as_str(), s.start, s.end)).collect();
    assert_eq!(names, [("a", 0x1000, 0x3000), ("b", 0x3000, 0x5000)]);
    assert_eq!(d.section_of(0x2800).map(|s| s.name.as_str()), Some("a"));
    assert_eq!(d.section_of(0x3000).map(|s| s.name.as_str()), Some("b"));
}

#[test]
fn the_one_pass_index_matches_the_per_chunk_estimate() {
    let sections = vec![
        sec(".text", 0x1000, 0x5800, true),
        sec(".rdata", 0x5800, 0x7123, false),
        sec(".data", 0x9000, 0x9010, false),
        sec(".tls", 0x9010, 0x9400, true),
    ];
    let doc = ListingDoc::new(sections.clone(), "…".into());
    let mut keys = Vec::new();
    let mut k = doc.first_key();
    while let Some(key) = k {
        keys.push(key);
        k = doc.next_key(key);
    }
    let got: Vec<u64> = doc.index.iter().map(|s| s.key).collect();
    assert_eq!(got, keys, "same chunks in the same order");
    for (avg, avg_data) in [(1u64, 16u64), (3, 5), (4, 16), (7, 1)] {
        for span in &doc.index {
            assert_eq!(
                span.estimate(avg, avg_data),
                estimated_lines(&sections, span.key, avg, avg_data),
                "chunk {:#x} avg {avg}",
                span.key
            );
        }
    }
}

fn sec(name: &str, start: u64, end: u64, exec: bool) -> DocSection {
    DocSection { name: name.into(), start, end, executable: exec }
}

fn insn(addr: u64, len: usize) -> Line {
    let mut l = Line::default();
    LineBuilder::new(&mut l)
        .kind(LineKind::Instruction)
        .address(addr)
        .segment(".text")
        .bytes(&vec![0x90; len])
        .mnemonic("nop");
    l
}

fn header(addr: u64) -> Line {
    let mut l = Line::default();
    LineBuilder::new(&mut l)
        .kind(LineKind::FunctionHeader)
        .address(addr)
        .segment(".text")
        .label(&format!("sub_{addr:X}"), SymbolId(addr))
        .keyword(" proc near");
    l
}

fn data(addr: u64, len: usize) -> Line {
    let mut l = Line::default();
    LineBuilder::new(&mut l)
        .kind(LineKind::Data)
        .address(addr)
        .segment(".data")
        .bytes(&vec![0; len])
        .mnemonic("db");
    l
}

/// `.text` в двух чанках, дыра, `.data` в одном.
fn doc() -> ListingDoc {
    ListingDoc::new(
        vec![sec(".data", 0x3000, 0x4000, false), sec(".text", 0x1000, 0x3000, true)],
        "computing".into(),
    )
}

#[test]
fn chunk_keys_walk_sections_and_skip_holes() {
    let d = ListingDoc::new(
        vec![sec(".text", 0x1000, 0x3000, true), sec(".data", 0x9000, 0xa000, false)],
        String::new(),
    );
    assert_eq!(d.first_key(), Some(0x1000));
    assert_eq!(d.next_key(0x1000), Some(0x2000));
    assert_eq!(d.next_key(0x2000), Some(0x9000), "the hole 0x3000..0x9000 is skipped");
    assert_eq!(d.next_key(0x9000), None);
    assert_eq!(d.chunk_range(0x5000), None);
}

/// Оценка числа строк для несчитанного чанка данных — константна
/// (16 байт/строка). Для кода — считается динамически по текущему
/// [`ListingDoc::avg_insn_len`], поэтому в тестах вычисляется рядом.
const DATA_CHUNK: usize = (CHUNK / DATA_BYTES_PER_LINE) as usize;

fn code_chunk_at(d: &ListingDoc) -> usize {
    // `estimated_lines` использует `div_ceil` — здесь тоже, иначе оценки
    // соседа и хвоста разъезжаются на единицу при неделимом avg (например,
    // 4096 / 3 = 1365.33 ⇒ 1366).
    CHUNK.div_ceil(d.avg_insn_len().max(1)) as usize
}

#[test]
fn the_global_index_estimates_a_pending_chunk_from_its_span() {
    let mut d = doc();
    // На старте калибровки нет — оценка идёт с базовой `AVG_INSN_LEN`.
    assert_eq!(d.avg_insn_len(), AVG_INSN_LEN);
    let code0 = code_chunk_at(&d);
    assert_eq!(
        d.line_count(),
        code0 * 2 + DATA_CHUNK,
        "two code chunks and one data chunk, all pending",
    );
    let p = d.line(code0).expect("pending line");
    assert_eq!(p.kind, LineKind::Comment);
    assert_eq!(p.address, Some(0x2000), "the first line of a chunk carries its start");
    assert_eq!(p.comment.as_ref().map(|c| c.text.as_str()), Some("computing"));
    let step = d.avg_insn_len();
    assert_eq!(
        d.line(code0 + 4).unwrap().address,
        Some(0x2000 + 4 * step),
        "inside a pending chunk the address is estimated by the same average",
    );

    d.insert_chunk(0x1000, vec![header(0x1000), insn(0x1000, 2), insn(0x1002, 2)], vec![]);
    // Чанк калибрует: 2 инструкции по 2 байта → avg = 2.
    assert_eq!(d.avg_insn_len(), 2, "calibrated to the inserted chunk");
    let code1 = code_chunk_at(&d);
    assert_eq!(
        d.line_count(),
        3 + code1 + DATA_CHUNK,
        "Σ over chunks: the computed one is exact, the rest estimated with the new avg",
    );
    assert_eq!(d.line(0).unwrap().kind, LineKind::FunctionHeader);
    assert_eq!(d.line(2).unwrap().address, Some(0x1002));
    assert_eq!(d.line(3).unwrap().address, Some(0x2000), "pending after the computed chunk");
    assert_eq!(d.line(3 + code1).unwrap().address, Some(0x3000));
    assert!(d.line(3 + code1 + DATA_CHUNK).is_none());

    d.insert_chunk(0x3000, vec![data(0x3000, 16)], vec![]);
    assert_eq!(d.line_count(), 3 + code1 + 1);
    assert_eq!(d.line(3 + code1).unwrap().kind, LineKind::Data);
}

#[test]
fn an_evicted_chunk_keeps_its_known_line_count_so_neighbours_do_not_shift() {
    // Прокрутка в самый низ и обратно: чанк был посчитан, потом уехал
    // из LRU. При возврате его число строк должно совпасть с фактом,
    // иначе индексы соседей уплывут и виджет прыгнет по адресу.
    let mut d = ListingDoc::new(
        vec![sec(".text", 0x0, CHUNK * (CHUNK_CACHE as u64 + 4), true)],
        String::new(),
    );
    // Первый чанк с 800 инструкциями (нетипичный размер, оценка так не
    // считала бы): вставили, замерили `line_of_addr` на его последнем
    // адресе.
    let lines: Vec<Line> = (0..800).map(|i| insn(i * 5, 5)).collect();
    d.insert_chunk(0, lines, vec![]);
    let last_line_before = d.line_of_addr(4090).unwrap();
    // Заставим его вытеснить: наливаем ещё `CHUNK_CACHE + 1` полных чанков.
    for i in 1..=(CHUNK_CACHE as u64 + 1) {
        d.insert_chunk(i * CHUNK, full_chunk(i * CHUNK), vec![]);
    }
    assert!(!d.has_chunk(0), "the first chunk was evicted");
    // После вытеснения `line_of_addr` того же адреса должен вернуть тот
    // же номер строки — оценка живёт в `known_lines`.
    let last_line_after = d.line_of_addr(4090).unwrap();
    assert_eq!(
        last_line_before, last_line_after,
        "an evicted chunk's line count must survive: indices of its lines are stable",
    );
}

#[test]
fn the_first_chunk_calibrates_the_document_and_further_chunks_barely_move_it() {
    // Бегунок прокрутки читает `line_count()`. Пока калибровки нет,
    // первый исполняемый чанк может заметно сдвинуть высоту (базовая
    // оценка не совпала с правдой образа) — это разовое событие. Но
    // **после** калибровки прибытие соседнего чанка того же образа
    // (те же ~3 байта на инструкцию) сдвигает высоту на проценты, а не
    // в разы: в этом и был визуальный «разъезд» листинга при прокрутке.
    let mut d = doc();
    // Один общий образец: 4096 байт по 3 байта на инструкцию.
    let make = |base: u64| -> Vec<Line> { (0..CHUNK / 3).map(|i| insn(base + i * 3, 3)).collect() };
    // Первый чанк калибрует средний. Дрейф — как получится: это шаг
    // сходимости, не регресс.
    d.insert_chunk(0x1000, make(0x1000), vec![]);
    assert_eq!(d.avg_insn_len(), 3, "calibrated by the first chunk");
    // Второй чанк того же образа приходит — оценка уже точная, дрейф
    // считаем на нём.
    let before = d.line_count();
    d.insert_chunk(0x2000, make(0x2000), vec![]);
    let after = d.line_count();
    let drift = (after as f64 - before as f64).abs() / before as f64;
    assert!(drift < 0.05, "post-calibration drift {drift:.3} ({before} -> {after})");
}

#[test]
fn line_of_addr_resolves_inside_an_instruction_and_none_outside_every_section() {
    let mut d = doc();
    d.insert_chunk(0x1000, vec![header(0x1000), insn(0x1000, 5), insn(0x1005, 2)], vec![]);
    // 2 инструкции: 5 и 2 байта → калиброванная средняя = 3.
    assert_eq!(d.avg_insn_len(), 3);
    let step = d.avg_insn_len();
    let code = code_chunk_at(&d);
    assert_eq!(d.line_of_addr(0x1000), Some(0), "an exact address lands on its first line");
    assert_eq!(d.line_of_addr(0x1003), Some(1), "inside the first instruction");
    assert_eq!(d.line_of_addr(0x1005), Some(2));
    assert_eq!(d.line_of_addr(0x1006), Some(2), "inside the second instruction");
    assert_eq!(d.line_of_addr(0x1fff), Some(2), "past the last line: the line covering it");
    assert_eq!(d.line_of_addr(0x2000), Some(3), "the first line of the pending chunk");
    assert_eq!(
        d.line_of_addr(0x2000 + 8 * step),
        Some(3 + 8),
        "inside a pending chunk the line is estimated by the same average",
    );
    assert_eq!(d.line_of_addr(0x3fff), Some(3 + code + DATA_CHUNK - 1));
    assert_eq!(d.line_of_addr(0x4000), None, "end of the last section is outside");
    assert_eq!(d.line_of_addr(0x0800), None, "before every section");
    assert_eq!(d.line_of_addr(0x5000), None);
}

#[test]
fn the_version_bumps_on_insert_evict_and_clear_and_never_repeats() {
    let mut d = ListingDoc::new(
        vec![sec("big", 0x0, CHUNK * (CHUNK_CACHE as u64 + 4), true)],
        String::new(),
    );
    let mut seen = vec![d.version()];
    for i in 0..(CHUNK_CACHE as u64 + 2) {
        d.insert_chunk(i * CHUNK, full_chunk(i * CHUNK), vec![]);
        seen.push(d.version());
    }
    assert!(!d.has_chunk(0), "the first chunk was evicted");
    d.clear_chunks();
    // `clear_chunks` сбрасывает и `known_lines`, и калибровку — оценка
    // возвращается к базовой `AVG_INSN_LEN`.
    assert_eq!(d.avg_insn_len(), AVG_INSN_LEN);
    seen.push(d.version());
    let code = code_chunk_at(&d);
    assert_eq!(
        d.line_count(),
        (CHUNK_CACHE + 4) * code,
        "everything pending again, each chunk back to its estimate",
    );
    for w in seen.windows(2) {
        assert!(w[1] > w[0], "monotonic: {w:?}");
    }
}

#[test]
fn patch_line_comment_updates_the_line_and_bumps_version_immediately() {
    // Виджет `egui-listing` кэширует построенные строки между кадрами и
    // спрашивает `build_line` заново только на смене `version()`. Правка
    // комментария обязана поднять версию сразу, иначе на экране висит
    // старый текст до прихода нового чанка от воркера.
    let mut d = doc();
    d.insert_chunk(0x1000, vec![header(0x1000), insn(0x1000, 2), insn(0x1002, 2)], vec![]);
    let v0 = d.version();
    // Строка адреса — в чанке: комментарий переписан, версия растёт.
    assert!(d.patch_line_comment(0x1002, "note"));
    assert!(d.version() > v0);
    let line = d.line(2).expect("the instruction line");
    assert_eq!(line.comment.as_ref().map(|c| c.text.as_str()), Some("note"));
    // Строка адреса — в несчитанном чанке: только бамп версии, без паники.
    let v1 = d.version();
    assert!(!d.patch_line_comment(0x2000, "later"));
    assert!(d.version() > v1);
}

#[test]
fn function_header_before_crosses_a_chunk_boundary_but_not_a_section() {
    let mut d = doc();
    d.insert_chunk(0x2000, vec![insn(0x2000, 2), insn(0x2002, 2)], vec![]);
    let at_2002 = d.line_of_addr(0x2002).unwrap();
    assert_eq!(
        d.function_header_before(at_2002),
        None,
        "the previous chunk is not computed: nothing to say"
    );
    d.insert_chunk(0x1000, vec![header(0x1000), insn(0x1000, 2), insn(0x1002, 2)], vec![]);
    let at_2002 = d.line_of_addr(0x2002).unwrap();
    assert_eq!(d.function_header_before(at_2002), Some(0), "found across the chunk border");
    assert_eq!(d.function_header_before(0), Some(0), "a header is its own header");
    d.insert_chunk(0x3000, vec![data(0x3000, 16)], vec![]);
    let in_data = d.line_of_addr(0x3000).unwrap();
    assert_eq!(d.function_header_before(in_data), None, ".data does not inherit .text's header");
}

#[test]
fn arrows_in_maps_addresses_to_lines_and_drops_ends_in_uncomputed_chunks() {
    let mut d = doc();
    d.insert_chunk(
        0x1000,
        vec![header(0x1000), insn(0x1000, 2), insn(0x1002, 2), insn(0x1004, 2)],
        vec![
            ChunkArrow { from: 0x1002, to: 0x1000, kind: ArrowKind::Loop },
            ChunkArrow { from: 0x1004, to: 0x2004, kind: ArrowKind::Conditional },
        ],
    );
    let arrows = d.arrows_in(0..d.line_count());
    assert_eq!(
        arrows,
        vec![JumpArrow { from_line: 2, to_line: 1, kind: ArrowKind::Loop }],
        "the loop points at the instruction, not the header; the cross-chunk one is dropped"
    );
    d.insert_chunk(0x2000, vec![insn(0x2000, 4), insn(0x2004, 2)], vec![]);
    let arrows = d.arrows_in(0..d.line_count());
    assert_eq!(arrows.len(), 2);
    assert!(arrows.contains(&JumpArrow { from_line: 3, to_line: 5, kind: ArrowKind::Conditional }));
    assert!(d.arrows_in(6..7).is_empty(), "a range touching neither end sees nothing");
    assert_eq!(d.arrows_in(5..6).len(), 1, "the target row alone still shows the arrow");
}

#[test]
fn an_empty_computed_chunk_still_reads_as_its_stub_line() {
    // Пустой посчитанный чанк занимает одну строку индекса — и `line()`
    // должна её отдать, а не `None`: виджет спрашивает каждую строку
    // `0..line_count()`. Соседи оценены по актуальному `avg_insn_len`
    // (пустой чанк калибровку не меняет — в нём нет инструкций).
    let mut d = doc();
    d.insert_chunk(0x2000, vec![], vec![]);
    assert!(d.has_chunk(0x2000));
    let code = code_chunk_at(&d);
    assert_eq!(d.line_count(), code + 1 + DATA_CHUNK, "the empty chunk is one line");
    let l = d.line(code).expect("the stub of an empty computed chunk");
    assert_eq!(l.kind, LineKind::Comment);
    assert_eq!(l.address, Some(0x2000));
    assert_eq!(d.line_of_addr(0x2010), Some(code));
}

fn block_label(addr: u64) -> Line {
    let mut l = Line::default();
    LineBuilder::new(&mut l)
        .kind(LineKind::BlockLabel)
        .address(addr)
        .segment(".text")
        .block_start()
        .block_label(&format!("loc_{addr:X}"), SymbolId(addr))
        .punct(":");
    l
}

#[test]
fn a_block_label_and_its_instruction_share_an_address_goto_and_arrows_land_on_the_label() {
    // Правило разрешения адреса с несколькими строками: `line_of_addr`
    // (goto / курсор / `find_by_address`) — первая строка адреса, то есть
    // заголовок функции или метка блока перед инструкцией (как в IDA:
    // переход на `loc_X` ставит курсор на строку `loc_X:`). Стрелки —
    // тоже на метку (полоса блока начинается с неё), а при заголовке
    // функции без метки — на инструкцию, не на `proc near`.
    let mut d = doc();
    d.insert_chunk(
        0x1000,
        vec![
            header(0x1000),
            insn(0x1000, 2),
            insn(0x1002, 2),
            block_label(0x1004),
            insn(0x1004, 2),
            insn(0x1006, 2),
        ],
        vec![
            ChunkArrow { from: 0x1002, to: 0x1004, kind: ArrowKind::Conditional },
            ChunkArrow { from: 0x1006, to: 0x1000, kind: ArrowKind::Loop },
        ],
    );
    assert_eq!(d.line_of_addr(0x1000), Some(0), "the header is the first line of 0x1000");
    assert_eq!(d.line_of_addr(0x1004), Some(3), "the label is the first line of 0x1004");
    assert_eq!(d.line_of_addr(0x1005), Some(4), "inside the instruction: its line");
    let mut arrows = d.arrows_in(0..d.line_count());
    arrows.sort_by_key(|a| a.from_line);
    assert_eq!(
        arrows,
        vec![
            JumpArrow { from_line: 2, to_line: 3, kind: ArrowKind::Conditional },
            JumpArrow { from_line: 5, to_line: 1, kind: ArrowKind::Loop },
        ]
    );
}

#[test]
fn chunks_for_lines_asks_for_uncomputed_chunks_in_the_range_plus_one_neighbour_each_side() {
    // Пять чанков: `.text` 0x1000..0x5000 и `.data` 0x9000..0xa000.
    let mut d = ListingDoc::new(
        vec![sec(".text", 0x1000, 0x5000, true), sec(".data", 0x9000, 0xa000, false)],
        "computing".into(),
    );
    // Всё несчитано: оценка кода — по базовой `AVG_INSN_LEN`. Строки
    // внутри второго чанка → он сам плюс соседи 0x1000 и 0x3000.
    let code0 = code_chunk_at(&d);
    assert_eq!(d.chunks_for_lines(code0..code0 + 2), vec![0x1000, 0x2000, 0x3000]);
    // Посчитанные не просятся, даже как соседи. Оба чанка калибруют
    // avg = 2 → соседние оценки пересчитываются.
    d.insert_chunk(0x2000, (0..4).map(|i| insn(0x2000 + i * 2, 2)).collect(), vec![]);
    d.insert_chunk(0x1000, vec![insn(0x1000, 2)], vec![]);
    let code = code_chunk_at(&d);
    // Строки: 0 → 0x1000; 1..5 → 0x2000; 5.. → 0x3000 (оценка), далее
    // 0x4000 и 0x9000.
    assert_eq!(d.chunks_for_lines(1..3), vec![0x3000], "only the uncomputed neighbour");
    assert_eq!(d.chunks_for_lines(5..6), vec![0x3000, 0x4000], "the chunk and its neighbour");
    assert_eq!(
        d.chunks_for_lines(5 + code..6 + code),
        vec![0x3000, 0x4000, 0x9000],
        "the next estimated chunk and both neighbours",
    );
    assert_eq!(
        d.chunks_for_lines(5 + 2 * code..6 + 2 * code),
        vec![0x4000, 0x9000],
        "the hole is not a chunk",
    );
    assert!(d.chunks_for_lines(0..1).is_empty(), "the one neighbour (0x2000) is computed");
    let end = d.line_count();
    assert!(d.chunks_for_lines(end + 10..end + 20).is_empty(), "past the end: nothing");
    assert!(d.chunks_for_lines(3..3).is_empty(), "an empty range asks for nothing");
}

#[test]
fn scrollbar_fraction_ignores_holes_between_sections() {
    let d = ListingDoc::new(
        vec![sec(".text", 0x1000, 0x2000, true), sec(".data", 0x9000, 0xa000, false)],
        String::new(),
    );
    assert_eq!(d.fraction_of(0x1000), 0.0);
    assert!((d.fraction_of(0x9000) - 0.5).abs() < 1e-6, "second section starts at the middle");
    assert_eq!(d.addr_at_fraction(0.0), Some(0x1000));
    assert_eq!(d.addr_at_fraction(0.5), Some(0x9000));
    assert_eq!(d.addr_at_fraction(1.0), Some(0x9fff));
    assert_eq!(
        d.fraction_of(0x5000),
        0.5,
        "an address in the hole reads as the next section start"
    );
}

#[test]
fn the_cache_evicts_the_oldest_chunk() {
    let mut d = ListingDoc::new(
        vec![sec("big", 0x0, CHUNK * (CHUNK_CACHE as u64 + 4), true)],
        String::new(),
    );
    for i in 0..(CHUNK_CACHE as u64 + 2) {
        d.insert_chunk(i * CHUNK, full_chunk(i * CHUNK), vec![]);
    }
    assert!(!d.has_chunk(0), "the first chunk was evicted");
    assert!(d.has_chunk(CHUNK * 2));
    assert!(d.has_chunk(CHUNK * (CHUNK_CACHE as u64 + 1)));
}

/// Чанк кода в 4-байтовых инструкциях целиком: `CACHE_LINES /
/// CHUNK_CACHE` строк — `CHUNK_CACHE` таких чанков заполняют бюджет.
fn full_chunk(key: u64) -> Vec<Line> {
    (0..CHUNK / 4).map(|i| insn(key + i * 4, 4)).collect()
}

/// RV-H H4 (7): чанки в одну строку (нулевой регион) не вытесняют друг
/// друга, пока строк меньше бюджета; был предел 64 чанка — экран из
/// 60 строк и запас просили по кругу каждый кадр.
#[test]
fn one_line_chunks_fill_a_screen_and_the_requests_stop() {
    assert_eq!(CHUNK / 4 * CHUNK_CACHE as u64, CACHE_LINES as u64);
    let mut d = ListingDoc::new(vec![sec(".bss", 0, 64 << 20, false)], String::new());
    let mut asked = Vec::new();
    for _ in 0..600 {
        let visible = 1000..1060;
        d.touch_lines(940..1120);
        let mut keys = d.chunks_for_lines(visible);
        keys.truncate(16);
        keys.extend(d.chunks_for_lines(940..1120).into_iter().take(4));
        asked.push(keys.len());
        for k in keys {
            d.insert_chunk(k, vec![data(k, 0x1000)], vec![]);
        }
    }
    assert_eq!(asked[500..].iter().sum::<usize>(), 0, "steady: nothing asked again: {asked:?}");
    assert!(asked.iter().sum::<usize>() < 2_000, "asked {}", asked.iter().sum::<usize>());
}

/// RV-H H4 (7): видимый чанк, вставленный давно, переживает поток новых
/// — вытесняется давно не виденный.
#[test]
fn a_touched_visible_chunk_outlives_newer_ones() {
    let n = CHUNK_CACHE as u64 + 8;
    let mut d = ListingDoc::new(vec![sec(".text", 0, CHUNK * n, true)], String::new());
    d.insert_chunk(0, full_chunk(0), vec![]);
    d.insert_chunk(CHUNK, full_chunk(CHUNK), vec![]);
    let first = d.line_of_addr(0).unwrap();
    for i in 2..n {
        d.touch_lines(first..first + 10);
        d.insert_chunk(i * CHUNK, full_chunk(i * CHUNK), vec![]);
    }
    assert!(d.has_chunk(0), "on screen all along");
    assert!(!d.has_chunk(CHUNK), "inserted early and never seen again");
    assert!(d.cached_lines <= CACHE_LINES);
}

#[test]
fn document_generations_are_unique_across_creation_and_clear_without_changing_version_rules() {
    let mut first = ListingDoc::new(Vec::new(), "…".into());
    let mut second = ListingDoc::new(Vec::new(), "…".into());
    let original = first.generation();
    assert_ne!(original, second.generation());
    assert_eq!(first.version(), second.version());
    let version = first.version();
    first.clear_chunks();
    assert!(first.generation() > second.generation());
    assert_eq!(first.version(), version + 1);
    second.clear_chunks();
    assert!(second.generation() > first.generation());
    let recreated = ListingDoc::new(Vec::new(), "…".into());
    assert!(recreated.generation() > second.generation());
}

#[test]
fn exhausted_generation_allocator_refuses_without_wrapping() {
    let counter = AtomicU64::new(u64::MAX - 1);
    assert_eq!(allocate_generation(&counter), u64::MAX - 1);
    assert!(std::panic::catch_unwind(|| allocate_generation(&counter)).is_err());
    assert_eq!(counter.load(Ordering::Relaxed), u64::MAX);
}
