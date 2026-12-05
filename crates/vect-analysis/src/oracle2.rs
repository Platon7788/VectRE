//! Сравнение оракула 2: одна функция, два исполнителя — Low через
//! `Machine::run`, SSA через `Machine::run_ssa`, — одно начальное состояние,
//! сравнение всего, кроме флагов (спек §7.2).
//!
//! Флаги не сравниваются сознательно: по ABI они мертвы на выходе, и DCE их
//! не сохраняет. Всё остальное — `Stop` вместе с адресом ухода, общие
//! регистры по маске режима, xmm, страница целиком — обязано совпасть
//! побайтно.
//!
//! Одно сравнение на двоих: харнесс синтетики (`tests/oracle2/mod.rs`
//! этого крейта) и ворота-корпус `vectre ssa-census` в `vect-cli` зовут
//! [`compare_one`] — а не держат по копии, которые разошлись бы первой же
//! правкой. Лежит здесь, а не в `vect-vir-interp`, потому что состояние
//! кладётся в машину по раскладке регистрового файла x86 (`vect-lift`),
//! а исполнитель о ней не знает — и знать не должен.
//!
//! Память, которой нет ни у образа, ни у состояния, — **ленивая** (рулинг
//! B0-R3, [`Machine::set_lazy_memory`]): байт по неизвестному адресу обе
//! машины выдумывают одинаково (`clobber::synthetic_mem`), запись туда идёт
//! в оверлей. Оракул 2 проверяет Low ≡ SSA, а не Low ≡ процессор: раз обе
//! стороны видят одни и те же байты, равенство остаётся содержательным, и
//! функция проверяется целиком, а не до первого указателя, которого никто
//! не знает. Верность процессору — дело оракула 1, и там ленивой памяти
//! нет. Ставит флаг только [`seed_machine`].
//!
//! Память образа — [`ImageMap`]: секции как сегменты машины
//! ([`vect_vir_interp::Segment`]). С ней функция настоящего образа читает
//! свои глобалы и константы, а не отказывает `unmapped memory` на первом
//! же из них; без неё (`None`) машина видит только страницу `DATA`, как у
//! синтетики. Этот крейт не знает форматов образов — `ImageMap` из
//! `vect_image::Image` строит сам `vect-image` (`impl From<&Image>`), а
//! здесь есть только [`ImageMap::from_segments`].

use vect_ir::{ImageHashMap, ImageHashSet, OpCode, SsaFunc, Varnode};
use vect_lift::x86::regfile;
use vect_vir_interp::states::{self, DATA, PAGE, State};
use vect_vir_interp::{InterpError, Machine, Segment, Stop};

use crate::LiftedFunc;

/// Стек внутри отображённой страницы: `push`, `call` и `ret` законны.
pub const STACK: u64 = DATA + 0x800;

/// Лежит ли `at` ниже указателя стека на входе ([`STACK`]) — в кадре самой
/// функции и её вызовов. После возврата это мёртвая память по ABI: указатель
/// стека вызывающего стоит не ниже `STACK`, и ни вызывающий, ни прерывание
/// эти байты как значения не читают. Значение, записанное туда и прочитанное
/// снова до возврата, уже сказалось на наблюдаемом (возврат, аргументы
/// выше `STACK`, глобалы), так что сверка без этих байтов ничего не теряет.
/// Сравнения, где одна сторона законно не пишет мёртвое (High выбрасывает
/// записи исходящих аргументов и адреса возврата —
/// `vect_decomp::frame_dead::store_dead`), смотрят только на остальную
/// память ([`observable_overlay`]). Кадр крупнее страницы (`luaV_execute`
/// x64 /Od) уходит ниже [`DATA`] — граница по `STACK`, а не по странице:
/// ниже `STACK` нет ни образа, ни данных состояний. Low против SSA пишут
/// одно и то же и сравниваются целиком.
#[must_use]
pub fn in_dead_frame(at: u64) -> bool {
    at < STACK
}

/// Оверлей памяти без мёртвого кадра ([`in_dead_frame`]).
#[must_use]
pub fn observable_overlay(m: &Machine) -> ImageHashMap<u64, u8> {
    m.overlay().iter().filter(|(at, _)| !in_dead_frame(**at)).map(|(&a, &b)| (a, b)).collect()
}
/// Топливо на одно исполнение — передач управления
/// ([`InterpError::OutOfFuel`]). Циклы тестов — до 64 витков; запас
/// многократный, а `rep` со случайным счётчиком тест обязан ограничить сам.
/// Функция настоящего образа с циклом по случайному счётчику — или по
/// выдуманной памяти (`wcslen` по ленивой странице ищет нулевое слово
/// десятки тысяч шагов) — исчерпает его на обеих сторонах на одном и том же
/// переходе, и это согласие по отказу, а не расхождение.
///
/// Пять тысяч переходов, а не прежние 200 000 операций: цена каждого
/// исчерпания — восемь прогонов на функцию в переписи, и функций, которым
/// ленивая память дала бесконечный цикл, на образ больше сотни. С 200 000
/// переходов kernel32 считался шесть минут вместо пяти секунд, с 20 000
/// wintrust64 — 77 с; с 5 000 — 13 с, и `same` от этого не меняется:
/// цикл, не кончившийся за пять тысяч переходов, не кончится и за
/// двадцать. Циклам тестов (до 64 витков) запас всё равно многократный.
///
/// Перепроверено в RV-F3 на kernel32 (125 исчерпаний): с 200 000 переходов
/// ни одна функция не дошла до выхода — 67 крутятся дальше (`wcslen` по
/// ленивой памяти и т. п.), 58 уходят `ret` на выдуманный адрес (0, −1); с
/// 20 000 — лишь 8 уходят так же. Поднимать нечего. Место исчерпания
/// сверяется (`InterpError::OutOfFuel::at`): обе стороны обязаны кончить
/// топливо на одном и том же переходе.
pub const FUEL: usize = 5_000;

/// Как согласились стороны на одном состоянии.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Обе исполнились до одной и той же остановки, состояние совпало.
    Same(Stop),
    /// Обе отказали одной и той же ошибкой (текст в текст), и всё
    /// записанное в память до отказа — оверлеи обеих машин: страница
    /// `DATA`, ленивая память, секции образа — совпало побайтно. Регистры
    /// и xmm при отказе не сравниваются: в Low у инструкции больше
    /// операций, чем в SSA после DCE, и на момент отказа их слоты законно
    /// разные. Записи в память DCE не снимает, и отказывают обе стороны на
    /// одной и той же операции — так что до места отказа функция проверена
    /// по памяти целиком, а после него не проверена ничем.
    SameError(String),
    /// Разошлись: что именно (`исход`, имя регистра, `xmmN`, `память
    /// [адрес]`) и значения обеих сторон — уже напечатанные.
    Diverged { what: String, low: String, ssa: String },
}

/// Память образа: его секции как сегменты машины, по возрастанию адреса и
/// без пересечений.
///
/// Строится один раз на образ (в `vect-db` — запросом `image_map`) и
/// раздаётся каждой машине переписи: байты секций — `Arc<[u8]>`, машина
/// получает только ссылки. `PartialEq` — побайтовый: карта одна на образ,
/// и сравнивать её salsa будет один раз.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageMap {
    pub segments: Vec<Segment>,
}

impl ImageMap {
    /// Карта из сегментов в любом порядке. Пересекающиеся сегменты —
    /// ошибка вызывающего: машина такую карту не примет (`assert!` в
    /// `Machine::map_segment`, и в release тоже).
    pub fn from_segments(mut segments: Vec<Segment>) -> Self {
        segments.retain(|s| !s.bytes.is_empty());
        segments.sort_by_key(|s| s.base);
        Self { segments }
    }

    /// Подложить все сегменты под оверлей машины.
    pub fn map_into(&self, m: &mut Machine) {
        for seg in &self.segments {
            m.map_segment(seg.clone());
        }
    }
}

/// Машина в начальном состоянии `st` — как у оракула 1, без эмулятора:
/// общие регистры, `rsp` на [`STACK`], базы сегментов, флаги, xmm, страница;
/// с `image` — ещё и секции образа под ней; всё остальное — ленивая память
/// (см. модульный комментарий). `bits` — режим машины: от него зависит
/// модель вызова ([`Machine::set_bits`]).
pub fn seed_machine(st: &State, bits: u32, image: Option<&ImageMap>) -> Machine {
    let mut m = Machine::new(regfile::REG_FILE_BYTES);
    m.set_bits(bits);
    m.set_lazy_memory(true);
    m.map(DATA, PAGE);
    if let Some(image) = image {
        image.map_into(&mut m);
    }
    for (i, value) in st.gp.iter().enumerate() {
        m.write(&Varnode::reg(i as u64 * 8, 8), *value).expect("gp");
    }
    m.write(&Varnode::reg(32, 8), STACK).expect("rsp");
    m.write(&regfile::FS_BASE, st.fs_base).expect("fs");
    m.write(&regfile::GS_BASE, st.gs_base).expect("gs");
    for (vn, bit) in [
        (regfile::CF, states::CF),
        (regfile::PF, states::PF),
        (regfile::AF, states::AF),
        (regfile::ZF, states::ZF),
        (regfile::SF, states::SF),
        (regfile::OF, states::OF),
        (regfile::DF, states::DF),
    ] {
        m.write(&vn, u64::from(st.flags & bit != 0)).expect("flag");
    }
    for (n, value) in st.xmm.iter().enumerate() {
        m.write_wide(&regfile::xmm(n as u8), *value).expect("xmm");
    }
    for (i, byte) in st.page.iter().enumerate() {
        m.write(&Varnode::ram(DATA + i as u64, 1), u64::from(*byte)).expect("page");
    }
    m
}

/// [`seed_machine`] that runs past an intrinsic (RV-F3): a floating operation
/// has its value where C's arithmetic is the instruction's, any other a hash of
/// its inputs. `fold_relations` turns the flags of a compare into a relation, so
/// the two sides of an oracle meet only in values.
pub fn seed_machine_with_intrinsics(st: &State, bits: u32, image: Option<&ImageMap>) -> Machine {
    let mut m = seed_machine(st, bits, image);
    m.set_opaque_intrinsics(true);
    m.set_intrinsics(vect_lift::x86::scalar_fp::exact_value);
    m
}

/// The conditional jumps of the code that SSA has no longer
/// (`passes::join_branches`).
fn joined_jumps(lifted: &LiftedFunc, ssa: &SsaFunc) -> ImageHashSet<u64> {
    let conditional = |code| code == OpCode::CBranch;
    let ops = ssa.blocks.iter().flat_map(|b| &b.ops);
    let kept: ImageHashSet<u64> = ops.filter(|o| conditional(o.code)).map(|o| o.addr).collect();
    let jumps = lifted.ir.ops().filter(|(_, op)| conditional(op.code));
    jumps.map(|(id, _)| lifted.ir.addr_of(id)).filter(|addr| !kept.contains(addr)).collect()
}

/// Одно состояние в две машины: `run` по Low, `run_ssa` по SSA, обе от
/// `lifted.entry` до `lifted.end` с топливом [`FUEL`]; затем `Stop`, 16
/// общих регистров по маске режима (`bits`), 16 xmm, страница и оверлеи
/// обеих машин целиком — всё, что записано в память образа (`image`),
/// обязано совпасть побайтно. При одинаковом отказе сравниваются только
/// оверлеи ([`Outcome::SameError`]): расхождение в них — `Diverged`, а не
/// согласие по отказу.
///
/// `purges` — таблица снятий по адресу вызова (B1, задача 3b): та же, с
/// которой построена `ssa` (`build_ssa_with_purges`). Обе машины её
/// получают: Low двигает стек по ней в `callee_pops`, SSA — константой
/// построителя, и без неё у Low-стороны `ret` вызывающего читал бы другой
/// адрес возврата. Пустая таблица — поведение прежнее. Что вызов не портит
/// ([`vect_ir::SsaFunc::call_keeps`], CS-3), Low-сторона берёт из `ssa`.
pub fn compare_one(
    lifted: &LiftedFunc,
    ssa: &SsaFunc,
    bits: u32,
    st: &State,
    image: Option<&ImageMap>,
    purges: &ImageHashMap<u64, u32>,
) -> Outcome {
    let mut m_low = seed_machine_with_intrinsics(st, bits, image);
    let mut m_ssa = seed_machine_with_intrinsics(st, bits, image);
    m_low.set_purges(purges.clone());
    m_ssa.set_purges(purges.clone());
    // CS-3: Low портит за вызовом то же, что SSA (её таблица сохранённых
    // слотов); `run_ssa` берёт таблицу из самой SSA.
    m_low.set_call_keeps(ssa.call_keeps.clone());
    let joined = joined_jumps(lifted, ssa);
    m_low.set_joined_jumps(joined.clone());
    m_ssa.set_joined_jumps(joined);
    let low = m_low.run(&lifted.ir, lifted.entry, lifted.end, FUEL);
    let ssa_stop = m_ssa.run_ssa(ssa, lifted.entry, lifted.end, FUEL);

    let stop = match (&low, &ssa_stop) {
        (Ok(a), Ok(b)) if a == b => *a,
        // Топливо кончается на одном и том же переходе у обеих сторон (одна
        // передача управления на инструкцию перехода): адрес тоже обязан
        // совпасть, иначе стороны крутились в разных местах.
        (Err(a), Err(b)) if a.to_string() == b.to_string() && fuel_at(a) == fuel_at(b) => {
            return overlay_divergence(&m_low, &m_ssa)
                .unwrap_or_else(|| Outcome::SameError(a.to_string()));
        }
        _ => {
            return Outcome::Diverged {
                what: "исход".into(),
                low: outcome(&low),
                ssa: outcome(&ssa_stop),
            };
        }
    };

    let diverge = |what: String, low: u128, ssa: u128| Outcome::Diverged {
        what,
        low: format!("{low:#x}"),
        ssa: format!("{ssa:#x}"),
    };
    let mask = if bits == 64 { u64::MAX } else { 0xFFFF_FFFF };
    for (i, name) in GP_NAMES.iter().enumerate() {
        let vn = Varnode::reg(i as u64 * 8, 8);
        let a = m_low.read(&vn).expect("gp") & mask;
        let b = m_ssa.read(&vn).expect("gp") & mask;
        if a != b {
            return diverge((*name).into(), u128::from(a), u128::from(b));
        }
    }
    for n in 0..16u8 {
        let a = m_low.read_wide(&regfile::xmm(n)).expect("xmm");
        let b = m_ssa.read_wide(&regfile::xmm(n)).expect("xmm");
        if a != b {
            return diverge(format!("xmm{n}"), a, b);
        }
    }
    for i in 0..PAGE as u64 {
        let at = DATA + i;
        let a = m_low.read(&Varnode::ram(at, 1)).expect("page");
        let b = m_ssa.read(&Varnode::ram(at, 1)).expect("page");
        if a != b {
            return diverge(format!("память [{at:#x}]"), u128::from(a), u128::from(b));
        }
    }
    if let Some(diverged) = overlay_divergence(&m_low, &m_ssa) {
        return diverged;
    }
    Outcome::Same(stop)
}

/// Оверлеи — всё записанное, в том числе в секции образа и ленивую
/// память. Первый отличающийся адрес по возрастанию: так расхождение
/// воспроизводимо называет одно и то же место, а не то, что первым отдала
/// хеш-карта. `None` — оверлеи равны.
fn overlay_divergence(m_low: &Machine, m_ssa: &Machine) -> Option<Outcome> {
    if m_low.overlay() == m_ssa.overlay() {
        return None;
    }
    let mut addrs: Vec<u64> =
        m_low.overlay().keys().chain(m_ssa.overlay().keys()).copied().collect();
    addrs.sort_unstable();
    addrs.dedup();
    let show = |byte: Option<&u8>| match byte {
        Some(b) => format!("{b:#x}"),
        None => "не записано".to_owned(),
    };
    addrs.into_iter().find_map(|at| {
        let (a, b) = (m_low.overlay().get(&at), m_ssa.overlay().get(&at));
        (a != b).then(|| Outcome::Diverged {
            what: format!("память [{at:#x}]"),
            low: show(a),
            ssa: show(b),
        })
    })
}

/// Общие регистры в порядке регистрового файла (`n * 8`).
const GP_NAMES: [&str; 16] = [
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13",
    "r14", "r15",
];

fn fuel_at(e: &InterpError) -> Option<u64> {
    match e {
        InterpError::OutOfFuel { at, .. } => *at,
        _ => None,
    }
}

fn outcome(r: &Result<Stop, InterpError>) -> String {
    match r {
        Err(e @ InterpError::OutOfFuel { at: Some(at), .. }) => format!("ошибка «{e}» на {at:#x}"),
        Ok(stop) => format!("{stop:?}"),
        Err(e) => format!("ошибка «{e}»"),
    }
}
