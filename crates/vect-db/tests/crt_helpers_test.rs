//! F30c: помощники CRT rdex (R22) в конвейере — x86-проба alloca
//! опускает `esp` на `eax` в Low, кадр больше страницы считается целиком;
//! отчёт о сбое /GS с наблюдённым невозвратом — невозвратная функция;
//! тела помощников — затравки обнаружения (источник `crt_helper`).
//!
//! Образцы — `corpus/src/frames.c` (кадры больше страницы, `_alloca`),
//! правда — PDB рядом.

mod common;
use common::corpus::corpus_dir;

use vect_db::queries::{Function, functions, is_noreturn};
use vect_db::{FunctionSource, ImageInput, call_sp_effects, crt_noreturn, frame, function_sources};
use vect_decomp::DiagnosticKind;
use vect_symbols::pdb_function_symbols;

struct Sample {
    name: String,
    db: vect_db::Database,
    img: ImageInput,
    /// `(VA, имя)` процедур и публичных символов PDB.
    symbols: Vec<(u64, String)>,
}

impl Sample {
    /// `with_pdb` — PDB в базе (обычный путь, когда он есть); без него роли
    /// решают имена образа, якоря и сертификат.
    fn open(name: &str, with_pdb: bool) -> Option<Self> {
        let exe = corpus_dir().join("build").join(format!("{name}.exe"));
        let Ok(file) = std::fs::read(&exe) else {
            vect_image::test_input::missing(format_args!("{}: нет образца", exe.display()));
            return None;
        };
        let pdb = std::fs::read(exe.with_extension("pdb")).expect("PDB рядом с образцом");
        let (db, img) = vect_db::open_with_pdb(&file, with_pdb.then_some(&pdb[..]))
            .expect("образец открывается");
        let base = img.parsed(&db).base();
        let symbols = pdb_function_symbols(&pdb, base)
            .expect("символы PDB")
            .into_iter()
            .map(|f| (f.addr, f.name))
            .collect();
        Some(Self { name: name.to_owned(), db, img, symbols })
    }

    fn addr(&self, name: &str) -> u64 {
        self.symbols
            .iter()
            .find(|(_, n)| n == name)
            .map(|(a, _)| *a)
            .unwrap_or_else(|| panic!("{}: {name} нет в PDB", self.name))
    }

    fn named(&self, names: &[&str]) -> Vec<u64> {
        self.symbols.iter().filter(|(_, n)| names.contains(&n.as_str())).map(|(a, _)| *a).collect()
    }

    /// Сдвиг вызова каждой пробы с именем из `names` — `(регистр, выравнивание)`.
    fn assert_probe(&self, names: &[&str], want: (u8, Option<u8>)) {
        let effects = call_sp_effects(&self.db, self.img);
        let probes = self.named(names);
        assert!(!probes.is_empty(), "{}: в PDB нет {names:?}", self.name);
        for p in probes {
            let shift = effects.direct.get(&p).unwrap_or_else(|| {
                panic!("{}: {names:?} {p:#x} не сертифицирована: {:?}", self.name, effects.direct)
            });
            assert_eq!((shift.register, shift.align), want, "{}: {p:#x}", self.name);
        }
    }
}

const OPTS: [&str; 3] = ["Od", "O1", "O2"];

/// Функции `frames.c` с постоянным кадром больше страницы: проба с
/// `eax = N`, кадр известен целиком.
const CONST_FRAMES: [&str; 3] = ["two_pages", "many_pages", "frame_then_call"];

/// Функции с `_alloca` переменного размера: ниже пробы стек правда
/// динамический (`eax` — не константа, «смещение потеряно» там честно),
/// но выход сбалансирован, а постоянная часть кадра видна.
const DYNAMIC_FRAMES: [&str; 2] = ["dynamic", "both"];

/// Кадр функции `f` — `None`, если её Low отказан (кадру нечего считать:
/// `two_pages` под `/O2` векторизован в AVX-512, которого лифтер не
/// поднимает).
fn frame_of(s: &Sample, f: &str) -> Option<vect_decomp::frame::Frame> {
    let fr = frame(&s.db, s.img, Function::new(&s.db, s.addr(f)));
    if fr.value.rel.is_empty() {
        eprintln!("{} {f}: Low отказан — кадр не проверяется", s.name);
        return None;
    }
    let lost: Vec<&str> = fr
        .diagnostics
        .iter()
        .filter(|d| d.kind == DiagnosticKind::FrameUnbalanced)
        .map(|d| d.message.as_str())
        .collect();
    assert!(fr.value.balanced, "{} {f}: выход не сбалансирован: {lost:?}", s.name);
    if CONST_FRAMES.contains(&f) {
        assert!(lost.is_empty(), "{} {f}: {lost:?}", s.name);
    }
    Some(fr.value.clone())
}

fn deepest(fr: &vect_decomp::frame::Frame) -> i64 {
    fr.slots.iter().map(|sl| sl.offset).min().unwrap_or(0)
}

/// `_chkstk` и `_alloca_probe` 32-битного CRT — одно тело.
const PROBE: [&str; 3] = ["_chkstk", "__alloca_probe", "_alloca_probe"];

#[test]
fn x86_alloca_probes_shift_the_stack_and_big_frames_are_whole() {
    for opt in OPTS {
        let Some(s) = Sample::open(&format!("frames-x86-{opt}"), true) else { return };
        s.assert_probe(&PROBE, (0, None));
        // `_alloca` в `dynamic`/`both` — выравнивающая проба.
        s.assert_probe(&["_alloca_probe_16"], (0, Some(16)));
        let mut whole = 0;
        for f in CONST_FRAMES.iter().chain(&DYNAMIC_FRAMES) {
            let Some(fr) = frame_of(&s, f) else { continue };
            if *f != "dynamic" {
                let d = deepest(&fr);
                assert!(d < -4096, "{} {f}: самый глубокий слот {d} — кадр не виден", s.name);
            }
            whole += 1;
        }
        // Под `/O2` `two_pages` и `dynamic` векторизованы в AVX-512.
        assert!(whole >= 3, "{}: проверено только {whole} кадров", s.name);
    }
}

/// Без PDB rdex находит пробу кадра по якорю (`mov eax, N; call`) и
/// сертифицирует её; выравнивающую `_alloca_probe_16` слепой проход не
/// предлагает (просьба к rdex, `docs/handoff/2026-09-23-remu64-requests.md`),
/// и вызов её остаётся обычным — без сдвига.
#[test]
fn without_symbols_the_frame_probe_is_still_certified() {
    for opt in OPTS {
        let Some(s) = Sample::open(&format!("frames-x86-{opt}"), false) else { return };
        s.assert_probe(&PROBE, (0, None));
        for f in CONST_FRAMES {
            frame_of(&s, f);
        }
    }
}

/// x64: проба `__chkstk` сбалансирована, сдвигов в Low нет; кадр
/// открывает `sub rsp, rax` после `mov eax, N` — вычитание значения,
/// равного константе, кадр видит целиком.
#[test]
fn x64_big_frames_come_from_sub_rsp_rax() {
    for opt in OPTS {
        for with_pdb in [false, true] {
            let Some(s) = Sample::open(&format!("frames-x64-{opt}"), with_pdb) else { return };
            assert!(call_sp_effects(&s.db, s.img).is_empty(), "{}", s.name);
            for f in CONST_FRAMES {
                let Some(fr) = frame_of(&s, f) else { continue };
                let d = deepest(&fr);
                assert!(d < -4096, "{} {f}: самый глубокий слот {d} — кадр не виден", s.name);
            }
        }
    }
}

/// `__report_gsfailure`: rdex наблюдал невозврат (`int 29h`), и функция
/// найдена (к ней ведёт только `jmp` проверки куки — затравка
/// `crt_helper`) и невозвратная.
#[test]
fn the_gs_failure_report_is_a_found_function_that_never_returns() {
    for arch in ["x64", "x86"] {
        for opt in OPTS {
            for with_pdb in [false, true] {
                let Some(s) = Sample::open(&format!("frames-{arch}-{opt}"), with_pdb) else {
                    return;
                };
                let report = s.addr("__report_gsfailure");
                assert_eq!(crt_noreturn(&s.db, s.img), &[report], "{} pdb={with_pdb}", s.name);
                assert!(
                    functions(&s.db, s.img).binary_search(&report).is_ok(),
                    "{} pdb={with_pdb}: {report:#x} не найдена",
                    s.name
                );
                assert!(
                    is_noreturn(&s.db, s.img, Function::new(&s.db, report)),
                    "{} pdb={with_pdb}: {report:#x} возвращается",
                    s.name
                );
                if !with_pdb {
                    let source = function_sources(&s.db, s.img)
                        .into_iter()
                        .find(|(a, _)| *a == report)
                        .map(|(_, k)| k);
                    assert!(
                        matches!(source, Some(FunctionSource::Crt | FunctionSource::Call)),
                        "{}: источник {source:?}",
                        s.name
                    );
                }
            }
        }
    }
}

#[test]
#[ignore = "замер цены crt_helpers на больших образах (System32/SysWOW64)"]
fn measure_cost() {
    for path in [
        "C:/Windows/System32/ntdll.dll",
        "C:/Windows/System32/kernelbase.dll",
        "C:/Windows/System32/mshtml.dll",
        "C:/Windows/SysWOW64/kernelbase.dll",
        "C:/Windows/SysWOW64/mshtml.dll",
    ] {
        let Ok(file) = std::fs::read(path) else { continue };
        let (db, img) = vect_db::open(&file).unwrap();
        let t = std::time::Instant::now();
        let _ = vect_db::function_map(&db, img);
        let map_ms = t.elapsed().as_millis();
        let t = std::time::Instant::now();
        let h = vect_db::crt_helpers(&db, img).clone();
        let n = h.as_ref().map_or(0, |h| h.helpers.len());
        eprintln!(
            "{path}: map {map_ms} ms, crt_helpers {} ms, {n} helpers, partial {:?}",
            t.elapsed().as_millis(),
            h.as_ref().map(|h| &h.partial)
        );
    }
}
