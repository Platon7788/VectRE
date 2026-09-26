//! Ворота стадии A4 (спек §2, §7): кэш честен числом, а не впечатлением.
//!
//! Пять образов A2b, восемь патчей на каждом, зерно фиксировано. После каждого
//! патча инкрементальная база обязана отвечать так же, как база, открытая
//! заново на тех же патчах, — по списку функций и по `Display` SSA каждой; и
//! `vir_ssa` заново исполняется меньше чем у десятой доли функций. После
//! последнего патча — и по переписям `census`/`ssa_census(4)` (рулинг R5: их
//! свежая база считает с нуля, и один раз на образ). Не под `#[ignore]`: это
//! то, ради чего стадия существует.

use std::path::Path;

use vect_db::open;
use vect_db::oracle::{PatchPlan, SEED, plan_patches, step, warm};

const SAMPLES: &[&str] = &[
    r"C:\Windows\System32\notepad.exe",
    r"C:\Windows\System32\kernel32.dll",
    r"C:\Windows\System32\wintrust.dll",
    r"C:\Windows\SysWOW64\wintrust.dll",
    r"C:\Windows\SysWOW64\notepad.exe",
];

/// Сколько патчей на образ.
const PATCHES: usize = 8;

/// Порог доли функций, чья SSA пересчитана за один патч: «не весь образ».
const SHARE: f64 = 0.10;

#[test]
fn the_stage_gate_is_zero_cache_divergence_on_every_sample() {
    let mut any = false;
    for path in SAMPLES {
        if !Path::new(path).exists() {
            vect_image::test_input::missing(format_args!("{path}: not present on this host"));
            continue;
        }
        any = true;
        let file = std::fs::read(path).expect("readable");
        let (mut db, img) = open(&file).expect("valid PE");
        let total = warm(&mut db, img);
        let plan = plan_patches(&db, img, PATCHES, SEED);
        assert_eq!(plan.len(), PATCHES, "{path}: план короче запрошенного");

        let started = std::time::Instant::now();
        let mut applied: Vec<PatchPlan> = Vec::new();
        for (i, next) in plan.into_iter().enumerate() {
            let (function, addr, byte) = (next.function, next.addr, next.byte);
            let last = i + 1 == PATCHES;
            let r = step(&mut db, img, &file, &mut applied, next, last)
                .expect("a planned patch lies in code");
            let share = r.reexecuted_ssa as f64 / r.functions as f64;
            eprintln!(
                "{path}: шаг {i}: {function:#x} @ {addr:#x} <- {byte:#04x}: cfg {} / ssa {} из {}, расхождений {}",
                r.reexecuted_cfg,
                r.reexecuted_ssa,
                r.functions,
                r.divergences.len()
            );
            for d in &r.divergences {
                eprintln!("    {:x?}: {}", d.function, d.what);
            }
            assert!(r.divergences.is_empty(), "{path}: шаг {i}: кэш разошёлся со свежей базой");
            if last {
                assert_eq!(r.census_equal, Some(true), "{path}: шаг {i}: перепись разошлась");
            } else {
                assert_eq!(r.census_equal, None, "{path}: шаг {i}: перепись сверялась не в конце");
            }
            assert!(
                share < SHARE,
                "{path}: шаг {i}: пересчитано {share:.3} функций — не меньше {SHARE}"
            );
        }
        assert_eq!(applied.len(), PATCHES);
        eprintln!(
            "{path}: {total} функций, {PATCHES} патчей за {:.1} с",
            started.elapsed().as_secs_f64()
        );
    }
    assert!(any, "ни одного образа на хосте");
}
