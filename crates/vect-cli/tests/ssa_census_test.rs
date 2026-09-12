//! Ворота стадии A3: Low и SSA после проходов согласны на каждой функции
//! пяти образов — число, а не впечатление.
//!
//! Тест рассчитан на `cargo test --release -p vect-cli --test ssa_census_test`:
//! пять образов × четыре состояния × два исполнителя — в `--release` минуты,
//! в отладочной сборке в разы дольше (времена — в журнале, задача 9). Под
//! `#[ignore]` он не ставится: ворота, которые не запускаются, ничего не
//! сторожат.

use std::path::Path;

use vect_disasm::Disassembler;
use vect_image::Image;
use vect_lift::x86::X86Lifter;

#[path = "../src/ssa_census.rs"]
#[allow(dead_code)]
mod ssa_census;

const SAMPLES: &[&str] = &[
    r"C:\Windows\System32\notepad.exe",
    r"C:\Windows\System32\kernel32.dll",
    r"C:\Windows\System32\wintrust.dll",
    r"C:\Windows\SysWOW64\wintrust.dll",
    r"C:\Windows\SysWOW64\notepad.exe",
];

/// Сколько состояний генератора на функцию: первые четыре — узор A2, нули,
/// единицы, знаковая граница сверху. Детерминированно и дёшево; все 32 —
/// дело синтетики оракула 2.
const STATES: usize = 4;

fn take(path: &str, states: usize) -> Option<ssa_census::SsaCensus> {
    if !Path::new(path).exists() {
        eprintln!("skipping {path}: not present on this host");
        return None;
    }
    let file = std::fs::read(path).expect("readable");
    let image = Image::open(&file).expect("valid PE");
    let dis = Disassembler::new(image.bits()).expect("32 or 64");
    let bounds: Vec<(u64, u64)> =
        image.function_bounds().iter().map(|b| (b.start, b.end)).collect();
    let mut seeds: Vec<u64> = image.exports().iter().map(|e| e.addr).collect();
    seeds.extend(image.entry_point());
    let lifter = X86Lifter::new(image.bits());
    Some(ssa_census::take(&image, &dis, &lifter, &seeds, &bounds, states))
}

#[test]
fn the_stage_gate_is_zero_divergence_on_every_sample() {
    let mut any = false;
    for path in SAMPLES {
        let started = std::time::Instant::now();
        let Some(c) = take(path, STATES) else { continue };
        any = true;
        assert!(
            c.diverged.is_empty(),
            "{path}: расходятся {:?}",
            c.diverged.iter().take(10).collect::<Vec<_>>()
        );
        // Рулинг R11: версии предшественников, достигающие вызова в блоке
        // слияния, пережили DCE — независимо от того, какие дороги
        // исполнили четыре состояния.
        assert!(
            c.liveness_violations.is_empty(),
            "{path}: DCE удалил достигающие вызова версии {:?}",
            c.liveness_violations.iter().take(10).collect::<Vec<_>>()
        );
        // Каждая функция — ровно в одной корзине: перепись, у которой числа
        // не сходятся, не перепись.
        let binned =
            c.same + c.same_error + c.diverged.len() + c.incomplete_reasons.values().sum::<usize>();
        assert_eq!(binned, c.functions, "{path}: корзины не сходятся с числом функций");
        assert!(c.functions > 0, "{path}: ни одной функции");
        assert_eq!(c.states, STATES);
        assert_eq!(
            c.error_reasons.values().sum::<usize>(),
            c.same_error,
            "{path}: у каждого согласного по отказу есть причина"
        );
        eprintln!(
            "{path}: функций {}, целиком {}, согласны {}, по отказу {}, расходятся {}, нарушений живости {}, флаговых операций удалено {:.1}% ({} → {}), чтений флагов осталось {}, {:.1} с",
            c.functions,
            c.complete,
            c.same,
            c.same_error,
            c.diverged.len(),
            c.liveness_violations.len(),
            100.0 * (1.0 - c.flags.ssa_flag_ops as f64 / c.flags.low_flag_ops.max(1) as f64),
            c.flags.low_flag_ops,
            c.flags.ssa_flag_ops,
            c.flags.ssa_flag_reads,
            started.elapsed().as_secs_f64()
        );
        eprintln!("  по отказу: {:?}", c.error_reasons);
        eprintln!("  не дошли до сравнения: {:?}", c.incomplete_reasons);
    }
    assert!(any, "ни одного образа на хосте");
}
