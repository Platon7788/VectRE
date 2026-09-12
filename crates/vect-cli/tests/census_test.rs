//! Ворота стадии A2b: число, а не впечатление.

use std::path::Path;

use vect_disasm::Disassembler;
use vect_image::Image;
use vect_lift::x86::X86Lifter;

#[path = "../src/census.rs"]
mod census;

const SAMPLES: &[&str] = &[
    r"C:\Windows\System32\notepad.exe",
    r"C:\Windows\System32\kernel32.dll",
    r"C:\Windows\System32\wintrust.dll",
    r"C:\Windows\SysWOW64\wintrust.dll",
    r"C:\Windows\SysWOW64\notepad.exe",
];

/// Порог стадии. Число, а не слово.
const GATE: f64 = 0.99;

fn take(path: &str) -> Option<census::Census> {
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
    Some(census::take(&image, &dis, &lifter, &seeds, &bounds))
}

#[test]
fn the_census_counts_every_instruction_once() {
    let mut any = false;
    for path in SAMPLES {
        let Some(c) = take(path) else { continue };
        any = true;
        assert_eq!(c.lifted + c.intrinsic + c.refused, c.insns, "{path}");
        assert!(c.insns > 1000, "{path}: {} инструкций — неправдоподобно", c.insns);
        // `functions` и `intrinsics()` не нужны предыдущим проверкам, но
        // это то же поле и метод, что печатает подкоманда: перепись, которую
        // никто не читает, ничего не гарантирует.
        assert!(c.functions > 0, "{path}: ни одной функции");
        eprintln!(
            "{path}: {} функций, топ интринсиков {:?}",
            c.functions,
            c.intrinsics().into_iter().take(3).collect::<Vec<_>>()
        );
    }
    assert!(any, "ни одного образа на хосте");
}

/// Ворота стадии. До задачи 13 стояли под `#[ignore]` — число тогда было
/// меньше порога, и тест, падающий по плану, ничего бы не сторожил. Теперь
/// он сторожит: любой откат ниже 99% на любом из пяти образов — красный.
#[test]
fn the_stage_gate_is_99_percent_on_every_sample() {
    let mut any = false;
    for path in SAMPLES {
        let Some(c) = take(path) else { continue };
        any = true;
        assert!(
            c.lifted_share() >= GATE,
            "{path}: поднято {:.2}% < {:.0}%; отказы: {:?}",
            100.0 * c.lifted_share(),
            100.0 * GATE,
            c.refusals().into_iter().take(10).collect::<Vec<_>>()
        );
        eprintln!(
            "{path}: {:.2}% поднято, INTRINSIC {:.2}%",
            100.0 * c.lifted_share(),
            100.0 * c.intrinsic_share()
        );
    }
    assert!(any, "ни одного образа на хосте");
}

/// Ворота стадии A2c: ни одного отказа. Ворота 99% остаются — они
/// перекрываются, а не отменяются.
#[test]
fn the_stage_gate_is_zero_refusals_on_every_sample() {
    let mut any = false;
    for path in SAMPLES {
        let Some(c) = take(path) else { continue };
        any = true;
        assert_eq!(
            c.refused,
            0,
            "{path}: {} отказов; первые: {:?}",
            c.refused,
            c.refusals().into_iter().take(10).collect::<Vec<_>>()
        );
        eprintln!("{path}: отказов 0, INTRINSIC {:.2}%", 100.0 * c.intrinsic_share());
    }
    assert!(any, "ни одного образа на хосте");
}
