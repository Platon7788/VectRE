//! Ворота стадии A2b: число, а не впечатление.
//!
//! С A4 перепись — запрос `vect_db::census`; тест держит её числа через
//! переезд: ожидания те же, что были у `census::take` из `vect-cli`.

use std::path::Path;

use vect_db::Census;

const SAMPLES: &[&str] = &[
    r"C:\Windows\System32\notepad.exe",
    r"C:\Windows\System32\kernel32.dll",
    r"C:\Windows\System32\wintrust.dll",
    r"C:\Windows\SysWOW64\wintrust.dll",
    r"C:\Windows\SysWOW64\notepad.exe",
];

/// Порог стадии. Число, а не слово.
const GATE: f64 = 0.99;

/// Перепись — владельцем: результат запроса живёт заёмом базы, а тесту
/// нужен он сам, не база.
fn take(path: &str) -> Option<Census> {
    if !Path::new(path).exists() {
        eprintln!("skipping {path}: not present on this host");
        return None;
    }
    let file = std::fs::read(path).expect("readable");
    let (db, img) = vect_db::open(&file).expect("valid PE");
    let c = vect_db::census(&db, img);
    Some(Census { by_code: c.by_code.clone(), ..*c })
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
