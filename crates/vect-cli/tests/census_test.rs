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

fn take(path: &str) -> Option<Census> {
    if !Path::new(path).exists() {
        vect_image::test_input::missing(format_args!("{path}: not present on this host"));
        return None;
    }
    let file = std::fs::read(path).expect("readable");
    let (db, img) = vect_db::open(&file).expect("valid PE");
    Some(vect_db::census(&db, img).clone())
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

/// LOG-1: `--perf` печатает отчёт о времени анализа в stderr — по фазе
/// строку человеку и машинную `perf v=2` с ключами схемы, по порядку; stdout
/// команды тот же, что без флага.
#[test]
fn perf_flag_prints_the_timing_report_to_stderr_and_leaves_stdout_alone() {
    use std::process::Command;
    let path = SAMPLES[0];
    if !Path::new(path).exists() {
        vect_image::test_input::missing(format_args!("{path}: not present on this host"));
        return;
    }
    let run = |perf: bool| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_vectre"));
        if perf {
            cmd.arg("--perf");
        }
        let out = cmd.args(["census", path, "--top", "3"]).output().expect("vectre runs");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        (String::from_utf8(out.stdout).unwrap(), String::from_utf8(out.stderr).unwrap())
    };
    let (plain, quiet) = run(false);
    let (stdout, stderr) = run(true);
    assert_eq!(stdout, plain, "--perf must not touch stdout");
    assert!(!quiet.contains("perf v="), "{quiet}");
    let machine: Vec<&str> = stderr.lines().filter(|l| l.starts_with("perf v=2 ")).collect();
    let phases: Vec<&str> = machine
        .iter()
        .map(|l| l.split(' ').find_map(|w| w.strip_prefix("phase=")).expect("phase"))
        .collect();
    assert_eq!(phases, ["open", "discovery", "census"], "{stderr}");
    for (line, phase) in machine.iter().zip([
        vect_perf::Phase::Open,
        vect_perf::Phase::Discovery,
        vect_perf::Phase::Census,
    ]) {
        let keys: Vec<&str> =
            line.split(' ').skip(1).map(|w| w.split_once('=').expect("key=value").0).collect();
        assert_eq!(keys, vect_perf::keys_of(phase), "{line}");
        assert!(line.contains(" image=notepad.exe ") && line.contains(" outcome=completed "));
        // `--perf` хеширует образ: sha — 16 цифр, не `-`.
        let sha = line.split(' ').find_map(|w| w.strip_prefix("sha=")).expect("sha");
        assert_eq!(sha.len(), 16, "{line}");
    }
    let census = machine[2];
    let total = census.split(' ').find_map(|w| w.strip_prefix("total=")).expect("total");
    assert!(census.contains(&format!(" done={total} failed=0 cancelled=0 ")), "{census}");
    assert!(stderr.contains("notepad.exe: census — "), "{stderr}");
}
