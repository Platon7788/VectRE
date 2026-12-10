//! `cargo xtask check` и `cargo xtask gates` — локальная замена CI (ENG-1).
//!
//! CI в облаке у проекта нет: всё собирается локально, рядом с соседями
//! `../remu64` и `../egui-custom-mods`. Эти две команды — то, что иначе
//! делал бы конвейер: быстрый набор перед коммитом и тяжёлые ворота перед
//! слиянием. Каждая печатает таблицу «шаг — итог — время» и выходит не нулём,
//! если хоть один обязательный шаг упал. Имена шагов после команды
//! (`cargo xtask gates corpus_gate mirror_test`) запускают только их.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::bail;

use crate::corpus::repo_root;
use crate::disk;

/// Имя переменной строгого режима — то же, что `vect_image::test_input::STRICT_ENV`
/// (xtask не зависит от крейтов воркспейса).
const STRICT_ENV: &str = "VECTRE_GATES_STRICT";

mod steps;

use steps::{CHECK, GATES, MEASURE, Step};

/// Ворота, которые `check` гоняет и в debug: их обычные (не `#[ignore]`)
/// тесты быстрые, а `check` — то, что запускают перед каждым коммитом.
/// Остальные ворота и замеры в debug не идут (так было и до TGT-1).
const ALSO_IN_CHECK: &[&str] = &["gui_mirror_test"];

/// Имена `--test` шагов.
fn test_names(steps: &[Step]) -> BTreeSet<&'static str> {
    steps
        .iter()
        .flat_map(|s| s.args.windows(2).filter(|w| w[0] == "--test").map(|w| w[1]))
        .collect()
}

/// Тест-таргеты шага `tests`: все тест-таргеты воркспейса, кроме ворот и
/// замеров (и кроме [`ALSO_IN_CHECK`] из них).
fn check_targets(root: &Path) -> anyhow::Result<BTreeSet<String>> {
    let mut skip = test_names(GATES);
    skip.extend(test_names(MEASURE));
    skip.retain(|t| !ALSO_IN_CHECK.contains(t));
    let mut all = crate::test_targets::names(root)?;
    all.retain(|t| !skip.contains(t.as_str()));
    Ok(all)
}

/// Полный прогон (без фильтра шагов) при успехе пишет штамп для
/// `cargo xtask publish` (см. `check_stamp.rs`).
pub fn check(args: &[String]) -> anyhow::Result<()> {
    let root = repo_root();
    let start = args.is_empty().then(|| crate::check_stamp::begin(&root));
    run("check", CHECK, args)?;
    if let Some(start) = start {
        let strict = std::env::var(STRICT_ENV).unwrap_or_else(|_| "1".into()) == "1";
        crate::check_stamp::finish(&root, start, strict);
    }
    Ok(())
}

pub fn gates(args: &[String]) -> anyhow::Result<()> {
    remu64_status(&repo_root());
    run("gates", GATES, args)
}

pub fn measure(args: &[String]) -> anyhow::Result<()> {
    run("measure", MEASURE, args)
}

/// Оракулы сверяются с живым `../remu64`: отставшая или грязная копия даёт
/// расхождения, которые не про VectRE. Только предупреждение — ни `pull`, ни
/// `fetch` (соседа отсюда не трогаем); «behind» — относительно последнего
/// `fetch`, который делал сам разработчик.
fn remu64_status(root: &Path) {
    let dir = root.join("..").join("remu64");
    let out = Command::new("git").arg("-C").arg(&dir).args(["status", "-sb"]).output();
    let text = match out {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).into_owned(),
        Ok(o) => {
            eprintln!(
                "warning: git status in {} failed: {}",
                dir.display(),
                String::from_utf8_lossy(&o.stderr).trim()
            );
            return;
        }
        Err(e) => {
            eprintln!("warning: git status in {}: {e}", dir.display());
            return;
        }
    };
    let mut lines = text.lines();
    let head = lines.next().unwrap_or_default();
    let dirty: Vec<&str> = lines.collect();
    println!("remu64: {head}");
    if head.contains("behind") {
        eprintln!(
            "warning: ../remu64 is behind its upstream — pull it yourself before trusting oracle gates"
        );
    }
    if !head.starts_with("## main") {
        eprintln!("warning: ../remu64 is not on main");
    }
    if !dirty.is_empty() {
        eprintln!("warning: ../remu64 has {} uncommitted change(s):", dirty.len());
        for line in dirty.iter().take(10) {
            eprintln!("  {line}");
        }
    }
}

enum Outcome {
    Pass,
    Fail,
    Warn,
    Skipped(&'static str),
}

fn run(what: &str, steps: &[Step], filter: &[String]) -> anyhow::Result<()> {
    for f in filter {
        if !steps.iter().any(|s| s.name == f) {
            let names: Vec<&str> = steps.iter().map(|s| s.name).collect();
            bail!("unknown {what} step {f:?}; steps: {}", names.join(", "));
        }
    }
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    // Строгий режим тестов (RV-A): недостающий вход — паника, а не молчаливый
    // «skipped» внутри PASS. Своё значение (`VECTRE_GATES_STRICT=0`) у
    // разработчика сильнее.
    let strict = std::env::var(STRICT_ENV).unwrap_or_else(|_| "1".into());
    println!("{STRICT_ENV}={strict}");
    let app_dir = crate::app_dir::RunAppDir::new(); // APPDIR-1, см. `app_dir.rs`
    let root = repo_root();
    // Страж диска (RV-F1): перед каждым шагом — ниже порога чистит свой
    // `target`, ниже минимума останавливает прогон (см. `disk.rs`).
    let guard = disk::Guard::new(&cargo, &root)?;
    let mut rows: Vec<(&str, Outcome, Duration)> = Vec::new();
    for s in steps.iter().filter(|s| filter.is_empty() || filter.iter().any(|f| f == s.name)) {
        if let Err(e) = guard.ensure() {
            report(what, &rows);
            return Err(e.context(format!("{what} stopped before step {}", s.name)));
        }
        if let Some(sub) = s.needs
            && !has_subcommand(&cargo, sub)
        {
            println!("\n=== {}: skipped, cargo-{sub} is not installed", s.name);
            rows.push((s.name, Outcome::Skipped("not installed"), Duration::ZERO));
            continue;
        }
        let mut args: Vec<String> = s.args.iter().map(|a| (*a).to_owned()).collect();
        let mut shown = s.args.join(" ");
        if s.every_test {
            let targets = check_targets(&root)?;
            shown += &format!(" --test <{} targets: all but gates and measures>", targets.len());
            args.extend(targets.into_iter().flat_map(|t| ["--test".to_owned(), t]));
        }
        let packages: Vec<Option<String>> = if s.per_package {
            crate::test_targets::by_crate(&root)?.into_keys().map(Some).collect()
        } else {
            vec![None]
        };
        if s.per_package {
            shown += &format!(" -p <each of {} members>", packages.len());
        }
        println!("\n=== {}: cargo {shown}", s.name);
        let started = Instant::now();
        let mut ok = true;
        for package in &packages {
            let mut cmd = Command::new(&cargo);
            cmd.current_dir(&root)
                .env(STRICT_ENV, &strict)
                .env(crate::app_dir::ENV, app_dir.path())
                // SYM-1: проверка не ходит в сеть и не зависит от хранилищ
                // символов этой машины (тесты на модулях System32).
                .env("VECTRE_SYMBOL_SERVER", "off")
                .env_remove("_NT_SYMBOL_PATH")
                .envs(s.env.iter().copied())
                .args(&args);
            if let Some(p) = package {
                cmd.args(["-p", p]);
            }
            // Все пакеты, а не до первого провала: отчёт называет каждый.
            ok &= cmd.status().map(|st| st.success()).unwrap_or_else(|e| {
                eprintln!("cannot run cargo: {e}");
                false
            });
        }
        let outcome = match (ok, s.advisory) {
            (true, _) => Outcome::Pass,
            (false, true) => Outcome::Warn,
            (false, false) => Outcome::Fail,
        };
        rows.push((s.name, outcome, started.elapsed()));
    }

    let failed = report(what, &rows);
    if failed > 0 {
        bail!("{failed} {what} step(s) failed");
    }
    Ok(())
}

/// Таблица «шаг — итог — время»; возвращает число проваленных шагов.
fn report(what: &str, rows: &[(&str, Outcome, Duration)]) -> usize {
    println!("\n{what}:");
    let width = rows.iter().map(|r| r.0.len()).max().unwrap_or(4);
    let mut failed = 0;
    for (name, outcome, took) in rows {
        let status = match outcome {
            Outcome::Pass => "PASS".to_owned(),
            Outcome::Fail => {
                failed += 1;
                "FAIL".to_owned()
            }
            Outcome::Warn => "WARN (advisory)".to_owned(),
            Outcome::Skipped(why) => format!("SKIP ({why})"),
        };
        println!("  {name:<width$}  {status:<16} {:>7.1}s", took.as_secs_f64());
    }
    failed
}

fn has_subcommand(cargo: &str, sub: &str) -> bool {
    Command::new(cargo)
        .args([sub, "--version"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    //! Ограда списков (RV-A, TGT-1): каждый тест-таргет каждого крейта
    //! (`tests/*.rs`, `tests/*/main.rs`) гоняется шагом `tests` (список
    //! считается) либо назван в воротах или замерах; все `cargo test` шагов
    //! `check`/`gates` выбирают один и тот же набор пакетов — `--workspace`.

    use std::collections::BTreeMap;

    use super::{ALSO_IN_CHECK, CHECK, GATES, MEASURE, Step, check_targets, test_names};
    use crate::corpus::repo_root;
    use crate::test_targets;

    #[test]
    fn every_test_target_is_in_some_list() {
        let root = repo_root();
        let all = test_targets::names(&root).unwrap();
        assert!(all.len() > 100, "found only {} test targets", all.len());
        let mut covered = check_targets(&root).unwrap();
        covered.extend(test_names(GATES).into_iter().map(str::to_owned));
        covered.extend(test_names(MEASURE).into_iter().map(str::to_owned));
        assert_eq!(covered, all, "test targets in no step and not a MEASURE entry");
        // Ворота и замеры в debug не идут, кроме названных.
        let check = check_targets(&root).unwrap();
        for t in test_names(GATES).into_iter().chain(test_names(MEASURE)) {
            assert_eq!(check.contains(t), ALSO_IN_CHECK.contains(&t), "{t}");
        }
    }

    #[test]
    fn every_listed_test_target_exists() {
        let all = test_targets::names(&repo_root()).unwrap();
        let mut listed = test_names(GATES);
        listed.extend(test_names(MEASURE));
        listed.extend(ALSO_IN_CHECK);
        let stale: Vec<_> = listed.iter().filter(|t| !all.contains(**t)).collect();
        assert!(stale.is_empty(), "listed test targets that do not exist: {stale:?}");
    }

    /// `--workspace --test <имя>` берёт таргет с этим именем в каждом члене:
    /// имя ворот или замера — ровно у одного крейта, иначе шаг молча гонял
    /// бы и чужой таргет.
    #[test]
    fn gate_and_measure_targets_are_unique() {
        let mut owners: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (krate, targets) in test_targets::by_crate(&repo_root()).unwrap() {
            for t in targets {
                owners.entry(t).or_default().push(krate.clone());
            }
        }
        for t in test_names(GATES).into_iter().chain(test_names(MEASURE)) {
            assert_eq!(owners.get(t).map(Vec::len), Some(1), "{t}: {:?}", owners.get(t));
        }
    }

    /// TGT-1: объединение фич cargo зависит от выбора пакетов; один выбор —
    /// один граф. `-p`/`--exclude` у `cargo test` в `check`/`gates` снова
    /// пересобирали бы граф на каждом шаге. Замеры с `--lib <фильтр>`
    /// остаются на `-p` (иначе собрались бы тесты всех библиотек).
    #[test]
    fn test_steps_select_the_whole_workspace() {
        let mut steps: Vec<&Step> = CHECK.iter().chain(GATES).collect();
        steps.extend(MEASURE.iter().filter(|s| !s.args.contains(&"--lib")));
        for s in steps.into_iter().filter(|s| s.args.first() == Some(&"test")) {
            assert!(s.args.contains(&"--workspace"), "{}: no --workspace", s.name);
            assert!(
                !s.args.iter().any(|a| matches!(*a, "-p" | "--package" | "--exclude")),
                "{}: a package selection of its own",
                s.name
            );
        }
    }

    /// `check` линтует и сборку пользователя: шаг clippy по `--lib --bins`
    /// без `--all-targets`/`--tests`/`--examples`/`--benches` — иначе фичи
    /// dev-зависимостей (`vect-ui/test-harness`) попадут и в библиотеку, и
    /// предупреждение обычной сборки не будет видно (F26).
    #[test]
    fn check_lints_the_shipped_targets_without_dev_features() {
        let dev = ["--all-targets", "--tests", "--examples", "--benches", "--all-features"];
        let shipped = CHECK.iter().find(|s| {
            s.args.first() == Some(&"clippy")
                && s.args.contains(&"--workspace")
                && s.args.contains(&"--lib")
                && s.args.contains(&"--bins")
                && !s.args.iter().any(|a| dev.contains(a))
                && s.args.windows(2).any(|w| w == ["-D", "warnings"])
        });
        assert!(shipped.is_some(), "no clippy step over the shipped targets in CHECK");
    }

    /// Замер не прячет ворота: в [`MEASURE`] только то, чего нет в `gates`.
    #[test]
    fn measurements_are_not_also_gates() {
        let both: Vec<_> = test_names(MEASURE).intersection(&test_names(GATES)).copied().collect();
        assert!(both.is_empty(), "both measured and gated: {both:?}");
    }
}
