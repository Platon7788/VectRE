use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::format::{push_cell, write_row};
use super::writer::part_path;
use super::*;

/// Строки «как в таблице»: ячейка `r{строка}c{колонка}`, кроме особых.
struct Grid {
    rows: usize,
}

impl RowSource for Grid {
    fn cell(&self, src: usize, col: usize, out: &mut String) {
        out.clear();
        match (src, col) {
            (0, 1) => out.push_str("a,b \"q\"\nnext"),
            (1, 1) => out.push_str("=cmd|' /C calc'!A0"),
            (2, 1) => out.push_str("строка\tс табом\\"),
            _ => out.push_str(&format!("r{src}c{col}")),
        }
        assert!(src < self.rows, "only rows of the plan are asked");
    }
}

fn dir() -> PathBuf {
    vect_perf::app_dir::for_tests()
}

fn wake() -> Arc<dyn Fn() + Send + Sync> {
    Arc::new(|| {})
}

fn plan(order: Vec<usize>, stamp: u64) -> Plan {
    Plan {
        order,
        columns: vec![(0, "Адрес".into()), (1, "Текст".into())],
        stamp,
        what: "Строки".into(),
    }
}

const TARGET: Target = Target { image_id: 1, table: Table::Strings };

/// Кадры, пока поток не скажет итог (с пределом времени).
fn run(job: &mut Job, src: &dyn RowSource, stamp: u64) -> Done {
    let until = Instant::now() + Duration::from_secs(20);
    loop {
        match job.pump(src, stamp, FRAME_BUDGET) {
            Ok(_) => {}
            Err(stop) => return Done::Stopped(stop),
        }
        if let Some(done) = job.poll() {
            return done;
        }
        assert!(Instant::now() < until, "export did not finish");
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn csv_quotes_escapes_and_guards_formulas() {
    let mut out = String::new();
    push_cell(Format::Csv, "plain", &mut out);
    assert_eq!(out, "plain");
    out.clear();
    push_cell(Format::Csv, "a,b \"q\"\nx", &mut out);
    assert_eq!(out, "\"a,b \"\"q\"\"\nx\"");
    out.clear();
    push_cell(Format::Csv, "=1+2", &mut out);
    assert_eq!(out, "\"'=1+2\"", "a formula-looking cell is quoted text");
    out.clear();
    write_row(Format::Csv, ["Адрес", "Текст"].into_iter(), &mut out);
    assert_eq!(out, "Адрес,Текст\r\n");
}

#[test]
fn tsv_escapes_tabs_newlines_and_backslashes() {
    let mut out = String::new();
    push_cell(Format::Tsv, "a\tb\nc\rd\\e", &mut out);
    assert_eq!(out, "a\\tb\\nc\\rd\\\\e");
    out.clear();
    push_cell(Format::Tsv, "@SUM(A1)", &mut out);
    assert_eq!(out, "'@SUM(A1)");
    out.clear();
    write_row(Format::Tsv, ["a", "b"].into_iter(), &mut out);
    assert_eq!(out, "a\tb\n");
}

#[test]
fn the_format_follows_the_chosen_extension() {
    assert_eq!(Format::of_path(Path::new("x.csv")), Format::Csv);
    assert_eq!(Format::of_path(Path::new("x.TSV")), Format::Tsv);
    assert_eq!(Format::of_path(Path::new("x.txt")), Format::Tsv);
    assert_eq!(Format::of_path(Path::new("x")), Format::Csv);
}

#[test]
fn a_csv_export_writes_the_view_order_with_bom_and_header() {
    let d = dir();
    let path = d.join("strings.csv");
    // Порядок показа — 2, 0, 1 (сортировка); строки 3+ под фильтром не видны.
    let mut job = Job::start(TARGET, &path, plan(vec![2, 0, 1], 7), wake()).expect("start");
    let done = run(&mut job, &Grid { rows: 3 }, 7);
    let Done::Written { rows, format, .. } = done else { panic!("{done:?}") };
    assert_eq!((rows, format), (3, Format::Csv));
    let text = std::fs::read_to_string(&path).expect("file");
    assert_eq!(
        text,
        "\u{FEFF}Адрес,Текст\r\n\
         r2c0,строка\tс табом\\\r\n\
         r0c0,\"a,b \"\"q\"\"\nnext\"\r\n\
         r1c0,\"'=cmd|' /C calc'!A0\"\r\n"
    );
    assert!(!part_path(&path).exists(), "no .part left behind");
}

#[test]
fn a_tsv_export_has_no_bom_and_escaped_cells() {
    let d = dir();
    let path = d.join("strings.tsv");
    let mut job = Job::start(TARGET, &path, plan(vec![2], 1), wake()).expect("start");
    assert!(matches!(run(&mut job, &Grid { rows: 3 }, 1), Done::Written { .. }));
    let text = std::fs::read_to_string(&path).expect("file");
    assert_eq!(text, "Адрес\tТекст\nr2c0\tстрока\\tс табом\\\\\n");
}

#[test]
fn changed_data_stops_the_export_and_leaves_no_file() {
    let d = dir();
    let path = d.join("changed.csv");
    let mut job = Job::start(TARGET, &path, plan((0..3).collect(), 5), wake()).expect("start");
    let src = Grid { rows: 3 };
    assert_eq!(job.pump(&src, 6, FRAME_BUDGET), Err(Stop::Changed));
    wait_gone(&part_path(&path));
    assert!(!path.exists());
}

#[test]
fn cancel_and_a_closed_tab_remove_the_part_file() {
    let d = dir();
    for gone in [false, true] {
        let path = d.join(format!("cancel-{gone}.csv"));
        let mut job = Job::start(TARGET, &path, plan(vec![0], 1), wake()).expect("start");
        let stop = if gone { job.source_gone() } else { job.cancel() };
        assert_eq!(stop, if gone { Stop::Gone } else { Stop::Cancelled });
        wait_gone(&part_path(&path));
        assert!(!path.exists());
    }
}

/// Миллион строк: кадр укладывается в бюджет (с запасом на медленную
/// машину), память — кусками, файл полный.
#[test]
fn a_million_rows_stream_in_frame_budgets() {
    let d = dir();
    let path = d.join("big.tsv");
    let n = 1_000_000;
    let mut job = Job::start(TARGET, &path, plan((0..n).collect(), 1), wake()).expect("start");
    let src = Grid { rows: n };
    // Кадры как у окна: шаг, затем ожидание до следующих 16 мс.
    let mut frames = 0usize;
    let mut worst = Duration::ZERO;
    let started = Instant::now();
    let until = started + Duration::from_secs(120);
    let done = loop {
        let t = Instant::now();
        let step = job.pump(&src, 1, FRAME_BUDGET);
        let took = t.elapsed();
        worst = worst.max(took);
        frames += 1;
        assert!(step.is_ok());
        if let Some(done) = job.poll() {
            break done;
        }
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(16).saturating_sub(took));
    };
    assert!(matches!(done, Done::Written { rows, .. } if rows == n), "{done:?}");
    eprintln!("1M rows: {frames} frames, {:?} total, worst frame {worst:?}", started.elapsed());
    assert!(frames > 1, "the work is spread over frames");
    assert!(worst < Duration::from_millis(250), "worst frame {worst:?}");
    let lines = std::fs::read_to_string(&path).expect("file").lines().count();
    assert_eq!(lines, n + 1, "header + every row");
}

fn wait_gone(p: &Path) {
    let until = Instant::now() + Duration::from_secs(10);
    while p.exists() {
        assert!(Instant::now() < until, "{} still exists", p.display());
        std::thread::sleep(Duration::from_millis(2));
    }
}
