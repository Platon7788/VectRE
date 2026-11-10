use std::time::Duration;

use super::*;

fn build() -> BuildInfo {
    BuildInfo::new("0.1.0", Some("1d743bd"), false)
}

fn walk(outcome: Outcome, done: usize, total: usize, paused: Duration) -> PerfReport {
    PerfReport {
        phase: Phase::Autoanalyze,
        image: "kernel32.dll".into(),
        sha: Some("0123456789abcdef".into()),
        outcome,
        wall: Duration::from_millis(41_200) + paused,
        cpu: Some(Cpu { time: Duration::from_secs(312), scope: CpuScope::Pool }),
        peak_private: Some(1_181_116_006), // 1,1 ГиБ
        detail: Detail::Walk(WalkStats { paused, done, failed: 0, cancelled: total - done, total }),
    }
}

fn open_pe() -> PerfReport {
    PerfReport {
        phase: Phase::Open,
        image: "kernel32.dll".into(),
        sha: None,
        outcome: Outcome::Completed,
        wall: Duration::from_millis(120),
        cpu: Some(Cpu { time: Duration::from_millis(94), scope: CpuScope::Thread }),
        peak_private: Some(80 << 20),
        detail: Detail::Open(OpenStats {
            file_size: Some(831_488),
            parsed: Some(ParsedStats {
                kind: ImageKind::Pe,
                bits: 64,
                sections: 7,
                modules: 1,
                disk_modules: 0,
            }),
        }),
    }
}

fn discovery() -> PerfReport {
    PerfReport {
        phase: Phase::Discovery,
        image: "kernel32.dll".into(),
        sha: None,
        outcome: Outcome::Completed,
        wall: Duration::from_millis(1_340),
        cpu: None,
        peak_private: None,
        detail: Detail::Discovery(DiscoveryStats {
            functions: 2_631,
            cached: false,
            sources: Some(SourceCounts {
                pdata: 1_990,
                pdb: 0,
                exports: 402,
                entry: 1,
                loader: 12,
                user: 0,
                pointers: 0,
                crt: 0,
                map: 0,
                scan: 0,
                holes: 0,
                calls: 226,
            }),
        }),
    }
}

fn session(outcome: Outcome) -> PerfReport {
    PerfReport {
        phase: Phase::Session,
        image: "kernel32.dll".into(),
        sha: None,
        outcome,
        wall: Duration::from_secs(303),
        cpu: None,
        peak_private: Some(1_181_116_006),
        detail: Detail::Session(SessionStats {
            open: Some(Duration::from_millis(120)),
            discovery: Some(Duration::from_millis(1_340)),
            functions: Some(2_631),
            autoanalyze_runs: 1,
            autoanalyzed: 2_631,
            autoanalyze_active: Duration::from_millis(41_200),
            pool_cpu: Some(Duration::from_secs(312)),
        }),
    }
}

#[test]
fn numbers_durations_and_sizes_follow_the_language() {
    assert_eq!(group(2_631, Lang::En), "2,631");
    assert_eq!(group(2_631, Lang::Ru), "2\u{a0}631");
    assert_eq!(group(999, Lang::Ru), "999");
    assert_eq!(group(1_234_567, Lang::En), "1,234,567");
    assert_eq!(decimal(63.94, 1, Lang::En), "63.9");
    assert_eq!(decimal(63.94, 1, Lang::Ru), "63,9");
    assert_eq!(decimal(12_345.67, 1, Lang::Ru), "12\u{a0}345,7");
    assert_eq!(duration(Duration::from_millis(340), Lang::En), "340 ms");
    assert_eq!(duration(Duration::from_millis(340), Lang::Ru), "340 мс");
    assert_eq!(duration(Duration::from_millis(41_249), Lang::Ru), "41,2 с");
    assert_eq!(duration(Duration::from_millis(59_960), Lang::En), "1 min 0 s");
    assert_eq!(duration(Duration::from_secs(312), Lang::Ru), "5 мин 12 с");
    assert_eq!(duration(Duration::from_secs(3_725), Lang::En), "1 h 2 min");
    assert_eq!(bytes(512, Lang::Ru), "512 Б");
    assert_eq!(bytes(831_488, Lang::En), "812 KB");
    assert_eq!(bytes(1_181_116_006, Lang::Ru), "1,1 ГБ");
    assert_eq!(bytes(45 << 20, Lang::En), "45 MB");
}

#[test]
fn the_human_line_of_a_completed_autoanalyze_in_both_languages() {
    let r = walk(Outcome::Completed, 2_631, 2_631, Duration::ZERO);
    assert_eq!(
        r.human_line(Lang::Ru),
        "kernel32.dll: автоанализ — 2\u{a0}631 функция за 41,2 с (63,9 фн/с), \
         CPU пула 5 мин 12 с, пик памяти 1,1 ГБ"
    );
    assert_eq!(
        r.human_line(Lang::En),
        "kernel32.dll: autoanalysis — 2,631 functions in 41.2 s (63.9 fn/s), \
         pool CPU 5 min 12 s, peak memory 1.1 GB"
    );
}

#[test]
fn russian_nouns_agree_with_the_number() {
    let line = |n: usize| walk(Outcome::Completed, n, n, Duration::ZERO).human_line(Lang::Ru);
    assert!(line(1).contains(" 1 функция "), "{}", line(1));
    assert!(line(3).contains(" 3 функции "), "{}", line(3));
    assert!(line(11).contains(" 11 функций "), "{}", line(11));
    assert!(line(22).contains(" 22 функции "), "{}", line(22));
    assert!(line(25).contains(" 25 функций "), "{}", line(25));
}

#[test]
fn paused_time_is_not_in_the_throughput() {
    let paused = Duration::from_secs(20);
    let r = walk(Outcome::Completed, 2_631, 2_631, paused);
    assert_eq!(r.wall, Duration::from_millis(61_200));
    assert_eq!(r.active(), Duration::from_millis(41_200));
    // 2 631 / 41,2 — не 2 631 / 61,2.
    assert_eq!(r.fn_per_s().map(|v| format!("{v:.1}")), Some("63.9".into()));
    let m = r.machine_line_with(&build());
    assert!(m.contains(" wall_ms=61200 ") && m.contains(" paused_ms=20000 "), "{m}");
    assert!(m.contains(" active_ms=41200 ") && m.contains(" fn_per_s=63.9 "), "{m}");
    assert!(r.human_line(Lang::En).contains("in 41.2 s (63.9 fn/s), paused 20.0 s"));
}

#[test]
fn a_stopped_walk_says_why_and_what_is_left() {
    let r = walk(Outcome::TabClosed, 800, 2_631, Duration::ZERO);
    let m = r.machine_line_with(&build());
    assert!(m.contains(" outcome=tab_closed "), "{m}");
    assert!(m.contains(" done=800 failed=0 cancelled=1831 total=2631 "), "{m}");
    assert_eq!(
        r.human_line(Lang::En),
        "kernel32.dll: autoanalysis — tab closed after 41.2 s: 800 functions of 2,631 \
         (19.4 fn/s), pool CPU 5 min 12 s, peak memory 1.1 GB"
    );
    assert_eq!(
        r.human_line(Lang::Ru),
        "kernel32.dll: автоанализ — вкладка закрыта через 41,2 с: 800 функций из 2\u{a0}631 \
         (19,4 фн/с), CPU пула 5 мин 12 с, пик памяти 1,1 ГБ"
    );
    let c = PerfReport { outcome: Outcome::Cancelled, ..discovery() };
    assert!(c.machine_line_with(&build()).contains(" outcome=cancelled "));
    assert_eq!(c.human_line(Lang::Ru), "kernel32.dll: поиск функций — отмена через 1,3 с");
}

#[test]
fn open_discovery_and_session_lines() {
    assert_eq!(
        open_pe().human_line(Lang::En),
        "kernel32.dll: opened in 120 ms (PE, 64-bit, 812 KB, 7 sections)"
    );
    assert_eq!(
        open_pe().human_line(Lang::Ru),
        "kernel32.dll: открыт за 120 мс (PE, 64 бит, 812 КБ, 7 секций)"
    );
    let dump = PerfReport {
        image: "crash.dmp".into(),
        detail: Detail::Open(OpenStats {
            file_size: Some(1_288_490_189),
            parsed: Some(ParsedStats {
                kind: ImageKind::Dump,
                bits: 64,
                sections: 1_204,
                modules: 312,
                disk_modules: 280,
            }),
        }),
        ..open_pe()
    };
    assert_eq!(
        dump.human_line(Lang::Ru),
        "crash.dmp: открыт за 120 мс (дамп, 64 бит, 1,2 ГБ, 1\u{a0}204 региона, 312 модулей, \
         280 с диска)"
    );
    let failed = PerfReport {
        outcome: Outcome::Failed,
        detail: Detail::Open(OpenStats { file_size: Some(10), parsed: None }),
        ..open_pe()
    };
    assert_eq!(failed.human_line(Lang::En), "kernel32.dll: opening — failed after 120 ms (10 B)");
    assert!(failed.machine_line_with(&build()).contains(" size=10 kind=- bits=- "));
    assert_eq!(
        discovery().human_line(Lang::En),
        "kernel32.dll: discovery found 2,631 functions in 1.3 s (.pdata 1,990, exports 402, \
         entry 1, loader tables 12, calls 226)"
    );
    let cached = PerfReport {
        detail: Detail::Discovery(DiscoveryStats { functions: 2_631, cached: true, sources: None }),
        wall: Duration::from_millis(40),
        ..discovery()
    };
    assert_eq!(
        cached.human_line(Lang::Ru),
        "kernel32.dll: 2\u{a0}631 функция из индекса проекта за 40 мс"
    );
    assert!(cached.machine_line_with(&build()).contains(" cached=1 src_pdata=- "));
    assert_eq!(
        session(Outcome::TabClosed).human_line(Lang::En),
        "kernel32.dll: tab closed after 5 min 3 s — opening 120 ms, discovery 1.3 s \
         (2,631 functions), autoanalysis 2,631 functions in 41.2 s, pool CPU 5 min 12 s, \
         peak memory 1.1 GB"
    );
    assert!(
        session(Outcome::AppExit)
            .human_line(Lang::Ru)
            .starts_with("kernel32.dll: сеанс завершён (выход из программы) через 5 мин 3 с — ")
    );
}

#[test]
fn the_machine_line_of_a_completed_autoanalyze() {
    let r = walk(Outcome::Completed, 2_631, 2_631, Duration::ZERO);
    assert_eq!(
        r.machine_line_with(&build()),
        "perf v=5 phase=autoanalyze image=kernel32.dll sha=0123456789abcdef outcome=completed \
         wall_ms=41200 paused_ms=0 active_ms=41200 done=2631 failed=0 cancelled=0 total=2631 \
         fn_per_s=63.9 cpu_ms=312000 cpu_scope=pool peak_private_mib=1126 ver=0.1.0 \
         build=1d743bd profile=release"
    );
}

/// Ключи машинной строки заморожены: переименование, перестановка или
/// удаление ключа — это новая версия схемы (`SCHEMA_VERSION`) и правка `docs/perf-log.md`, не случайность.
#[test]
fn machine_keys_are_frozen() {
    let frozen: [(Phase, &str); 6] = [
        (
            Phase::Open,
            "v phase image sha outcome wall_ms size kind bits sections modules disk_modules \
             cpu_ms cpu_scope peak_private_mib ver build profile",
        ),
        (
            Phase::Discovery,
            "v phase image sha outcome wall_ms functions cached src_pdata src_exports src_entry \
             src_loader src_user src_pdb src_crt src_map src_pointers src_scan src_holes src_calls cpu_ms cpu_scope peak_private_mib ver \
             build profile",
        ),
        (
            Phase::Autoanalyze,
            "v phase image sha outcome wall_ms paused_ms active_ms done failed cancelled total \
             fn_per_s cpu_ms cpu_scope peak_private_mib ver build profile",
        ),
        (
            Phase::Census,
            "v phase image sha outcome wall_ms paused_ms active_ms done failed cancelled total \
             fn_per_s cpu_ms cpu_scope peak_private_mib ver build profile",
        ),
        (
            Phase::SsaCensus,
            "v phase image sha outcome wall_ms paused_ms active_ms done failed cancelled total \
             fn_per_s cpu_ms cpu_scope peak_private_mib ver build profile",
        ),
        (
            Phase::Session,
            "v phase image sha outcome wall_ms open_ms discovery_ms functions aa_runs aa_done \
             aa_active_ms pool_cpu_ms peak_private_mib ver build profile",
        ),
    ];
    assert_eq!(SCHEMA_VERSION, 5);
    for (phase, keys) in frozen {
        let want: Vec<&str> = keys.split_whitespace().collect();
        assert_eq!(keys_of(phase), want, "{phase:?}");
    }
    // И строка каждой фазы выходит ровно с этими ключами в этом порядке.
    let census =
        PerfReport { phase: Phase::Census, ..walk(Outcome::Completed, 1, 1, Duration::ZERO) };
    for r in [
        open_pe(),
        discovery(),
        walk(Outcome::Completed, 1, 1, Duration::ZERO),
        census,
        session(Outcome::TabClosed),
    ] {
        let line = r.machine_line_with(&build());
        let mut words = line.split(' ');
        assert_eq!(words.next(), Some(LINE_PREFIX));
        let keys: Vec<&str> = words.map(|w| w.split_once('=').expect("key=value").0).collect();
        assert_eq!(keys, keys_of(r.phase), "{line}");
    }
}

#[test]
fn values_with_spaces_are_quoted_and_nothing_is_empty() {
    assert_eq!(quote("kernel32.dll"), "kernel32.dll");
    assert_eq!(quote("my file.exe"), "\"my file.exe\"");
    assert_eq!(quote("a\"b=c\\"), "\"a\\\"b=c\\\\\"");
    assert_eq!(quote(""), "\"\"");
    let r = PerfReport {
        image: "Program Files x.exe".into(),
        cpu: None,
        peak_private: None,
        ..open_pe()
    };
    let m = r.machine_line_with(&build());
    assert!(m.contains(" image=\"Program Files x.exe\" "), "{m}");
    assert!(m.contains(" cpu_ms=- cpu_scope=- peak_private_mib=- "), "{m}");
}

#[test]
fn published_reports_reach_listeners_and_the_recent_ring() {
    let seen = std::sync::Arc::new(Mutex::new(Vec::new()));
    let id = add_listener({
        let seen = seen.clone();
        move |r: &PerfReport| {
            if r.image == "listener-test.dll" {
                seen.lock().unwrap().push(r.human_line(Lang::En));
            }
        }
    });
    publish(PerfReport { image: "listener-test.dll".into(), ..open_pe() });
    remove_listener(id);
    publish(PerfReport { image: "listener-test.dll".into(), ..open_pe() });
    assert_eq!(seen.lock().unwrap().len(), 1, "removed listener is not called");
    assert!(recent(RECENT_CAPACITY).iter().any(|r| r.image == "listener-test.dll"));
    assert!(recent(0).is_empty());
}

#[test]
fn image_name_and_sha_prefix() {
    assert_eq!(image_name(Path::new(r"C:\Windows\System32\kernel32.dll")), "kernel32.dll");
    assert_eq!(sha_prefix(&[0; 32]), None);
    let mut sha = [0u8; 32];
    sha[0] = 0xab;
    sha[7] = 0x01;
    assert_eq!(sha_prefix(&sha).as_deref(), Some("ab00000000000001"));
}
