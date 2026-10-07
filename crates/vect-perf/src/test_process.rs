//! Изоляция oracle счётчиков процесса от параллельных libtest-заданий.

pub(crate) fn isolated(name: &str, guard: &str, oracle: impl FnOnce()) {
    let marker = format!("VECT-PERF-ORACLE {name} verified");
    if std::env::var_os(guard).is_some() {
        oracle();
        println!("{marker}");
        return;
    }
    let out = std::process::Command::new(std::env::current_exe().expect("test binary"))
        .args([name, "--exact", "--nocapture", "--test-threads=1"])
        .env(guard, "1")
        .output()
        .expect("oracle child runs");
    let stdout = String::from_utf8_lossy(&out.stdout);
    // Marker появляется только после проверок: успешный запуск 0 тестов
    // из-за неверного имени не может выглядеть успешным oracle.
    assert!(
        out.status.success() && stdout.contains(&marker),
        "child status={}\n{stdout}\n{}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
}
