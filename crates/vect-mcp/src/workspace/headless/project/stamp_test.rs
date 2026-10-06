//! MCP-1 (остаток 7d): кэш проекта без чтения штампа, пока о файле тихо;
//! запись другого владельца (UI) видна следующему вызову.

use std::time::{Duration, Instant};

use vect_project::Project;

use super::super::Headless;

fn names_of(ws: &Headless, id: u64) -> Option<String> {
    let cache = ws.project_cache().expect("cache").expect("a project");
    cache.names.get(&id).and_then(|m| m.get(&0x10).cloned())
}

#[test]
fn a_quiet_project_is_not_stamped_and_a_peer_write_is_seen() {
    let dir = std::env::temp_dir().join(format!("vect-mcp-stamp-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let vectre = dir.join("p.vectre");
    let img = dir.join("a.dmp");
    std::fs::write(&img, b"MDMP\0\0").expect("sample");
    let id = Project::create(&vectre).expect("create").add_image(&img, None).expect("add");
    let ws = Headless::new(vect_db::INTERACTIVE_WORKING_SET);
    ws.project_open(&vectre).expect("project_open");
    let watch = ws.project_state().as_ref().and_then(|p| p.watch.clone()).expect("a watcher");
    assert_eq!(names_of(&ws, id), None);
    // Своё чтение — не событие о файле.
    std::thread::sleep(Duration::from_millis(150));
    assert_eq!(names_of(&ws, id), None);
    assert!(watch.quiet(), "our own reads do not soil the stamp");

    // Цена вызова: тихо — без диска; сверка — как до MCP-1.
    let n = 2000;
    let t = Instant::now();
    for _ in 0..n {
        let _ = ws.project_cache();
    }
    let quiet = t.elapsed() / n;
    let t = Instant::now();
    for _ in 0..n {
        let _ = super::stamp_of(&vectre);
    }
    let stamped = t.elapsed() / n;
    eprintln!("project_cache quiet {quiet:?}/call; FileMeta::of {stamped:?}/call");

    // Запись другого владельца (UI) — видна без ожидания запасной сверки.
    Project::open(&vectre).expect("peer").rename_function(id, 0x10, "peer_name").expect("rename");
    let t = Instant::now();
    while names_of(&ws, id).is_none() {
        assert!(
            t.elapsed() < super::super::stamp_watch::FALLBACK / 2,
            "the peer write was not noticed"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(names_of(&ws, id).as_deref(), Some("peer_name"));
    eprintln!("peer write seen after {:?}", t.elapsed());
    drop(ws);
    let _ = std::fs::remove_dir_all(&dir);
}
