//! Очередь заданий: приоритеты, вытеснение снимков, выпалывание закрытых вкладок.

use super::*;

#[test]
fn a_newer_full_snapshot_reports_the_older_queued_one_as_superseded() {
    let (tx, rx) = mpsc::channel();
    let inbox = JobInbox::new(tx);
    inbox.push(full_snapshot(0x10, 1));
    inbox.push(full_snapshot(0x20, 2));
    assert!(
        matches!(rx.try_recv(), Ok((0, Msg::Superseded { image_id: 1, rva: 0x10 }))),
        "the purged gen-1 job must be reported, not dropped silently"
    );
    assert!(rx.try_recv().is_err(), "exactly one Superseded");
    let mut q = inbox.q.lock().expect("inbox");
    assert!(matches!(q.pop(), Some(Job::Snapshot { generation: 2, rva: 0x20, .. })));
    assert!(q.pop().is_none(), "gen 1 is gone from the queue");
}

#[test]
fn a_light_snapshot_never_purges_or_gets_purged() {
    let (tx, rx) = mpsc::channel();
    let inbox = JobInbox::new(tx);
    let mut light = full_snapshot(0x30, 0);
    if let Job::Snapshot { light: l, .. } = &mut light {
        *l = true;
    }
    inbox.push(light);
    inbox.push(full_snapshot(0x40, 5));
    assert!(rx.try_recv().is_err(), "light jobs are not part of the generation race");
    let mut q = inbox.q.lock().expect("inbox");
    assert!(matches!(q.pop(), Some(Job::Snapshot { generation: 5, .. })), "High first");
    assert!(matches!(q.pop(), Some(Job::Snapshot { light: true, .. })), "then Low");
}

/// D3-C2 (аудит 2026-09-23): CloseImage выпалывает pending light
/// Snapshot job'ы этого образа. Идущие уже (popped) — не трогаются,
/// но их результаты дропаются `handle_msg` префиксом «msg for closed
/// tab dropped». Остальные светлые — соседа, background — остаются.
#[test]
fn close_image_purges_pending_light_snapshots_of_that_image_only() {
    let (tx, rx) = mpsc::channel();
    let inbox = JobInbox::new(tx);
    // Три образа × два вида (foreground Low / background Background).
    inbox.push(light_snapshot_of(1, 0x1000, false));
    inbox.push(light_snapshot_of(1, 0x2000, true));
    inbox.push(light_snapshot_of(2, 0x1000, false));
    inbox.push(light_snapshot_of(2, 0x2000, true));
    inbox.push(light_snapshot_of(3, 0x1000, false));
    // Полный snapshot (High) — образ 1: тестируем, что full НЕ трогаем.
    inbox.push(full_snapshot(0x3000, 7));

    // Закрываем образ 1.
    inbox.push(Job::CloseImage { image_id: 1 });

    // Superseded для light-эвикции не шлём — UI уже почистил слоты.
    assert!(rx.try_recv().is_err(), "no Msg::Superseded for light purge on CloseImage");

    let mut q = inbox.q.lock().expect("inbox");
    let mut popped = Vec::new();
    while let Some(j) = q.pop() {
        popped.push(j);
    }

    // Что должно остаться: full для image_id=1 (High), light image_id=2
    // и image_id=3 в своих очередях, плюс сам CloseImage (High).
    let light_remaining: Vec<u64> = popped
        .iter()
        .filter_map(|j| match j {
            Job::Snapshot { light: true, image_id, .. } => Some(*image_id),
            _ => None,
        })
        .collect();
    assert_eq!(
        light_remaining,
        vec![2, 3, 2],
        "image 1's light jobs are gone; image 2 & 3's stay (order: Low then Background)"
    );
    assert!(
        popped
            .iter()
            .any(|j| matches!(j, Job::Snapshot { light: false, generation: 7, image_id: 1, .. })),
        "the full Snapshot for image 1 stays — persistence/rename policies"
    );
    assert!(
        popped.iter().any(|j| matches!(j, Job::CloseImage { image_id: 1 })),
        "CloseImage itself remains in the queue for the worker"
    );
}

/// UI-C-14: закрытие вкладки с эпохой выпалывает **все** её задания в
/// очереди и отменяет бегущие; вкладка с тем же id под новой эпохой
/// свои задания сохраняет.
#[test]
fn close_image_with_an_epoch_purges_that_tabs_jobs_only() {
    let (tx, _rx) = mpsc::channel();
    let inbox = JobInbox::new(tx);
    let load = |id| Job::LoadFunctions {
        image_id: id,
        path: PathBuf::from("x.exe"),
        pdb: None,
        overlay: BTreeMap::new(),
        project: None,
        sha: None,
        identity: None,
    };
    inbox.push_tagged(5, load(1));
    inbox.push_tagged(5, Job::LoadStrings { image_id: 1 });
    inbox.push_tagged(5, light_snapshot_of(1, 0x10, false));
    inbox.push_tagged(6, load(1));
    inbox.push_tagged(6, light_snapshot_of(1, 0x20, true));
    inbox.push_tagged(5, Job::CloseImage { image_id: 1 });
    assert!(inbox.is_cancelled(5));
    assert!(!inbox.is_cancelled(6));
    assert!(!inbox.is_cancelled(0), "untagged work is never cancelled");
    let mut q = inbox.q.lock().expect("inbox");
    let left: Vec<(u64, &'static str)> = std::iter::from_fn(|| q.pop_tagged())
        .map(|(e, j)| {
            let kind = match j {
                Job::LoadFunctions { .. } => "load",
                Job::CloseImage { .. } => "close",
                Job::Snapshot { .. } => "snap",
                _ => "other",
            };
            (e, kind)
        })
        .collect();
    assert_eq!(left, vec![(6, "load"), (5, "close"), (6, "snap")]);
}

#[test]
fn priority_queue_pops_high_before_low() {
    let mut q = PriQueues::new();
    q.push(light_snapshot_of(99, 0, false));
    q.push(Job::ProbeSample { image_id: 1, path: PathBuf::from("no-such-probe.bin") });
    q.push(Job::Open { path: PathBuf::from("no-such-open-priority.exe"), samples: None });
    let kinds: Vec<_> = (0..3)
        .map(|_| match q.pop().expect("job") {
            Job::Open { .. } => "open",
            Job::ProbeSample { .. } => "probe",
            Job::Snapshot { .. } => "snap",
            _ => "other",
        })
        .collect();
    assert_eq!(kinds, vec!["open", "probe", "snap"], "got {kinds:?}");
}

/// PROF-1: глубина очереди для графика `worker.queue` — все приоритеты.
#[test]
fn queued_counts_every_priority() {
    let mut q = PriQueues::new();
    assert_eq!(q.queued(), 0);
    q.push(light_snapshot_of(99, 0, false));
    q.push(Job::ProbeSample { image_id: 1, path: PathBuf::from("no-such-probe.bin") });
    q.push(Job::Open { path: PathBuf::from("no-such-open-priority.exe"), samples: None });
    assert_eq!(q.queued(), 3);
    let _ = q.pop().expect("job");
    assert_eq!(q.queued(), 2);
}

#[test]
fn job_priority_mapping() {
    let low = light_snapshot_of(1, 0, false);
    assert_eq!(job_priority(&low), JobPriority::Low);
    let mid = Job::Search {
        image_id: 1,
        seq: 1,
        mode: SearchMode::Name,
        query: "a".into(),
        addr: None,
        options: Default::default(),
        overlay: BTreeMap::new(),
        names: Arc::new(BTreeMap::new()),
    };
    assert_eq!(job_priority(&mid), JobPriority::Mid);
    let high = Job::Open { path: PathBuf::from("a.exe"), samples: None };
    assert_eq!(job_priority(&high), JobPriority::High);
    let high_snap = Job::Snapshot {
        image_id: 1,
        addr: 0,
        rva: 0,
        names: Arc::new(BTreeMap::new()),
        display: vect_db::NameDisplay::default(),
        frame_names: false,
        prev_addr: None,
        next_addr: None,
        light: false,
        background: true,
        generation: 1,
        open_gen: 0,
        names_version: 0,
    };
    assert_eq!(job_priority(&high_snap), JobPriority::High, "only light jobs rank by tab");
    assert_eq!(job_priority(&Job::CloseImage { image_id: 1 }), JobPriority::High);
}

#[test]
fn background_light_snapshots_go_after_the_foreground_ones() {
    // Several samples at once: the tab the user looks at fills its map
    // first; other tabs' autoanalyze runs after it — and never ahead of
    // interactive work (High) or user-initiated search/catalog (Mid).
    // The job itself says which it is: no shared «current tab» state
    // that could lag a frame behind the UI.
    assert_eq!(job_priority(&light_snapshot_of(1, 0x10, false)), JobPriority::Low);
    assert_eq!(job_priority(&light_snapshot_of(2, 0x10, true)), JobPriority::Background);
    assert!(JobPriority::Low < JobPriority::Background, "Background is the last queue");

    let (tx, _rx) = mpsc::channel();
    let inbox = JobInbox::new(tx);
    inbox.push(light_snapshot_of(1, 0x10, true));
    inbox.push(light_snapshot_of(2, 0x20, false));
    inbox.push(Job::PersistFunctionIndex {
        project: PathBuf::from("p.vectre"),
        image_id: 1,
        index: vect_project::FunctionIndex {
            bits: 64,
            base: 0,
            entry: None,
            rows: vec![],
            facts: String::new(),
        },
        source: vect_project::IndexSource::capture(
            &std::env::current_exe().expect("exe"),
            &[],
            vect_db::DISCOVERY_ANALYZER,
        )
        .expect("stat"),
    });
    inbox.push(full_snapshot(0x30, 7));
    let mut q = inbox.q.lock().expect("inbox");
    let order: Vec<String> = std::iter::from_fn(|| q.pop())
        .map(|j| match j {
            Job::Snapshot { image_id, rva, light, .. } => {
                format!("{}snap {image_id}:{rva:#x}", if light { "light " } else { "" })
            }
            Job::PersistFunctionIndex { .. } => "persist".into(),
            _ => "other".into(),
        })
        .collect();
    assert_eq!(
        order,
        vec!["snap 1:0x30", "light snap 2:0x20", "persist", "light snap 1:0x10"],
        "interactive first, then the foreground tab's map, then the rest"
    );
}
