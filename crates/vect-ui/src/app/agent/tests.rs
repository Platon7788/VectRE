use super::*;

/// Файл образца на месте: иначе VectRE спросила бы, где он.
fn sample_file() -> std::path::PathBuf {
    let path = std::env::temp_dir().join("p.exe");
    if !path.exists() {
        std::fs::write(&path, b"MZ").expect("a sample file");
    }
    path
}

#[test]
fn agent_tags_do_not_collide_with_hub_tags_or_epochs() {
    let t = agent_tag();
    assert!(is_agent_tag(t));
    assert!(!crate::project_hub::is_hub_tag(t));
    assert!(!is_agent_tag(crate::project_hub::HUB_TAG | 5));
    assert!(!is_agent_tag(42), "a tab epoch is not an agent tag");
}

/// DUP-1: `open` агента копии образца, чья вкладка проекта уже открыта
/// (другой путь, тот же хеш), — id этой вкладки, вторая не заводится, тоста
/// пользователю нет.
#[test]
fn an_agent_open_of_an_open_sample_gets_its_tab() {
    use crate::view::{ImageTab, scratch_image_id};
    use crate::worker::Msg;
    let sha = [0x6bu8; 32];
    let mut app = App::new(|| {});
    let project =
        std::env::temp_dir().join(format!("vect-ui-dup-agent-{}.vectre", std::process::id()));
    let record = ImageTab::from_path_with_hash(7, &sample_file(), vect_project::ImageKind::Pe, sha);
    app.handle_msg(Msg::OpenedProject {
        path: project,
        images: vec![record],
        overlay: Default::default(),
        comments: Default::default(),
        user_functions: Default::default(),
    });
    app.open_project_sample(7);
    app.toasts = Default::default();

    let (env, _rx) = Envelope::for_test(vect_mcp::AgentCmd::Open {
        path: "copy.exe".into(),
        shown: "copy.exe".into(),
        tab: None,
        project: None,
    });
    let tag = agent_tag();
    app.agent.opening.insert(tag, OpenReq { env, shown: "copy.exe".into(), project: None });
    let copy = ImageTab::from_path_with_hash(
        scratch_image_id(&sha),
        std::path::Path::new("copy.exe"),
        vect_project::ImageKind::Pe,
        sha,
    );
    app.on_agent_reply(tag, Msg::OpenedScratch { image: copy });
    let tabs: Vec<u64> = app.view.images().iter().map(|i| i.image_id).collect();
    assert_eq!(tabs, vec![7], "no second tab of the sample");
    assert_eq!(app.agent.waiting.iter().map(|(id, _)| *id).collect::<Vec<_>>(), vec![7]);
    assert!(app.analysis_unlocked.contains(&7), "the agent's open unlocks the project tab");
    assert!(app.toasts.is_empty(), "the agent is answered, the user is not toasted");
}

/// Два открытых проекта A и B, в обоих записан образец с хешем `sha`
/// (A — запись 1, B — запись 2); открыта вкладка A.
fn two_projects_with(sha: [u8; 32]) -> (App, std::path::PathBuf, std::path::PathBuf) {
    use crate::view::ImageTab;
    use crate::worker::Msg;
    let mut app = App::new(|| {});
    app.phase = super::super::Phase::Main;
    let dir = std::env::temp_dir();
    let (a, b) = (
        dir.join(format!("vect-ui-mp3-agent-a-{}.vectre", std::process::id())),
        dir.join(format!("vect-ui-mp3-agent-b-{}.vectre", std::process::id())),
    );
    for (path, record) in [(&a, 1), (&b, 2)] {
        let tab =
            ImageTab::from_path_with_hash(record, &sample_file(), vect_project::ImageKind::Pe, sha);
        app.handle_msg(Msg::OpenedProject {
            path: path.clone(),
            images: vec![tab],
            overlay: Default::default(),
            comments: Default::default(),
            user_functions: Default::default(),
        });
        if record == 1 {
            app.open_project_sample(1);
        }
    }
    (app, a, b)
}

/// MP-3: `open(path, project: B)` агента — вкладка образца B (рядом с
/// вкладкой A того же образца), не вкладка A; без проекта, когда образец
/// держат вкладки двух проектов, — отказ со списком.
#[test]
fn an_agent_open_names_the_project_of_its_tab() {
    use crate::view::{ImageTab, project_tab_id, scratch_image_id};
    use crate::worker::Msg;
    let sha = [0x7cu8; 32];
    let (mut app, _a, b) = two_projects_with(sha);
    let copy = || {
        ImageTab::from_path_with_hash(
            scratch_image_id(&sha),
            std::path::Path::new("copy.exe"),
            vect_project::ImageKind::Pe,
            sha,
        )
    };
    let open = |project: Option<std::path::PathBuf>| {
        Envelope::for_test(vect_mcp::AgentCmd::Open {
            path: "copy.exe".into(),
            shown: "copy.exe".into(),
            tab: None,
            project,
        })
    };
    let (env, _rx) = open(Some(b.clone()));
    let tag = agent_tag();
    app.agent.opening.insert(tag, OpenReq { env, shown: "copy.exe".into(), project: Some(b) });
    app.on_agent_reply(tag, Msg::OpenedScratch { image: copy() });
    let b2 = project_tab_id(1, 2).expect("slot 1");
    let tabs: Vec<u64> = app.view.images().iter().map(|i| i.image_id).collect();
    assert_eq!(tabs, vec![1, b2], "B's tab next to A's");
    assert_eq!(app.agent.waiting.iter().map(|(id, _)| *id).collect::<Vec<_>>(), vec![b2]);

    // Без проекта — образец держат вкладки A и B: отказ, не первая.
    let (env, mut rx) = open(None);
    let tag = agent_tag();
    app.agent.opening.insert(tag, OpenReq { env, shown: "copy.exe".into(), project: None });
    app.on_agent_reply(tag, Msg::OpenedScratch { image: copy() });
    app.flush_agent_replies();
    match rx.try_recv() {
        Ok(vect_mcp::AgentReply::Failed(text)) => {
            assert!(text.contains("is open in the GUI as 2 tabs"), "{text}");
            assert!(text.ends_with("pass `project`"), "{text}");
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
    assert_eq!(app.view.images().len(), 2, "no loose tab");
}

/// MP-3: агент назвал проект, где образца нет, — отказ (добавление образца
/// от имени агента — SCR-2), вкладка не открывается.
#[test]
fn an_agent_open_in_a_project_without_the_sample_is_refused() {
    use crate::view::{ImageTab, scratch_image_id};
    use crate::worker::Msg;
    let (mut app, _a, b) = two_projects_with([0x7du8; 32]);
    let other = [0x11u8; 32];
    let (env, mut rx) = Envelope::for_test(vect_mcp::AgentCmd::Open {
        path: "other.exe".into(),
        shown: "other.exe".into(),
        tab: None,
        project: Some(b.clone()),
    });
    let tag = agent_tag();
    app.agent.opening.insert(tag, OpenReq { env, shown: "other.exe".into(), project: Some(b) });
    let image = ImageTab::from_path_with_hash(
        scratch_image_id(&other),
        std::path::Path::new("other.exe"),
        vect_project::ImageKind::Pe,
        other,
    );
    app.on_agent_reply(tag, Msg::OpenedScratch { image });
    app.flush_agent_replies();
    match rx.try_recv() {
        Ok(vect_mcp::AgentReply::Failed(text)) => {
            assert!(text.contains("is not a sample of"), "{text}");
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
    assert_eq!(app.view.images().len(), 1);
}

/// RGN-3: `open` агента сырого региона без `base`/`bits` — отказ агенту с
/// нужными аргументами, не модалка пользователю.
#[test]
fn an_agent_open_of_an_unanswered_region_is_refused_not_asked() {
    use crate::worker::Msg;
    let mut app = App::new(|| {});
    let (env, _rx) = Envelope::for_test(vect_mcp::AgentCmd::Open {
        path: "piece.bin".into(),
        shown: "piece.bin".into(),
        tab: None,
        project: None,
    });
    let tag = agent_tag();
    app.agent.opening.insert(tag, OpenReq { env, shown: "piece.bin".into(), project: None });
    let why = "RGN0030: … give them: MCP open with base, bits".to_owned();
    app.on_agent_reply(
        tag,
        Msg::RegionAsk {
            path: "piece.bin".into(),
            project: None,
            file_sha256: [1; 32],
            why: why.clone(),
        },
    );
    assert!(app.region_asks.is_empty(), "the user is not asked for the agent");
    assert!(
        matches!(app.agent.ready.as_slice(), [(_, AgentReply::Failed(t))] if *t == why),
        "the agent gets the refusal"
    );
}
