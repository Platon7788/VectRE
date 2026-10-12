use super::*;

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
    let record = ImageTab::from_path_with_hash(
        7,
        std::path::Path::new("p.exe"),
        vect_project::ImageKind::Pe,
        sha,
    );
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
    });
    let tag = agent_tag();
    app.agent.opening.insert(tag, OpenReq { env, shown: "copy.exe".into() });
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
