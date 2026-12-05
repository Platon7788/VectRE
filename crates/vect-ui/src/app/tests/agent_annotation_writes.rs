//! A failed agent write never publishes an annotation or a change event.

use super::*;
use std::path::PathBuf;
use std::sync::atomic::AtomicU64;
use vect_mcp::{AgentCmd, AgentReply, TabRef};
use vect_project::{ItemKind, Project};

const SAVED: &str = "saved_annotation";
const REFUSED: &str = "unsaved_annotation";
const PREVIOUS_AGENT: &str = "agent:annotation-owner";
const NEXT_AGENT: &str = "agent:annotation-caller";
const RVA: u64 = crate::pe_fixture::TEXT_RVA as u64;

struct Fixture {
    dir: PathBuf,
    project: PathBuf,
    sample: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "vect-ui-agent-annotation-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).expect("owned fixture directory");
        Self { project: dir.join("annotations.vectre"), sample: dir.join("owned.exe"), dir }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.project);
        let _ = std::fs::remove_file(&self.sample);
        let _ = std::fs::remove_dir(&self.dir);
    }
}

fn command(kind: ItemKind, tab: TabRef, addr: u64, value: &str, origin: &str) -> AgentCmd {
    match kind {
        ItemKind::Name => AgentCmd::Rename {
            tab,
            addr,
            name: value.to_owned(),
            origin: origin.to_owned(),
            expect: None,
        },
        ItemKind::Comment => AgentCmd::Comment {
            tab,
            addr,
            text: value.to_owned(),
            origin: origin.to_owned(),
            expect: None,
        },
        ItemKind::Seed => unreachable!(),
    }
}

fn visible(app: &App, image_id: u64, addr: u64, kind: ItemKind) -> Option<String> {
    match kind {
        ItemKind::Name => app.harness_row_name(image_id, addr),
        ItemKind::Comment => app.harness_comment(image_id, addr),
        ItemKind::Seed => unreachable!(),
    }
}

fn write_refusal_keeps_confirmed_annotation(kind: ItemKind) {
    let fixture = Fixture::new();
    let bytes = crate::pe_fixture::x64().with_text(vec![0xc3]).build();
    std::fs::write(&fixture.sample, &bytes).expect("write the owned PE fixture");
    let image = Arc::new(vect_image::Image::open_bytes(&bytes).expect("parse the owned PE"));
    let base = image.base();
    let addr = base + RVA;
    let project = Project::create(&fixture.project).expect("create the .vectre fixture");
    let image_id = project.add_image(&fixture.sample, None).expect("add the owned PE");
    drop(project);

    // Keep the real App command gate and writer; the loaded view is seeded
    // without discovery so the writer's acknowledgements are all we await.
    let mut app = App::headless(Default::default(), || {});
    let mut tab = crate::view::ImageTab::from_path_with_hash(
        image_id,
        &fixture.sample,
        ImageKind::Pe,
        [0; 32],
    );
    tab.base = base;
    tab.bits = 64;
    app.view.set_project(fixture.project.clone(), vec![tab]);
    app.view.set_functions(
        image_id,
        vec![crate::view::FunctionRow::folded(addr, base, None, None)],
        None,
    );
    app.note_agent_slot(image_id, Some(image), Some(fixture.sample.clone()));
    app.epoch_of(image_id);
    let tab = app.harness_tab_ref(image_id).expect("the live GUI tab");

    let mut saved = app.harness_inject(command(kind, tab, addr, SAVED, PREVIOUS_AGENT));
    app.shutdown_mcp_host(); // Settles writer acknowledgements and flushes the envelope replies.
    assert!(matches!(saved.try_recv(), Ok(AgentReply::Done { changed: true, .. })));
    assert_eq!(visible(&app, image_id, addr, kind).as_deref(), Some(SAVED));
    let seq = app.agent.changes.last_seq();

    // The stopped writer emits the real error acknowledgement with this
    // command's ticket through ProjectSink, not a gate-policy refusal.
    assert!(app.worker.shutdown(Duration::from_secs(3)));
    let mut refused = app.harness_inject(command(kind, tab, addr, REFUSED, NEXT_AGENT));
    assert_eq!(app.harness_pending_writes(), 1, "the write reached the writer gate");
    let mut racing = app.harness_inject(command(kind, tab, addr, "racing_value", NEXT_AGENT));
    assert_eq!(app.harness_pending_writes(), 1, "only one edit can be pending on the key");
    let in_flight = visible(&app, image_id, addr, kind);
    app.shutdown_mcp_host();
    assert!(matches!(refused.try_recv(), Ok(AgentReply::Failed(_))));
    assert!(
        matches!(racing.try_recv(), Ok(AgentReply::Refused(reason)) if reason.contains("still being saved"))
    );
    assert_eq!(app.harness_pending_writes(), 0);
    assert_eq!(
        [in_flight.as_deref(), visible(&app, image_id, addr, kind).as_deref()],
        [Some(SAVED), Some(SAVED)],
        "the unacknowledged or failed agent annotation was exposed in the view"
    );
    let changes = app.agent.changes.since(seq, 32);
    assert!(
        changes.changes.is_empty(),
        "the refused write must not appear in the success change stream: {changes:?}"
    );
    assert_eq!(
        app.agent.owners.get(&(image_id, kind, RVA)).map(String::as_str),
        Some(PREVIOUS_AGENT)
    );

    let disk = Project::open_read(&fixture.project).expect("reopen the confirmed project");
    let values = match kind {
        ItemKind::Name => disk.names().expect("saved names"),
        ItemKind::Comment => disk.comments().expect("saved comments"),
        ItemKind::Seed => unreachable!(),
    };
    assert_eq!(values.get(&(image_id, RVA)).map(String::as_str), Some(SAVED));
    assert_eq!(
        disk.owner_of(kind, image_id, RVA).expect("read owner").expect("saved owner").origin,
        PREVIOUS_AGENT
    );
}

#[test]
fn failed_agent_rename_is_neither_visible_nor_published() {
    write_refusal_keeps_confirmed_annotation(ItemKind::Name);
}

#[test]
fn failed_agent_comment_is_neither_visible_nor_published() {
    write_refusal_keeps_confirmed_annotation(ItemKind::Comment);
}
