use super::*;
use crate::view::ImageTab;

struct Fixture {
    projects: Vec<PathBuf>,
    current: Option<PathBuf>,
    peeks: HashMap<PathBuf, SamplesPeek>,
    free: Vec<FreeEntry>,
}

fn not_loading(_: &Path) -> bool {
    false
}

impl Fixture {
    fn base(&self) -> Base<'_> {
        Base {
            projects: &self.projects,
            current: Open { active: self.current.as_deref(), all: self.current.as_slice() },
            peeks: &self.peeks,
            free: &self.free,
            loading: &not_loading,
        }
    }
}

fn p(s: &str) -> PathBuf {
    PathBuf::from(format!("/proj/{s}.vectre"))
}

fn f(s: &str) -> PathBuf {
    PathBuf::from(format!("/bin/{s}"))
}

fn tab(id: u64, name: &str, sha: u8) -> ImageTab {
    ImageTab::from_path_with_hash(id, &f(name), ImageKind::Pe, [sha; 32])
}

fn meta(name: &str) -> SampleMeta {
    SampleMeta { path: f(name), kind: Some(ImageKind::Pe), sha256: None }
}

/// A (текущий): a.dll#1, b.dll#2; B: c.dll#1; C — не прочитан;
/// свободные: x.exe.
fn fixture() -> Fixture {
    let mut peeks = HashMap::new();
    peeks.insert(p("A"), SamplesPeek::Ready(vec![tab(1, "a.dll", 1), tab(2, "b.dll", 2)]));
    peeks.insert(p("B"), SamplesPeek::Ready(vec![tab(1, "c.dll", 3)]));
    Fixture {
        projects: vec![p("A"), p("B"), p("C")],
        current: Some(p("A")),
        peeks,
        free: vec![FreeEntry { meta: meta("x.exe"), added: 7 }],
    }
}

fn names(view: &View, project: &str) -> Vec<String> {
    match &view.project(&p(project)).expect("project").samples {
        SamplesView::Ready(s) => s.iter().map(|s| s.meta.name()).collect(),
        other => panic!("{project}: {other:?}"),
    }
}

fn free_names(view: &View) -> Vec<String> {
    view.free.iter().map(|f| f.meta.name()).collect()
}

#[test]
fn the_base_groups_samples_under_their_projects() {
    let fx = fixture();
    let view = Plan::default().project(&fx.base());
    assert_eq!(view.projects.len(), 3);
    assert!(view.project(&p("A")).is_some_and(|p| p.current));
    assert_eq!(names(&view, "A"), ["a.dll", "b.dll"]);
    assert_eq!(names(&view, "B"), ["c.dll"]);
    assert_eq!(view.project(&p("C")).map(|p| &p.samples), Some(&SamplesView::Unknown));
    assert_eq!(free_names(&view), ["x.exe"]);
}

#[test]
fn attaching_a_free_sample_moves_it_out_of_the_free_list() {
    let fx = fixture();
    let mut plan = Plan::default();
    let seq = plan
        .push(&fx.base(), Op::Attach { src: Src::Free, meta: meta("x.exe"), to: p("B") })
        .expect("attach");
    let view = plan.project(&fx.base());
    assert_eq!(names(&view, "B"), ["c.dll", "x.exe"]);
    assert!(free_names(&view).is_empty());
    let steps = plan.compile(&fx.base());
    assert_eq!(steps.len(), 1);
    let Some(Action::Add { project, items }) = &steps[0].action else { panic!("an add step") };
    assert_eq!((project, items.len()), (&p("B"), 1));
    assert_eq!(items[0].path, f("x.exe"));
    assert_eq!(items[0].on_ok, vec![Effect::FreeRemove(f("x.exe"))]);
    // Undo returns it.
    assert_eq!(plan.undo(&fx.base(), seq), 1);
    assert_eq!(free_names(&plan.project(&fx.base())), ["x.exe"]);
}

/// Файлы, добавленные подряд в один проект, — один шаг (одно задание
/// писателю); добавление в другой проект между ними начинает новый.
#[test]
fn consecutive_attaches_to_one_project_are_one_step() {
    let fx = fixture();
    let mut plan = Plan::default();
    let attach = |name: &str, to: &str| Op::Attach { src: Src::File, meta: meta(name), to: p(to) };
    let ops = vec![
        attach("1.exe", "B"),
        attach("2.exe", "B"),
        attach("3.exe", "A"),
        attach("4.exe", "B"),
    ];
    assert!(plan.push_many(&fx.base(), ops).iter().all(Result::is_ok));
    let steps = plan.compile(&fx.base());
    let shape: Vec<(PathBuf, Vec<PathBuf>)> = steps
        .iter()
        .map(|s| match &s.action {
            Some(Action::Add { project, items }) => {
                (project.clone(), items.iter().map(|i| i.path.clone()).collect())
            }
            other => panic!("an add step, got {other:?}"),
        })
        .collect();
    assert_eq!(
        shape,
        [
            (p("B"), vec![f("1.exe"), f("2.exe")]),
            (p("A"), vec![f("3.exe")]),
            (p("B"), vec![f("4.exe")])
        ]
    );
}

#[test]
fn a_duplicate_or_an_unloaded_target_is_rejected() {
    let fx = fixture();
    let mut plan = Plan::default();
    let dup = Op::Attach { src: Src::File, meta: meta("a.dll"), to: p("A") };
    assert_eq!(plan.push(&fx.base(), dup), Err(Reject::AlreadyInProject));
    let same_hash = SampleMeta { path: f("copy.dll"), kind: None, sha256: Some([3; 32]) };
    let dup = Op::Attach { src: Src::File, meta: same_hash, to: p("B") };
    assert_eq!(plan.push(&fx.base(), dup), Err(Reject::AlreadyInProject), "same sha256");
    let unloaded = Op::Attach { src: Src::File, meta: meta("n.dll"), to: p("C") };
    assert_eq!(plan.push(&fx.base(), unloaded), Err(Reject::NotLoaded));
    assert!(plan.is_empty());
}

#[test]
fn a_move_is_one_step_that_carries_the_annotations() {
    let fx = fixture();
    let mut plan = Plan::default();
    let op = Op::Attach {
        src: Src::Stored { project: p("A"), image_id: 2 },
        meta: meta("b.dll"),
        to: p("B"),
    };
    plan.push(&fx.base(), op).expect("move");
    let view = plan.project(&fx.base());
    assert_eq!(names(&view, "A"), ["a.dll"]);
    assert_eq!(names(&view, "B"), ["c.dll", "b.dll"]);
    assert!(!plan.is_destructive(), "the annotations move along with the sample");
    let steps = plan.compile(&fx.base());
    assert_eq!(steps.len(), 1);
    assert_eq!(steps[0].action, Some(Action::Move { from: p("A"), image_id: 2, to: p("B") }));
}

#[test]
fn detach_frees_the_sample_and_a_pending_attach_can_be_retargeted() {
    let fx = fixture();
    let mut plan = Plan::default();
    plan.push(&fx.base(), Op::Detach { project: p("B"), image_id: 1, meta: meta("c.dll") })
        .expect("detach");
    let view = plan.project(&fx.base());
    assert!(names(&view, "B").is_empty());
    assert_eq!(free_names(&view), ["x.exe", "c.dll"]);
    let steps = plan.compile(&fx.base());
    assert!(matches!(&steps[0].on_ok[..], [Effect::FreeAdd(e)] if e.meta.path == f("c.dll")));

    // A pending attach dragged on to another project is retargeted, not stacked.
    let seq = plan
        .push(&fx.base(), Op::Attach { src: Src::File, meta: meta("n.dll"), to: p("A") })
        .expect("attach");
    plan.retarget(&fx.base(), seq, &p("B")).expect("retarget");
    let view = plan.project(&fx.base());
    assert_eq!(names(&view, "B"), ["n.dll"]);
    assert_eq!(plan.len(), 2);
    // …and dropped on the free list it becomes an AddFree.
    plan.unattach(&fx.base(), seq).expect("unattach");
    assert!(plan.ops().iter().any(|(_, op)| matches!(op, Op::AddFree(m) if m.path == f("n.dll"))));
    assert_eq!(free_names(&plan.project(&fx.base())), ["x.exe", "c.dll", "n.dll"]);
}

#[test]
fn moving_back_to_the_source_project_cancels_the_move() {
    let fx = fixture();
    let mut plan = Plan::default();
    let seq = plan
        .push(
            &fx.base(),
            Op::Attach {
                src: Src::Stored { project: p("A"), image_id: 1 },
                meta: meta("a.dll"),
                to: p("B"),
            },
        )
        .expect("move");
    plan.retarget(&fx.base(), seq, &p("A")).expect("back");
    assert!(plan.is_empty());
    assert_eq!(names(&plan.project(&fx.base()), "A"), ["a.dll", "b.dll"]);
}

#[test]
fn create_rename_and_undo_cascade() {
    let fx = fixture();
    let mut plan = Plan::default();
    let create = plan.push(&fx.base(), Op::CreateProject(p("N"))).expect("create");
    assert_eq!(plan.push(&fx.base(), Op::CreateProject(p("A"))), Err(Reject::ProjectExists));
    // Rename of a fresh project rewrites its create.
    plan.rename(&fx.base(), &p("N"), p("M")).expect("rename new");
    assert_eq!(plan.ops(), &[(create, Op::CreateProject(p("M")))]);
    // Attach into it, then undo the create: the attach goes too.
    plan.push(&fx.base(), Op::Attach { src: Src::Free, meta: meta("x.exe"), to: p("M") })
        .expect("attach");
    assert_eq!(plan.undo(&fx.base(), create), 2, "dependent attach dropped");
    assert!(plan.is_empty());
    assert_eq!(free_names(&plan.project(&fx.base())), ["x.exe"]);
}

#[test]
fn renaming_a_stored_project_keeps_its_disk_path_and_rejects_clashes() {
    let fx = fixture();
    let mut plan = Plan::default();
    assert_eq!(plan.rename(&fx.base(), &p("A"), p("B")), Err(Reject::ProjectExists));
    plan.rename(&fx.base(), &p("A"), p("A2")).expect("rename");
    let view = plan.project(&fx.base());
    let a2 = view.project(&p("A2")).expect("renamed");
    assert_eq!(a2.was.as_deref(), Some(p("A").as_path()));
    assert!(a2.current, "the open project stays current under its new name");
    assert_eq!(a2.disk_path(), p("A"));
    assert_eq!(names(&view, "A2"), ["a.dll", "b.dll"]);
}

#[test]
fn deleting_a_project_frees_its_samples() {
    let fx = fixture();
    let mut plan = Plan::default();
    plan.push(&fx.base(), Op::DeleteProject(p("A"))).expect("delete");
    let view = plan.project(&fx.base());
    assert!(view.project(&p("A")).is_none());
    assert_eq!(free_names(&view), ["x.exe", "a.dll", "b.dll"]);
    let steps = plan.compile(&fx.base());
    assert_eq!(
        steps[0].action,
        Some(Action::File(ProjectFileOp::Delete { path: p("A"), samples_dir: None }))
    );
    assert_eq!(steps[0].on_ok.len(), 2);
    assert!(plan.is_destructive());
    let del = plan.deletions(&fx.base());
    assert_eq!(del.len(), 1);
    let names: Vec<String> = del[0].samples.iter().flatten().map(SampleMeta::name).collect();
    assert_eq!(names, ["a.dll", "b.dll"], "the confirmation lists them");
}

/// RV-H 11: проект с непрочитанным списком семплов не удаляется —
/// его семплы не стали бы свободными; нечитаемый — удаляется, и
/// писателю сказано, что так и задумано.
#[test]
fn a_project_with_unread_samples_cannot_be_deleted() {
    let mut fx = fixture();
    let mut plan = Plan::default();
    assert_eq!(plan.push(&fx.base(), Op::DeleteProject(p("C"))), Err(Reject::NotLoaded));
    fx.peeks.insert(p("C"), SamplesPeek::Loading);
    assert_eq!(plan.push(&fx.base(), Op::DeleteProject(p("C"))), Err(Reject::NotLoaded));
    assert!(plan.is_empty());

    fx.peeks.insert(p("C"), SamplesPeek::Failed("bad file".into()));
    plan.push(&fx.base(), Op::DeleteProject(p("C"))).expect("unreadable: nothing to free");
    assert_eq!(plan.deletions(&fx.base())[0].samples, None);
    let steps = plan.compile(&fx.base());
    assert_eq!(
        steps[0].action,
        Some(Action::File(ProjectFileOp::Delete { path: p("C"), samples_dir: None }))
    );

    // A move out of A before its deletion: the moved sample is not
    // listed as freed.
    let mut plan = Plan::default();
    plan.push(
        &fx.base(),
        Op::Attach {
            src: Src::Stored { project: p("A"), image_id: 1 },
            meta: meta("a.dll"),
            to: p("B"),
        },
    )
    .expect("move");
    plan.push(&fx.base(), Op::DeleteProject(p("A"))).expect("delete");
    let del = plan.deletions(&fx.base());
    let names: Vec<String> = del[0].samples.iter().flatten().map(SampleMeta::name).collect();
    assert_eq!(names, ["b.dll"]);
}

#[test]
fn the_current_project_cannot_be_forgotten() {
    let fx = fixture();
    let mut plan = Plan::default();
    assert_eq!(plan.push(&fx.base(), Op::ForgetProject(p("A"))), Err(Reject::IsCurrent));
    plan.push(&fx.base(), Op::ForgetProject(p("C"))).expect("forget");
    assert!(plan.project(&fx.base()).project(&p("C")).is_none());
    assert!(!plan.is_destructive());
}

#[test]
fn a_base_change_drops_the_edits_it_invalidates() {
    let mut fx = fixture();
    let mut plan = Plan::default();
    plan.push(&fx.base(), Op::Attach { src: Src::Free, meta: meta("x.exe"), to: p("B") })
        .expect("attach");
    plan.push(&fx.base(), Op::AddFree(meta("y.exe"))).expect("add free");
    // Someone else removed x.exe from the free list.
    fx.free.clear();
    assert_eq!(plan.normalize(&fx.base()), 1);
    assert_eq!(plan.len(), 1);
    assert_eq!(free_names(&plan.project(&fx.base())), ["y.exe"]);
}

#[test]
fn a_project_being_reread_keeps_the_edits_into_it() {
    // After a writer reply the hub re-reads projects: their lists go
    // `Loading` for a moment. Edits already in the plan must survive
    // that, while a *new* edit into an unread project is refused.
    let mut fx = fixture();
    let mut plan = Plan::default();
    plan.push(&fx.base(), Op::Attach { src: Src::Free, meta: meta("x.exe"), to: p("B") })
        .expect("attach");
    plan.push(&fx.base(), Op::Detach { project: p("A"), image_id: 1, meta: meta("a.dll") })
        .expect("detach");
    fx.peeks.insert(p("A"), SamplesPeek::Loading);
    fx.peeks.insert(p("B"), SamplesPeek::Loading);
    assert_eq!(plan.normalize(&fx.base()), 0);
    assert_eq!(plan.len(), 2);
    assert_eq!(free_names(&plan.project(&fx.base())), ["a.dll"]);
    let late = Op::Attach { src: Src::File, meta: meta("z.dll"), to: p("B") };
    assert_eq!(plan.push(&fx.base(), late), Err(Reject::NotLoaded));
    assert_eq!(plan.compile(&fx.base()).len(), 2);
}

#[test]
fn push_many_reports_each_edit() {
    let fx = fixture();
    let mut plan = Plan::default();
    let out = plan.push_many(
        &fx.base(),
        vec![Op::AddFree(meta("y.exe")), Op::AddFree(meta("y.exe")), Op::ForgetFree(f("x.exe"))],
    );
    assert!(out[0].is_ok());
    assert_eq!(out[1], Err(Reject::AlreadyFree));
    assert!(out[2].is_ok());
    assert_eq!(free_names(&plan.project(&fx.base())), ["y.exe"]);
}

#[test]
fn project_names_are_validated() {
    assert_eq!(project_file_name("  demo "), Ok("demo.vectre".into()));
    assert_eq!(project_file_name("demo.vectre"), Ok("demo.vectre".into()));
    assert_eq!(project_file_name(""), Err(NameError::Empty));
    assert_eq!(project_file_name(".vectre"), Err(NameError::Empty));
    assert_eq!(project_file_name("a/b"), Err(NameError::BadChars));
    assert_eq!(project_file_name("a:b"), Err(NameError::BadChars));
    assert_eq!(project_file_name("dot."), Err(NameError::BadChars));
    assert_eq!(project_file_name("CON"), Err(NameError::Reserved));
    assert_eq!(project_file_name("com1"), Err(NameError::Reserved));
    assert_eq!(project_file_name(&"x".repeat(200)), Err(NameError::TooLong));
}

#[test]
fn unique_names_skip_taken_ones() {
    let fx = fixture();
    let view = Plan::default().project(&fx.base());
    let dir = Path::new("/proj");
    let taken = |q: &Path| q == dir.join("project.vectre");
    assert_eq!(unique_project_path(dir, &view, &taken), dir.join("project-2.vectre"));
}
