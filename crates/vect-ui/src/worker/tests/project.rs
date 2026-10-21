//! Задания проекта: файловые операции, удаление, перенос образа, кэш индекса функций.

use super::*;

/// P3: создание / переименование / удаление `.vectre` — задания
/// писателя проекта, не UI-потока; итог приходит сообщением.
#[test]
fn project_file_operations_run_on_the_writer_and_report_back() {
    let dir = std::env::temp_dir().join(format!("vect-ui-pfile-{}", std::process::id()));
    let a = dir.join("a.vectre");
    let b = dir.join("b.vectre");
    let _ = std::fs::remove_dir_all(&dir);
    let worker = Worker::spawn(|| {});
    let done = |op: ProjectFileOp| {
        worker.send(Job::ProjectFile { op: op.clone() });
        match recv_until(&worker, |m| matches!(m, Msg::ProjectFileDone { .. })) {
            Some(Msg::ProjectFileDone { op: got, result, released }) => {
                assert_eq!(got, op);
                assert!(released.is_empty(), "an empty project frees nothing");
                result
            }
            _ => panic!("no ProjectFileDone for {op:?}"),
        }
    };
    assert_eq!(done(ProjectFileOp::Create(a.clone())), Ok(()));
    assert!(a.is_file(), "created with its parent directory");
    assert!(done(ProjectFileOp::Create(a.clone())).is_err(), "no overwrite");
    // RV-H 12: `b` появился после того, как хаб поставил переименование
    // в план (там его ещё не было) — писатель его не заменяет.
    std::fs::write(&b, b"someone else's file").expect("foreign b");
    let clash = done(ProjectFileOp::Rename { from: a.clone(), to: b.clone() });
    assert!(clash.as_ref().is_err_and(|e| e.contains("already exists")), "{clash:?}");
    assert!(a.is_file(), "the project keeps its name");
    assert_eq!(std::fs::read(&b).expect("b"), b"someone else's file", "not replaced");
    std::fs::remove_file(&b).expect("drop foreign b");
    assert_eq!(done(ProjectFileOp::Rename { from: a.clone(), to: b.clone() }), Ok(()));
    assert!(b.is_file() && !a.exists());
    assert_eq!(
        done(ProjectFileOp::Delete { path: b.clone(), unreadable_ok: false, samples_dir: None }),
        Ok(())
    );
    assert!(!b.exists());
    let _ = std::fs::remove_dir_all(&dir);
}

/// RV-H 11: удаление проекта отдаёт его семплы, прочитанные писателем
/// прямо перед удалением (добавленный после «Принять» — тоже), а
/// проект с нечитаемым списком удаляет, только если так подтвердили.
#[test]
fn deleting_a_project_returns_its_samples_and_keeps_an_unreadable_one() {
    let exe = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/calls-x64-Od.exe");
    if !exe.is_file() {
        vect_image::test_input::missing(format_args!("{}: not present", exe.display()));
        return;
    }
    let dir = std::env::temp_dir().join(format!("vect-ui-pdel-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let worker = Worker::spawn(|| {});
    let done = |op: ProjectFileOp| {
        worker.send(Job::ProjectFile { op: op.clone() });
        match recv_until(&worker, |m| matches!(m, Msg::ProjectFileDone { .. })) {
            Some(Msg::ProjectFileDone { op: got, result, released }) => {
                assert_eq!(got, op);
                (result, released)
            }
            _ => panic!("no ProjectFileDone for {op:?}"),
        }
    };
    // The hub saw an empty project; a sample was added since (an MCP
    // client) — it is released as well.
    let a = dir.join("a.vectre");
    let id = {
        let p = vect_project::Project::create(&a).expect("create");
        p.add_image(&exe, None).expect("add")
    };
    let (result, released) =
        done(ProjectFileOp::Delete { path: a.clone(), unreadable_ok: false, samples_dir: None });
    assert_eq!(result, Ok(()));
    assert!(!a.exists());
    assert_eq!(released.len(), 1);
    assert_eq!(released[0].image_id, id);
    assert!(released[0].path.ends_with("calls-x64-Od.exe"), "{:?}", released[0].path);

    // Not a project: the list is not read, the file stays…
    let bad = dir.join("bad.vectre");
    std::fs::write(&bad, b"not a redb file").expect("bad");
    let (result, released) =
        done(ProjectFileOp::Delete { path: bad.clone(), unreadable_ok: false, samples_dir: None });
    assert!(result.as_ref().is_err_and(|e| e.contains("not deleted")), "{result:?}");
    assert!(bad.is_file() && released.is_empty());
    // …unless the user confirmed deleting an unreadable project.
    let (result, _) =
        done(ProjectFileOp::Delete { path: bad.clone(), unreadable_ok: true, samples_dir: None });
    assert_eq!(result, Ok(()));
    assert!(!bad.exists());
    let _ = std::fs::remove_dir_all(&dir);
}

/// SCR-2b: знания образца не легли в его хранилище (каталог хранилищ —
/// файл) — проект не удаляется, ответ знаний несёт ту же ошибку; без
/// знаний хранилище не нужно, и удаление идёт.
#[test]
fn a_project_whose_knowledge_cannot_be_kept_is_not_deleted() {
    let dir = std::env::temp_dir().join(format!("vect-ui-pkeep-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let img = dir.join("s.dmp");
    std::fs::write(&img, b"MDMP\0\x06").expect("img");
    let a = dir.join("a.vectre");
    let id = {
        let p = vect_project::Project::create(&a).expect("create");
        let prepared = vect_project::prepare_image(&img, None).expect("prepare");
        p.add_prepared(&prepared).expect("add")
    };
    let not_a_dir = dir.join("stores-is-a-file");
    std::fs::write(&not_a_dir, b"x").expect("file");
    let worker = Worker::spawn(|| {});
    let delete = |samples_dir: &std::path::Path| {
        let op = ProjectFileOp::Delete {
            path: a.clone(),
            unreadable_ok: false,
            samples_dir: Some(samples_dir.to_path_buf()),
        };
        worker.send(Job::ProjectFile { op });
        let kept = match recv_until(&worker, |m| matches!(m, Msg::KnowledgeDone { .. })) {
            Some(Msg::KnowledgeDone { op: KnowledgeOp::ExportProject { .. }, result }) => result,
            _ => panic!("no KnowledgeDone before the delete"),
        };
        match recv_until(&worker, |m| matches!(m, Msg::ProjectFileDone { .. })) {
            Some(Msg::ProjectFileDone { result, .. }) => (kept, result),
            _ => panic!("no ProjectFileDone"),
        }
    };

    vect_project::Project::open(&a).expect("open").rename_function(id, 0x10, "keep_me").unwrap();
    let (kept, result) = delete(&not_a_dir);
    assert!(kept.is_err(), "{kept:?}");
    assert!(result.as_ref().is_err_and(|e| e.contains("not deleted")), "{result:?}");
    assert!(a.is_file(), "the knowledge is not lost: the project stays");

    let stores = dir.join("samples");
    let (kept, result) = delete(&stores);
    assert_eq!(kept.map(|r| r.names), Ok(1));
    assert_eq!(result, Ok(()));
    assert!(!a.exists());
    let _ = std::fs::remove_dir_all(&dir);
}

/// RV-D 14: перенос образа между проектами через писателя — имена,
/// комментарии и seed'ы едут в целевой проект, в исходном образа нет.
/// Добавление (`AddImage`, хеш на пуле) — тот же ответ, что раньше.
#[test]
fn a_moved_sample_keeps_its_names_comments_and_seeds() {
    let dir = std::env::temp_dir().join(format!("vect-ui-move-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let a = dir.join("a.vectre");
    let b = dir.join("b.vectre");
    let img = dir.join("sample.dmp");
    for p in [&a, &b] {
        let _ = std::fs::remove_file(p);
    }
    std::fs::write(&img, b"MDMP\0\0").expect("sample");
    drop(Project::create(&b).expect("b"));
    drop(Project::create(&a).expect("a"));

    let mut worker = Worker::spawn(|| {});
    worker.send(Job::AddImage { project: a.clone(), path: img.clone() });
    let Some(Msg::AddedImage { image, .. }) = recv_reply(&worker) else {
        panic!("AddImage");
    };
    let id = image.image_id;
    for job in [
        Job::RenameFunction {
            project: a.clone(),
            image_id: id,
            rva: 0x10,
            name: "named".into(),
            origin: "human".into(),
            ticket: 1,
        },
        Job::SetComment {
            project: a.clone(),
            image_id: id,
            rva: 0x20,
            text: "note".into(),
            origin: "human".into(),
            ticket: 2,
        },
        Job::MakeFunction {
            project: a.clone(),
            image_id: id,
            rva: 0x30,
            origin: "human".into(),
            ticket: 3,
        },
    ] {
        worker.send(job);
        let _ = recv_reply(&worker).expect("annotation reply");
    }
    worker.send(Job::MoveImage { from: a.clone(), image_id: id, to: b.clone() });
    let Some(Msg::MovedImage { new_id, .. }) = recv_reply(&worker) else {
        panic!("MoveImage");
    };
    assert!(worker.shutdown(Duration::from_secs(5)));

    let src = Project::open_read(&a).expect("a");
    assert!(src.images().expect("images").is_empty(), "gone from the source");
    drop(src);
    let dst = Project::open_read(&b).expect("b");
    assert_eq!(dst.name_of(new_id, 0x10).expect("name").as_deref(), Some("named"));
    assert_eq!(
        dst.comments_of_image(new_id).expect("comments").get(&0x20).map(String::as_str),
        Some("note")
    );
    assert_eq!(dst.user_functions_of_image(new_id).expect("seeds"), vec![0x30]);
    drop(dst);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_cached_function_index_still_opens_the_image_at_the_worker() {
    // 8a9bb21: the cached branch answered Functions from .vectre and never
    // opened the database — every snapshot/search/chunk then failed with
    // «image is not loaded». Snapshot after a cached load must succeed.
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/calls-x64-Od.exe");
    if !path.is_file() {
        vect_image::test_input::missing(format_args!("{}: not present", path.display()));
        return;
    }
    let dir = std::env::temp_dir().join(format!("vect-ui-cached-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let project = dir.join("cached.vectre");
    let _ = std::fs::remove_file(&project);
    let p = vect_project::Project::create(&project).expect("create project");
    let image_id = p.add_image(&path, None).expect("add image");
    // The worker attaches the validated sidecar; the cache fingerprint must
    // describe exactly those discovery inputs, including the PDB digest.
    let (db, img) =
        vect_db::open_path_with_sidecar(&path, &vect_image::Cancel::none()).expect("open");
    p.set_function_index(
        image_id,
        &vect_project::FunctionIndex {
            bits: 64,
            base: 0x1_4000_0000,
            entry: None,
            // RV-H H3: the key and the name of a saved row are not
            // trusted — older builds saved RVA 0 for functions below a
            // dump's base, and a rename made after the save is not in it.
            // UND-1: an rdex name saved under an older demangler (the
            // class of an RTTI vftable slot was msvc-demangler text) is
            // not trusted either — the name comes from the sources now.
            rows: vec![
                vect_project::FunctionIndexRow { rva: 0, addr: 0x1_4000_1000, name: "busy".into() },
                vect_project::FunctionIndexRow {
                    rva: 0x1010,
                    addr: 0x1_4000_1010,
                    name: "class std::vector<int, class std::allocator<int>>::vftable[0]".into(),
                },
            ],
            facts: vect_db::discovery_facts(&db, img),
        },
        &vect_project::IndexSource::capture(&path, &[], vect_db::DISCOVERY_ANALYZER).expect("stat"),
    )
    .expect("save index");
    drop(p);

    let mut worker = Worker::spawn(|| {});
    worker.send(Job::LoadFunctions {
        image_id,
        path: path.clone(),
        pdb: None,
        overlay: [(0x1000, "renamed_since".to_owned())].into(),
        project: Some(project.clone()),
        sha: None,
        identity: None,
    });
    let Msg::Functions { rows, .. } = recv_reply(&worker).expect("functions") else {
        panic!("LoadFunctions");
    };
    assert_eq!(rows.len(), 2, "served from the cache");
    assert_eq!(rows[0].rva, 0x1000, "the key comes from the address, not the saved row");
    assert_eq!(rows[0].name, "renamed_since", "the project's overlay now, not the saved name");
    let live = vect_db::plain_function_names(&db, img, &[0x1_4000_1010]);
    assert_eq!(
        Some(&rows[1].name),
        live.get(&0x1_4000_1010),
        "the name of the sources now, not the saved spelling"
    );
    worker.send(Job::Snapshot {
        image_id,
        addr: 0x1_4000_1000,
        rva: 0x1000,
        names: Arc::new(BTreeMap::new()),
        display: vect_db::NameDisplay::default(),
        frame_names: false,
        prev_addr: None,
        next_addr: None,
        light: true,
        background: false,
        generation: 0,
        open_gen: 0,
        names_version: 0,
    });
    let msg = recv_reply(&worker).expect("snapshot reply");
    assert!(
        matches!(msg, Msg::Snapshot { .. }),
        "the image must be open at the worker after a cached load"
    );
    // Не `drop`: писатель и пул держат `.vectre`, пока не присоединены.
    assert!(worker.shutdown(Duration::from_secs(5)), "the worker let go of the project");

    // P7.4: индекс с другим отпечатком фактов rdex (обновление rdex при
    // том же файле; запись до P7.4 — пустой) не отдаётся — полное
    // обнаружение.
    let p = vect_project::Project::open(&project).expect("reopen project");
    let mut stale =
        p.function_index(image_id, vect_db::DISCOVERY_ANALYZER).expect("read").expect("saved");
    stale.facts = "discovery-facts/1:older-rdex".into();
    let source =
        vect_project::IndexSource::capture(&path, &[], vect_db::DISCOVERY_ANALYZER).expect("stat");
    p.set_function_index(image_id, &stale, &source).expect("save stale index");
    drop(p);
    let worker = Worker::spawn(|| {});
    worker.send(Job::LoadFunctions {
        image_id,
        path: path.clone(),
        pdb: None,
        overlay: BTreeMap::new(),
        project: Some(project.clone()),
        sha: None,
        identity: None,
    });
    let rows = loop {
        match recv_reply(&worker).expect("functions") {
            Msg::Functions { rows, .. } => break rows,
            Msg::Failed { err, .. } => panic!("LoadFunctions: {err}"),
            _ => {}
        }
    };
    assert_eq!(rows.len(), functions_of(&db, img).len(), "rediscovered, not the stale index");
    let _ = std::fs::remove_dir_all(&dir);
}

/// BIN (владелец, 2026-10-03): PE, записанный как `.bin`, добавляется в
/// проект и открывается — образ узнаётся по содержимому, не по расширению.
/// RGN-3: файл не-PE с тем же расширением — сырой регион без имени
/// дампера: вопрос «база и разрядность» (`Msg::RegionAsk`, отказ RGN0030
/// с его именем и что повторить), без жалобы на расширение; не-PE другого
/// расширения — прежний отказ «not a PE or minidump».
#[test]
fn a_pe_saved_as_bin_is_added_to_a_project_and_opens() {
    let exe = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/calls-x64-Od.exe");
    if !exe.is_file() {
        vect_image::test_input::missing(format_args!("{}: not present", exe.display()));
        return;
    }
    let dir = std::env::temp_dir().join(format!("vect-ui-bin-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let project = dir.join("p.vectre");
    let _ = std::fs::remove_file(&project);
    let bin = dir.join("module.bin");
    std::fs::copy(&exe, &bin).expect("copy");
    let text = dir.join("notes.bin");
    std::fs::write(&text, b"just some text, not an image").expect("text");
    drop(Project::create(&project).expect("project"));

    let worker = Worker::spawn(|| {});
    worker.send(Job::AddImage { project: project.clone(), path: bin.clone() });
    let Some(Msg::AddedImage { image, .. }) = recv_reply(&worker) else { panic!("AddImage .bin") };
    assert_eq!(image.kind, vect_project::ImageKind::Pe);
    worker.send(Job::LoadFunctions {
        image_id: image.image_id,
        path: bin.clone(),
        pdb: None,
        overlay: BTreeMap::new(),
        project: Some(project.clone()),
        sha: None,
        identity: None,
    });
    let Some(Msg::Functions { rows, .. }) = recv_reply(&worker) else { panic!("functions") };
    assert!(!rows.is_empty(), "the .bin opens as the PE it is");

    worker.send(Job::Open { path: bin.clone(), samples: None });
    assert!(matches!(recv_reply(&worker), Some(Msg::OpenedScratch { .. })), "Open takes it too");

    for (job, into) in [
        (Job::AddImage { project: project.clone(), path: text.clone() }, Some(project.clone())),
        (Job::Open { path: text.clone(), samples: None }, None),
    ] {
        worker.send(job);
        let Some(Msg::RegionAsk { path, project, why, .. }) = recv_reply(&worker) else {
            panic!("the base and bitness question")
        };
        assert_eq!((path.as_path(), project), (text.as_path(), into), "what to repeat");
        assert!(why.contains("notes.bin") && why.contains("RGN0030"), "{why}");
        assert!(!why.to_ascii_lowercase().contains("extension"), "{why}");
    }
    let txt = dir.join("notes.txt");
    std::fs::write(&txt, b"just some text, not an image").expect("text");
    worker.send(Job::Open { path: txt, samples: None });
    let Some(Msg::OpenFailed { err }) = recv_reply(&worker) else { panic!("a refusal") };
    assert!(err.contains("notes.txt") && err.contains("not a PE or minidump"), "{err}");
    drop(worker);
    let _ = std::fs::remove_dir_all(&dir);
}

/// DUP-1: тот же образец (тот же хеш, другой путь — копия) второй раз в
/// проект не записывается: ответ — прежняя запись, `existed`.
#[test]
fn adding_a_sample_already_in_the_project_keeps_one_record() {
    let dir = std::env::temp_dir().join(format!("vect-ui-dup-add-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let project = dir.join("p.vectre");
    let _ = std::fs::remove_file(&project);
    let one = dir.join("one.dmp");
    let copy = dir.join("copy.dmp");
    for p in [&one, &copy] {
        std::fs::write(p, b"MDMP\0\0dup").expect("sample");
    }
    drop(Project::create(&project).expect("project"));

    let worker = Worker::spawn(|| {});
    worker.send(Job::AddImage { project: project.clone(), path: one.clone() });
    let Some(Msg::AddedImage { image: first, existed: false, .. }) = recv_reply(&worker) else {
        panic!("first add");
    };
    worker.send(Job::AddImage { project: project.clone(), path: copy.clone() });
    let Some(Msg::AddedImage { image: again, existed: true, .. }) = recv_reply(&worker) else {
        panic!("the copy is the same sample");
    };
    assert_eq!(again.image_id, first.image_id);
    assert_eq!(again.path, first.path, "the record is the first one");
    // Список — у писателя (он держит проект открытым).
    worker.send(Job::PeekProjectImages { project: project.clone() });
    let Some(Msg::ProjectImages { result: Ok(records), .. }) =
        recv_until(&worker, |m| matches!(m, Msg::ProjectImages { .. }))
    else {
        panic!("the sample list");
    };
    assert_eq!(records.len(), 1, "one record per sample");
    let _ = std::fs::remove_dir_all(&dir);
}
