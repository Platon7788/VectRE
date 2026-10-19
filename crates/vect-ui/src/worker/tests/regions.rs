//! MEM-1b: области кода в пуле — решения классификатора (`Job::Regions`),
//! решение пользователя (`Job::SetRegionPolicy`: вход базы барьером,
//! прогретые сигнатуры забыты), полоса исключённой области в листинге.

use super::*;

fn corpus_exe() -> Option<PathBuf> {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/calls-x64-Od.exe");
    if path.is_file() {
        Some(path)
    } else {
        vect_image::test_input::missing(format_args!("{}: not present", path.display()));
        None
    }
}

fn regions_of(worker: &Worker) -> Arc<[vect_db::RegionVerdict]> {
    worker.send(Job::Regions { image_id: SCRATCH_IMAGE_ID });
    let Some(Msg::Regions { regions, .. }) =
        recv_until(worker, |m| matches!(m, Msg::Regions { .. }))
    else {
        panic!("Regions");
    };
    regions.expect("regions")
}

/// Корпус: `.text` правдоподобна; пользователь исключает её — во входе
/// базы и в ответе (`policy`, `excluded`), сигнатура функции — локальная с
/// `ExcludedRegion`, чанк с началом `.text` несёт полосу с доказательством;
/// `auto` возвращает как было.
#[test]
fn a_user_exclusion_reaches_the_slot_the_signature_and_the_listing() {
    let Some(path) = corpus_exe() else { return };
    let worker = Worker::spawn(|| {});
    worker.send(Job::LoadFunctions {
        image_id: SCRATCH_IMAGE_ID,
        path: path.clone(),
        pdb: None,
        overlay: BTreeMap::new(),
        project: None,
        sha: None,
        identity: None,
    });
    let Msg::Functions { rows, .. } = recv_reply(&worker).expect("functions") else {
        panic!("LoadFunctions");
    };
    let before = regions_of(&worker);
    let text = before.iter().find(|r| r.name == ".text").expect(".text").clone();
    assert!(!text.excluded && !text.auto_excluded, "compiler code is plausible: {}", text.proof());
    let set = |policy| {
        worker.send(Job::SetRegionPolicy {
            image_id: SCRATCH_IMAGE_ID,
            start: text.start,
            policy,
            project: None,
        });
        let Some(Msg::RegionPolicySet { result, .. }) =
            recv_until(&worker, |m| matches!(m, Msg::RegionPolicySet { .. }))
        else {
            panic!("RegionPolicySet");
        };
        result.expect("written");
    };
    set(vect_db::RegionPolicy::Exclude);
    let after = regions_of(&worker);
    let t = after.iter().find(|r| r.name == ".text").expect(".text");
    assert!(t.excluded && t.policy == vect_db::RegionPolicy::Exclude);
    let f = rows.iter().map(|r| r.addr).find(|&a| text.start <= a && a < text.end).unwrap();
    let diags = worker
        .with_slot(SCRATCH_IMAGE_ID, |db, img| {
            vect_db::signature(db, img, vect_db::queries::Function::new(db, f)).diagnostics.clone()
        })
        .expect("slot");
    assert!(
        diags.iter().any(|d| d.kind == vect_decomp::DiagnosticKind::ExcludedRegion),
        "{diags:?}"
    );
    worker.send(Job::ListingChunk {
        image_id: SCRATCH_IMAGE_ID,
        key: ListingDoc::chunk_key(text.start),
        names: Arc::default(),
        display: vect_db::NameDisplay::default(),
        look: Default::default(),
        comments: Arc::new(BTreeMap::new()),
        generation: 0,
    });
    let Some(Msg::ListingChunk { lines, .. }) =
        recv_until(&worker, |m| matches!(m, Msg::ListingChunk { .. }))
    else {
        panic!("ListingChunk");
    };
    // Полоса переносится по ширине: строки комментариев подряд — одним текстом.
    let text: String = lines
        .iter()
        .filter_map(|l| l.comment.as_ref().map(|c| c.text.trim().to_string()))
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        text.contains("region excluded from interprocedural analysis")
            && text.contains("excluded by the user"),
        "{text}"
    );
    set(vect_db::RegionPolicy::Auto);
    assert!(!regions_of(&worker).iter().any(|r| r.excluded), "auto is back to the classifier");
}
