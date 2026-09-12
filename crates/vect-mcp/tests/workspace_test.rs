//! `Workspace` и `ImageSlot` без транспорта: идентичность образа, снимки под
//! патчем, журнал патчей.

use std::path::Path;
use std::sync::Arc;

use tokio_util::sync::CancellationToken;
use vect_mcp::{ImageId, ReadError, Workspace};

const NOTEPAD: &str = r"C:\Windows\System32\notepad.exe";

fn notepad() -> Option<&'static str> {
    Path::new(NOTEPAD).exists().then_some(NOTEPAD).or_else(|| {
        eprintln!("skipping {NOTEPAD}: not present on this host");
        None
    })
}

#[test]
fn the_same_file_opens_once_and_ids_count_from_one() {
    let Some(path) = notepad() else { return };
    let ws = Workspace::new();
    let (a, slot_a) = ws.open(Path::new(path)).unwrap();
    assert_eq!(a, ImageId("img1".to_owned()));
    // Тот же файл другой записью пути — тот же слот.
    let (b, slot_b) = ws.open(Path::new(&path.to_lowercase())).unwrap();
    assert_eq!(a, b);
    assert!(Arc::ptr_eq(&slot_a, &slot_b));
    assert_eq!(slot_a.path, path, "the path stays as first given");
    assert_eq!(ws.list().len(), 1);

    assert!(ws.close(&a));
    assert!(!ws.close(&a), "closing twice is a no");
    assert!(ws.get(&a).is_none());
    assert!(!ws.close(&ImageId("nonsense".to_owned())));

    // Заново открытый образ получает новый номер: старый не переиспользуется.
    let (c, _) = ws.open(Path::new(path)).unwrap();
    assert_eq!(c, ImageId("img2".to_owned()));
}

#[test]
fn opening_a_non_pe_or_a_missing_file_says_which() {
    let ws = Workspace::new();
    let missing = ws.open(Path::new(r"C:\definitely\not\here.exe")).unwrap_err().to_string();
    assert!(missing.starts_with(r"reading C:\definitely\not\here.exe: "), "{missing}");

    let dir = std::env::temp_dir().join("vect-mcp-not-a-pe.bin");
    std::fs::write(&dir, b"MZ but nothing else").unwrap();
    let bad = ws.open(&dir).unwrap_err().to_string();
    assert!(bad.starts_with(&format!("parsing {}: ", dir.display())), "{bad}");
    assert!(bad.contains("not a usable PE image"), "{bad}");
    let _ = std::fs::remove_file(&dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cancelled_token_is_refused_before_any_work() {
    let Some(path) = notepad() else { return };
    let ws = Workspace::new();
    let (_, slot) = ws.open(Path::new(path)).unwrap();
    let ct = CancellationToken::new();
    ct.cancel();
    let r = slot.with_db(ct, |db, img| vect_db::queries::functions(db, img).len()).await;
    assert_eq!(r, Err(ReadError::Cancelled));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_panic_in_the_closure_is_an_error_and_the_slot_still_answers() {
    let Some(path) = notepad() else { return };
    let ws = Workspace::new();
    let (_, slot) = ws.open(Path::new(path)).unwrap();
    let r = slot.with_db(CancellationToken::new(), |_, _| -> usize { panic!("on purpose") }).await;
    assert_eq!(r, Err(ReadError::Panicked("on purpose".to_owned())));
    let n = slot
        .with_db(CancellationToken::new(), |db, img| vect_db::queries::functions(db, img).len())
        .await
        .unwrap();
    assert!(n > 0);
}

/// Спек F §9: патч во время параллельных чтений завершается, читатели
/// повторяют на новой ревизии и отвечают; журнал патчей — один патч, и после
/// повторного `ssa` всех функций число пересчётов `cfg`/`vir_ssa` ненулевое.
#[tokio::test(flavor = "multi_thread")]
async fn a_patch_under_parallel_readers_completes_and_readers_answer() {
    let Some(path) = notepad() else { return };
    let ws = Workspace::new();
    let (_, slot) = ws.open(Path::new(path)).unwrap();
    // Прогрев: SSA всех функций до патча, иначе «пересчёт» после него — это
    // первый счёт.
    let entry = slot
        .with_db(CancellationToken::new(), |db, img| {
            for &f in vect_db::queries::functions(db, img) {
                vect_db::queries::vir_ssa(db, img, vect_db::queries::Function::new(db, f));
            }
            vect_db::queries::functions(db, img)[0]
        })
        .await
        .unwrap();

    let readers: Vec<_> = (0..4)
        .map(|_| {
            let slot = slot.clone();
            tokio::spawn(async move {
                slot.with_db(CancellationToken::new(), |db, img| {
                    vect_db::ssa_census(db, img, 2).functions
                })
                .await
            })
        })
        .collect();
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;

    let byte = slot
        .with_db(CancellationToken::new(), move |db, _| {
            use vect_db::Db as _;
            let page = db.pages().page_at(entry)?;
            let off = usize::try_from(entry - page.start(db)).ok()?;
            page.bytes(db).get(off).copied()
        })
        .await
        .unwrap()
        .expect("entry lies in code");
    let patcher = {
        let slot = slot.clone();
        tokio::task::spawn_blocking(move || slot.patch(entry, &[byte ^ 0x01]))
    };
    let outcome = patcher.await.unwrap().unwrap();
    assert_eq!(outcome.applied, 1);

    let total = slot
        .with_db(CancellationToken::new(), |db, img| vect_db::queries::functions(db, img).len())
        .await
        .unwrap();
    for r in readers {
        assert_eq!(r.await.unwrap().unwrap(), total);
    }

    let patches = slot.patches();
    assert_eq!(patches.len(), 1);
    assert_eq!(
        (patches[0].addr, &patches[0].old[..], &patches[0].new[..]),
        (entry, &[byte][..], &[byte ^ 0x01][..])
    );
    assert_eq!(slot.patch_count(), 1);

    // После патча SSA всех функций считается заново там, где нужно: число
    // пересчётов — с момента патча до этого вопроса.
    slot.with_db(CancellationToken::new(), |db, img| {
        for &f in vect_db::queries::functions(db, img) {
            vect_db::queries::vir_ssa(db, img, vect_db::queries::Function::new(db, f));
        }
    })
    .await
    .unwrap();
    let since = slot.patches()[0].reexecuted_since;
    eprintln!("after one patch and ssa of all {total} functions: {since:?}");
    assert!(since.cfg >= 1, "{since:?}");
    assert!(since.vir_ssa >= 1, "{since:?}");
    assert!(since.vir_ssa < total, "a patch must not recompute the whole image: {since:?}");
}

/// Патч не в коде — ошибка ядра с её текстом, и слот жив.
#[tokio::test(flavor = "multi_thread")]
async fn a_patch_outside_code_is_refused_with_the_kernel_text() {
    let Some(path) = notepad() else { return };
    let ws = Workspace::new();
    let (_, slot) = ws.open(Path::new(path)).unwrap();
    let e = slot.patch(0x10, &[0x90]).unwrap_err();
    assert_eq!(e.to_string(), "0x10 is not code");
    assert!(slot.patches().is_empty());
    let n = slot
        .with_db(CancellationToken::new(), |db, img| vect_db::queries::functions(db, img).len())
        .await
        .unwrap();
    assert!(n > 0);
}
