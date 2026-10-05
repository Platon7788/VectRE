//! LST-4: имена кадра (`var_N`) — только где смещение доказано. На x86 за
//! вызовом через ячейку (импорт stdcall: очистку стека знает только
//! вызываемый) SP взят в предположении «не чистит»; кадр, который после
//! этого не сошёлся, своим смещениям за вызовом не верит, до вызова — верит.

#[path = "helpers/pe_fixture.rs"]
mod pe_fixture;

use vect_db::queries::{Function, functions};

/// `sub esp,8; mov [esp+4],ecx; push 1; call [slot]; mov eax,[esp+4];
/// add esp,8 (+ `add esp,4`, если `cdecl`); ret` — `slot` в секции данных.
fn image(cdecl: bool) -> (Vec<u8>, u64) {
    let base = pe_fixture::PREFERRED_BASE_32;
    let slot = (base + u64::from(pe_fixture::PDATA_RVA)) as u32;
    let mut t = vec![0x83, 0xEC, 0x08, 0x89, 0x4C, 0x24, 0x04, 0x6A, 0x01, 0xFF, 0x15];
    t.extend_from_slice(&slot.to_le_bytes());
    if cdecl {
        t.extend_from_slice(&[0x83, 0xC4, 0x04]);
    }
    let after = t.len() as u64;
    t.extend_from_slice(&[0x8B, 0x44, 0x24, 0x04, 0x83, 0xC4, 0x08, 0xC3]);
    (pe_fixture::x86().with_text(t).build(), after)
}

fn named(file: &[u8]) -> (u64, Vec<u64>) {
    let (db, img) = vect_db::open(file).expect("open fixture");
    let entry = img.parsed(&db).base() + u64::from(pe_fixture::TEXT_RVA);
    assert!(functions(&db, img).contains(&entry));
    let refs = vect_db::frame_refs(&db, img, Function::new(&db, entry));
    (entry, refs.ops.iter().map(|o| o.addr - entry).collect())
}

#[test]
fn an_unbalanced_x86_frame_names_nothing_after_an_unknown_purge() {
    // Вызываемый, видимо, stdcall: за вызовом кадр не сходится (SP перед
    // `ret` смещён на 4) — `[esp+4]` после вызова не называется.
    let (file, after) = image(false);
    let (_, ops) = named(&file);
    assert!(ops.contains(&3), "before the call: named {ops:?}");
    assert!(!ops.contains(&after), "after the call: not proven {ops:?}");

    // `cdecl` (`add esp,4` за вызовом): кадр сходится — назван и операнд
    // за вызовом.
    let (file, after) = image(true);
    let (_, ops) = named(&file);
    assert!(ops.contains(&3) && ops.contains(&after), "{ops:?}");
}
