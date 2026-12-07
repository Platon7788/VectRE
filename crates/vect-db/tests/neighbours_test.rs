//! N2/N3: a PE file from a dump folder calls its neighbour modules by their
//! export addresses (a protector's `call X` for `call [__imp_X]`). What lies
//! there ([`vect_db::outside`]) is the one answer every consumer asks, and
//! the analysis cache keys it.

#[path = "../../vect-image/tests/pe_fixture/mod.rs"]
mod pe_fixture;

use std::path::{Path, PathBuf};

use serde_json::json;

const MAIN: u64 = 0x0040_0000;
const DLL: u64 = 0x1000_0000;
/// `lib.dll`'s export: `void __thiscall A::f(int)` — `this` in `ecx`, one
/// stack argument, `ret 4`.
const MEMBER: &str = "?f@A@@QAEXH@Z";
const F: u64 = DLL + 0x1000;

/// The file in memory layout, its section table saying so (raw data at the
/// section's RVA) — as a dumper writes a module: read as a PE file or as the
/// folder's module, the bytes are the same.
fn memory_layout(file: &[u8]) -> Vec<u8> {
    let image = vect_image::Image::open(file).unwrap();
    let mut b = image
        .pe()
        .unwrap()
        .image()
        .get(0..pe_fixture::SIZE_OF_IMAGE as usize)
        .unwrap()
        .into_owned();
    let u16_at = |b: &[u8], at: usize| usize::from(u16::from_le_bytes([b[at], b[at + 1]]));
    let pe = u32::from_le_bytes(b[0x3c..0x40].try_into().unwrap()) as usize;
    let (count, opt_size) = (u16_at(&b, pe + 6), u16_at(&b, pe + 20));
    for i in 0..count {
        let sh = pe + 24 + opt_size + 40 * i;
        let rva: [u8; 4] = b[sh + 12..sh + 16].try_into().unwrap();
        b[sh + 20..sh + 24].copy_from_slice(&rva);
    }
    b
}

/// A fresh dump folder: `app.exe` at [`MAIN`] with `text` at `+0x1000` and
/// exports `app` (name, RVA) seeding its functions, `lib.dll` at [`DLL`]
/// exporting `lib` at `+0x1000`.
fn folder(name: &str, text: Vec<u8>, app: Vec<pe_fixture::Export>, lib: &'static str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("vect-db-nb-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let app = pe_fixture::x86().with_base(MAIN).with_text(text).with_exports(app).build();
    std::fs::write(dir.join("app.exe"), memory_layout(&app)).unwrap();
    write_lib(&dir, lib);
    let size = pe_fixture::SIZE_OF_IMAGE;
    let entry = |name: &str, base: u64| {
        json!({"name": name, "base": format!("{base:#x}"), "size": size, "file": name,
               "layout": "memory", "status": "ok", "warnings": []})
    };
    let manifest = json!({
        "schema_version": 2, "dump_status": "ok",
        "process": {"pid": 9, "name": "app.exe", "bitness": 32},
        "image_base_main": format!("{MAIN:#x}"),
        "modules": [entry("app.exe", MAIN), entry("lib.dll", DLL)],
        "regions": []
    });
    std::fs::write(dir.join("dump_manifest.json"), manifest.to_string()).unwrap();
    dir
}

fn write_lib(dir: &Path, export: &'static str) {
    write_lib_text(dir, export, vec![0xC2, 0x04, 0x00]);
}

/// `lib.dll` with `text` at `+0x1000`, exported as `export`.
fn write_lib_text(dir: &Path, export: &'static str, text: Vec<u8>) {
    let lib = pe_fixture::x86()
        .with_base(DLL)
        .with_text(text)
        .with_exports(vec![pe_fixture::Export::code(export, 0x1000)])
        .build();
    std::fs::write(dir.join("lib.dll"), memory_layout(&lib)).unwrap();
}

/// `rel32` from the instruction ending at `next` to `to`.
fn rel(next: u64, to: u64) -> [u8; 4] {
    (to.wrapping_sub(next) as u32).to_le_bytes()
}

fn on_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::Builder::new()
        .stack_size(vect_db::ANALYSIS_STACK)
        .spawn(f)
        .unwrap()
        .join()
        .unwrap()
}

/// The printed C and diagnostics of the function at `addr`.
fn decompiled(dir: &Path, addr: u64) -> (bool, String, Vec<String>) {
    let path = dir.join("app.exe");
    on_stack(move || {
        let (db, img) = vect_db::open_path(&path).unwrap();
        let f = vect_db::queries::Function::new(&db, addr);
        let p = vect_db::decompile(&db, img, f);
        let diags = p.diagnostics.iter().map(|d| d.message.clone()).collect();
        (p.done, p.value.text.clone(), diags)
    })
}

/// `caller(A* a)` at `+0x1000`: `mov ecx, [esp+4]; push 7; call A::f; ret 4`.
/// `tail(A* a)` at `+0x1010`: `mov ecx, [esp+4]; mov [esp+4], 7; jmp A::f`.
/// `cleans()` at `+0x1030`: `push 7; call A::f; add esp, 4; ret` — the
/// caller frees the argument the name says the callee frees.
fn callers() -> (Vec<u8>, Vec<pe_fixture::Export>) {
    let at = |off: u64| MAIN + 0x1000 + off;
    let mut t = vec![0x8B, 0x4C, 0x24, 0x04, 0x6A, 0x07, 0xE8];
    t.extend(rel(at(0x0B), F));
    t.extend([0xC2, 0x04, 0x00]);
    t.resize(0x10, 0xCC);
    t.extend([0x8B, 0x4C, 0x24, 0x04, 0xC7, 0x44, 0x24, 0x04, 0x07, 0, 0, 0, 0xE9]);
    t.extend(rel(at(0x21), F));
    t.resize(0x30, 0xCC);
    t.extend([0x6A, 0x07, 0xE8]);
    t.extend(rel(at(0x37), F));
    t.extend([0x83, 0xC4, 0x04, 0xC3]);
    let exports = vec![
        pe_fixture::Export::code("caller", 0x1000),
        pe_fixture::Export::code("tail", 0x1010),
        pe_fixture::Export::code("cleans", 0x1030),
    ];
    (t, exports)
}

/// The plan's acceptance case: `this` and the argument reach the callee,
/// SP is balanced, the function is complete — by `call` and by `jmp`.
#[test]
fn a_call_of_a_neighbour_member_passes_this_and_its_argument() {
    let (text, exports) = callers();
    let dir = folder("member", text, exports, MEMBER);
    let (done, c, diags) = decompiled(&dir, MAIN + 0x1000);
    assert!(
        done,
        "{c}
{diags:?}"
    );
    assert!(c.contains("__fastcall sub_10001000("), "declared thiscall: {c}");
    let call = c.lines().find(|l| l.contains("sub_10001000(a0")).unwrap_or_else(|| panic!("{c}"));
    assert!(call.contains(", 7)"), "{call}");

    // The jump hands on the caller's argument slot: `ret 4` of the callee
    // frees it, so the jumper is `__stdcall` too.
    let (done, c, diags) = decompiled(&dir, MAIN + 0x1010);
    assert!(
        done,
        "{c}
{diags:?}"
    );
    assert!(c.contains("__stdcall sub_401010(uint32_t a0)"), "{c}");
    let call = c.lines().find(|l| l.contains("    sub_10001000(")).unwrap_or_else(|| panic!("{c}"));
    assert!(call.contains(", 7)"), "{call}");
}

/// A name can lie: the caller frees the argument itself, so the site
/// contradicts the declared purge — the declaration goes, the mark stays.
#[test]
fn a_site_that_contradicts_the_declared_purge_is_marked() {
    let (text, exports) = callers();
    let dir = folder("lies", text, exports, MEMBER);
    let (done, c, diags) = decompiled(&dir, MAIN + 0x1030);
    assert!(!done, "{c}");
    assert!(
        diags.iter().any(|d| d.contains(&format!("lib.dll!{MEMBER}")) && d.contains("contradicts")),
        "{diags:?}"
    );
}

#[test]
fn an_export_of_a_neighbour_is_named_and_declared() {
    let dir = folder("outside", vec![0xC3], vec![pe_fixture::Export::code("app", 0x1000)], MEMBER);
    let (db, img) = vect_db::open_path(&dir.join("app.exe")).unwrap();
    let db = &db;
    let o = vect_db::outside(db, img, F).expect("lib.dll's export");
    assert_eq!(o.token(), format!("lib.dll!{MEMBER}"));
    assert_eq!(o.purge, Some(4));
    let sig = o.signature.expect("a decorated member declares its signature");
    assert_eq!(sig.params.len(), 2, "this and the int");
    let inside = vect_db::outside(db, img, F + 1).expect("inside lib.dll");
    assert_eq!((inside.module.as_str(), inside.name()), ("lib.dll", None));
    assert!(vect_db::outside(db, img, MAIN + 0x1000).is_none(), "the image's own");
}

#[test]
fn a_changed_neighbour_changes_the_cache_epoch() {
    let dir = folder("epoch", vec![0xC3], vec![pe_fixture::Export::code("app", 0x1000)], MEMBER);
    let root = dir.join("cache");
    let epoch = |dir: &Path| {
        let (mut db, img) = vect_db::open_path(&dir.join("app.exe")).unwrap();
        let cache = vect_db::open_cache(&root, Some(1 << 30)).unwrap();
        assert_eq!(vect_db::enable_cache(&mut db, img, cache, [7; 32]), vect_db::CacheState::On);
        img.cache_epoch(&db).unwrap()
    };
    let before = epoch(&dir);
    assert_eq!(epoch(&dir), before);
    write_lib(&dir, "?f@A@@QAEXHH@Z");
    assert_ne!(epoch(&dir), before, "the neighbour declares another signature now");
}

/// `void __cdecl debugf(const wchar_t*, ...)`: no signature (the call's own
/// arguments are its `...`), but at least the one fixed argument.
const VARIADIC: &str = "?debugf@@YAXPB_WZZ";

/// A call of a variadic neighbour that passes fewer stack arguments than its
/// fixed ones contradicts the name: marked. `none()` at `+0x1000`: `call
/// debugf; ret`. `one()` at `+0x1010`: `push 7; call debugf; add esp, 4;
/// ret` — what the name declares, unmarked.
#[test]
fn a_call_of_a_variadic_neighbour_without_its_fixed_arguments_is_marked() {
    let at = |off: u64| MAIN + 0x1000 + off;
    let mut t = vec![0xE8];
    t.extend(rel(at(5), F));
    t.push(0xC3);
    t.resize(0x10, 0xCC);
    t.extend([0x6A, 0x07, 0xE8]);
    t.extend(rel(at(0x17), F));
    t.extend([0x83, 0xC4, 0x04, 0xC3]);
    let exports =
        vec![pe_fixture::Export::code("none", 0x1000), pe_fixture::Export::code("one", 0x1010)];
    let dir = folder("variadic", t, exports, VARIADIC);
    let (done, c, diags) = decompiled(&dir, MAIN + 0x1000);
    assert!(!done, "{c}");
    assert!(
        diags.iter().any(|d| d.contains(&format!("lib.dll!{VARIADIC}")) && d.contains("at least")),
        "{diags:?}"
    );
    let (done, c, diags) = decompiled(&dir, MAIN + 0x1010);
    assert!(done, "{c}\n{diags:?}");
}

/// `forward(int)` at `+0x1000`: `push dword [esp+4]; call A::f; ret 4` —
/// the caller's untouched `ecx` is `this` of `A::f`, so `forward` is a
/// `__thiscall` itself and hands its `this` on; no unresolved argument.
#[test]
fn a_function_handing_its_ecx_to_a_neighbour_member_takes_it() {
    let mut t = vec![0xFF, 0x74, 0x24, 0x04, 0xE8];
    t.extend(rel(MAIN + 0x1009, F));
    t.extend([0xC2, 0x04, 0x00]);
    let dir = folder("forward", t, vec![pe_fixture::Export::code("forward", 0x1000)], MEMBER);
    let (done, c, diags) = decompiled(&dir, MAIN + 0x1000);
    assert!(done, "{c}\n{diags:?}");
    assert!(c.contains("__fastcall sub_401000(uint32_t a0, uint32_t edx, uint32_t a1)"), "{c}");
    let call = c.lines().find(|l| l.contains("    sub_10001000(")).unwrap_or_else(|| panic!("{c}"));
    assert!(call.contains("a0, 0, a1)"), "{call}");
}

/// N4: a protector's stub page outside every module.
const STUBS: u64 = 0x0090_0000;

/// [`folder`] with a captured `RX` page at [`STUBS`]: `STUBS + 0x20` is
/// `jmp [STUBS + 0x40]`, the cell holding `lib.dll`'s export.
fn stub_folder(
    name: &str,
    text: Vec<u8>,
    app: Vec<pe_fixture::Export>,
    lib: &'static str,
) -> PathBuf {
    let dir = folder(name, text, app, lib);
    let mut page = vec![0xCCu8; 0x1000];
    page[0x20..0x22].copy_from_slice(&[0xFF, 0x25]);
    page[0x22..0x26].copy_from_slice(&((STUBS + 0x40) as u32).to_le_bytes());
    page[0x40..0x44].copy_from_slice(&(F as u32).to_le_bytes());
    let file = format!("region_{STUBS:016X}_00001000_RX.bin");
    std::fs::write(dir.join(&file), &page).unwrap();
    let path = dir.join("dump_manifest.json");
    let mut manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    manifest["regions"] = json!([{
        "base": format!("{STUBS:#x}"), "size": 4096, "allocation_base": format!("{STUBS:#x}"),
        "protect": "0x20", "protection": "RX", "state": "commit", "type": "private",
        "file": file, "file_size": 4096, "status": "ok"
    }]);
    std::fs::write(&path, manifest.to_string()).unwrap();
    dir
}

/// `SetEvent` has no decoration, so no table states what it frees: its body
/// does (`ret 4`). Called through the stub: `push 7; call STUBS+0x20; ret` —
/// named, the argument freed by the callee, the caller balanced.
#[test]
fn a_call_through_a_stub_takes_the_export_and_what_its_body_frees() {
    let mut t = vec![0x6A, 0x07, 0xE8];
    t.extend(rel(MAIN + 0x1007, STUBS + 0x20));
    t.push(0xC3);
    let dir = stub_folder("stub", t, vec![pe_fixture::Export::code("caller", 0x1000)], "SetEvent");
    let path = dir.join("app.exe");
    let (token, purge) = on_stack(move || {
        let (db, img) = vect_db::open_path(&path).unwrap();
        let o = vect_db::outside(&db, img, STUBS + 0x20).expect("the stub's export");
        (o.token(), o.purge)
    });
    assert_eq!((token.as_str(), purge), ("lib.dll!SetEvent", Some(4)));
    let (done, c, diags) = decompiled(&dir, MAIN + 0x1000);
    assert!(done, "{c}\n{diags:?}");
    assert!(c.contains("sub_900020(7)"), "{c}");
}

/// A call whose callee frees more than the call is seen to pass cannot be
/// printed as that call: `push ebp; mov ebp, esp; pop ebp; push 7; call
/// SetEvent-stub; ret` — the argument lands in the slot the saved `ebp`
/// used. Either it is an argument, or the function is marked.
#[test]
fn a_call_passing_less_than_its_callee_frees_is_an_argument_or_a_mark() {
    let mut t = vec![0x55, 0x8B, 0xEC, 0x5D, 0x6A, 0x07, 0xE8];
    t.extend(rel(MAIN + 0x100B, STUBS + 0x20));
    t.push(0xC3);
    let dir =
        stub_folder("stub-slot", t, vec![pe_fixture::Export::code("caller", 0x1000)], "SetEvent");
    let (done, c, diags) = decompiled(&dir, MAIN + 0x1000);
    assert!(!done || c.contains("sub_900020(7)"), "{c}\n{diags:?}");
}

/// A call of a neighbour export that never returns ends its block, and a
/// function whose every path ends there never returns either: `die()` at
/// `+0x1000` is `push 0; call ExitProcess; mov eax, 1; ret`, `outer()` at
/// `+0x10` is `call die; mov eax, 2; ret`. `lib.dll`'s `ExitProcess` is
/// `ud2`; one that only returns would refuse the name.
#[test]
fn a_neighbour_export_that_never_returns_ends_its_callers() {
    let at = |off: u64| MAIN + 0x1000 + off;
    let mut t = vec![0x6A, 0x00, 0xE8];
    t.extend(rel(at(7), F));
    t.extend([0xB8, 0x01, 0, 0, 0, 0xC3]);
    t.resize(0x10, 0xCC);
    t.push(0xE8);
    t.extend(rel(at(0x15), at(0)));
    t.extend([0xB8, 0x02, 0, 0, 0, 0xC3]);
    let exports =
        vec![pe_fixture::Export::code("die", 0x1000), pe_fixture::Export::code("outer", 0x1010)];
    let dir = folder("noreturn", t, exports, "ExitProcess");
    write_lib_text(&dir, "ExitProcess", vec![0x0F, 0x0B]);
    let path = dir.join("app.exe");
    let (never, outside, die_end) = on_stack(move || {
        let (db, img) = vect_db::open_path(&path).unwrap();
        let never = vect_db::queries::noreturn_functions(&db, img).clone();
        let outside = vect_db::outside(&db, img, F).map(|o| o.noreturn);
        let f = vect_db::queries::Function::new(&db, at(0));
        let end = vect_db::queries::cfg(&db, img, f).blocks().map(|(_, b)| b.end).max();
        (never, outside, end)
    });
    assert_eq!(outside, Some(true));
    assert_eq!(never, vec![at(0), at(0x10)]);
    assert_eq!(die_end, Some(at(7)), "nothing after the call is code of die");

    // The same name on a body that only returns: no proof.
    write_lib_text(&dir, "ExitProcess", vec![0xC3]);
    let path = dir.join("app.exe");
    let never = on_stack(move || {
        let (db, img) = vect_db::open_path(&path).unwrap();
        vect_db::queries::noreturn_functions(&db, img).clone()
    });
    assert!(never.is_empty(), "{never:x?}");
}

/// One map names every neighbour address every view shows: an export and a
/// stub landing on it, as [`vect_db::outside`] and `FoldedNames` name them;
/// an image function keeps its own name.
#[test]
fn the_neighbour_name_map_agrees_with_outside_and_folded_names() {
    let mut t = vec![0x6A, 0x07, 0xE8];
    t.extend(rel(MAIN + 0x1007, STUBS + 0x20));
    t.push(0xC3);
    let dir = stub_folder("names", t, vec![pe_fixture::Export::code("caller", 0x1000)], "SetEvent");
    let path = dir.join("app.exe");
    on_stack(move || {
        let (db, img) = vect_db::open_path(&path).unwrap();
        let map = vect_db::neighbour_names(&db, img).clone();
        let want: std::collections::BTreeMap<u64, String> =
            [(F, "SetEvent".to_owned()), (STUBS + 0x20, "SetEvent".to_owned())].into();
        assert_eq!(map, want);
        let found = vect_db::queries::functions(&db, img).clone();
        let overlay = std::collections::BTreeMap::new();
        let folded = vect_db::FoldedNames::new(&db, img, &found, &overlay);
        for (&at, name) in &map {
            let outside = vect_db::outside(&db, img, at).and_then(|o| o.name().map(str::to_owned));
            assert_eq!(outside.as_deref(), Some(name.as_str()), "{at:#x}");
            assert_eq!(folded.name(at).as_deref(), Some(name.as_str()), "{at:#x}");
        }
        assert_eq!(folded.name(MAIN + 0x1000).as_deref(), Some("caller"));
        assert_eq!(folded.name(DLL + 0x1002), None, "inside the module, at no export");
    });
}
