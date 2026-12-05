//! Шапка документа, снимок функции, поиск, каталог, слоты и строки образа.

use super::*;

/// EXT-1: шапка дампа говорит, сколько образов модулей пришло с диска и
/// скольким образа нет; у полного дампа строки нет.
#[test]
fn the_dump_header_counts_module_images_read_from_disk() {
    let module = |base: u64, from_disk: bool| vect_image::HeaderlessModule {
        base,
        size: 0x1000,
        name: format!(r"C:\x\m{base:x}.dll"),
        from_disk,
    };
    let mut meta = vect_image::DumpMeta::default();
    let mut texts = Vec::new();
    push_dump_meta(&mut texts, &meta);
    assert!(texts.is_empty(), "{texts:?}");
    meta.headerless_modules = vec![module(0x1000, true), module(0x9000, false)];
    meta.module_files = true;
    push_dump_meta(&mut texts, &meta);
    assert_eq!(texts, ["Module images   : 1 read from disk, 1 not found (no page in the dump)"]);
    // Файлы модулей не искались: пользователь этого не выбирал.
    let mut texts = Vec::new();
    let headerless_modules = vec![module(0x9000, false)];
    push_dump_meta(&mut texts, &vect_image::DumpMeta { headerless_modules, ..Default::default() });
    assert_eq!(texts, ["Module images   : 1 not read: no page in the dump, files not looked for"]);
}

#[test]
fn exception_code_label_covers_the_top_ntstatus() {
    // Топ, что попадает в crash-dump'ы Windows. Регрессия — если
    // строка вдруг станет `0x…` без имени, аналитик прочитает
    // код руками.
    assert!(exception_code_label(0x8000_0003).starts_with("BREAKPOINT"));
    assert!(exception_code_label(0xC000_0005).starts_with("ACCESS_VIOLATION"));
    assert!(exception_code_label(0xC000_00FD).starts_with("STACK_OVERFLOW"));
    assert!(exception_code_label(0xC000_001D).starts_with("ILLEGAL_INSTRUCTION"));
    assert!(exception_code_label(0xE06D_7363).starts_with("CXX_EH"));
    assert!(exception_code_label(0xE064_00AB).starts_with("CLR"));
    // Незнакомый код — только hex, без имени.
    assert_eq!(exception_code_label(0xDEAD_BEEF), "0xDEADBEEF");
}

#[test]
fn push_debug_context_writes_a_line_per_source_and_none_when_empty() {
    // Пустой meta без exception / threads / handles / unloaded — ни
    // одной строки, как у running-process дампа.
    let empty = vect_image::DumpMeta::default();
    let mut lines = Vec::new();
    push_debug_context(&mut lines, &empty);
    assert!(lines.is_empty(), "empty meta must not emit anything, got {lines:?}");

    // Реальный crash-dump: exception + threads + handles + unloaded.
    let meta = vect_image::DumpMeta {
        exception: Some(rdex::facts::ExceptionRecord {
            thread_id: 42,
            code: 0xC000_0005,
            flags: 0x1, // noncontinuable
            address: 0x7ffa_a8ce_0c80,
            parameters: vec![],
        }),
        thread_names: vec![(42, "worker".into())],
        thread_ids: vec![10, 42, 99],
        handles: vec![],
        unloaded_modules: vec![vect_image::Module {
            name: "shim.dll".into(),
            base: 0x7fff_1000_0000,
            size: 0x1000,
        }],
        ..Default::default()
    };
    let mut lines = Vec::new();
    push_debug_context(&mut lines, &meta);
    let joined = lines.join("\n");
    assert!(joined.contains("ACCESS_VIOLATION"), "{joined}");
    assert!(joined.contains("thread 42 \"worker\""), "{joined}");
    assert!(joined.contains("noncontinuable"), "{joined}");
    assert!(joined.contains("Threads         : 3 (1 named)"), "{joined}");
    assert!(joined.contains("Unloaded modules: 1"), "{joined}");
    assert!(!joined.contains("Handles"), "handles=0 → no line, got {joined}");
}

#[test]
fn a_slot_operand_is_found_in_any_instruction_rip_relative_and_x86_absolute() {
    let dis64 = vect_db::queries::disassembler(64);
    let dis32 = vect_db::queries::disassembler(32);
    let addr = 0x1400_1000;
    let mut call = vec![0xFF, 0x15, 0, 0, 0, 0];
    call[2..6].copy_from_slice(&(0x2000i32 - 6).to_le_bytes());
    assert_eq!(mem_of(&dis64, addr, &call), Some(addr + 0x2000));
    // `mov rax, [rip+…]` — загрузка слота в регистр (MSVC /O2).
    let mut load = vec![0x48, 0x8B, 0x05, 0, 0, 0, 0];
    load[3..7].copy_from_slice(&(0x2000i32 - 7).to_le_bytes());
    assert_eq!(mem_of(&dis64, addr, &load), Some(addr + 0x2000));
    let abs = vec![0xFF, 0x15, 0x00, 0x20, 0x40, 0x00];
    assert_eq!(mem_of(&dis32, 0x401000, &abs), Some(0x402000));
    // `mov esi, [402000h]`, `push dword [402000h]`.
    assert_eq!(mem_of(&dis32, 0x401000, &[0x8B, 0x35, 0x00, 0x20, 0x40, 0x00]), Some(0x402000));
    assert_eq!(mem_of(&dis32, 0x401000, &[0xFF, 0x35, 0x00, 0x20, 0x40, 0x00]), Some(0x402000));
}

#[test]
fn sniff_magic_reads_four_bytes_not_the_whole_file() {
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let path = std::env::temp_dir().join(format!("vect-ui-magic-{}-{n}.bin", std::process::id()));
    std::fs::write(&path, b"MZ\0\0").expect("write MZ stub");
    let mut file = std::fs::File::open(&path).expect("open MZ stub");
    assert_eq!(sniff_magic(&mut file), Some(ImageKind::Pe));
    std::fs::write(&path, b"MDMP").expect("write MDMP stub");
    let mut file = std::fs::File::open(&path).expect("open MDMP stub");
    assert_eq!(sniff_magic(&mut file), Some(ImageKind::Minidump));
    std::fs::write(&path, b"XXXX").expect("write junk stub");
    let mut file = std::fs::File::open(&path).expect("open junk stub");
    assert_eq!(sniff_magic(&mut file), None);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn snapshot_from_cfg_query_has_edges() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/cond-x64-Od.exe");
    if !path.is_file() {
        vect_image::test_input::missing(format_args!("{}: not present", path.display()));
        return;
    }
    let worker = Worker::spawn(|| {});
    worker.send(Job::LoadFunctions {
        image_id: SCRATCH_IMAGE_ID,
        path: path.clone(),
        pdb: Some(path.with_extension("pdb")),
        overlay: BTreeMap::new(),
        project: None,
        sha: None,
        identity: None,
    });
    let Msg::Functions { rows, .. } = recv_reply(&worker).expect("functions") else {
        panic!("LoadFunctions");
    };
    let row = rows.iter().find(|r| r.name == "sign").or_else(|| rows.first()).expect("a function");
    worker.send(Job::Snapshot {
        image_id: SCRATCH_IMAGE_ID,
        addr: row.addr,
        rva: row.rva,
        names: Arc::new(BTreeMap::new()),
        display: vect_db::NameDisplay::default(),
        frame_names: false,
        prev_addr: None,
        next_addr: None,
        light: false,
        background: false,
        generation: 0,
        open_gen: 0,
        names_version: 0,
    });
    let Msg::Snapshot { snap, .. } = recv_reply(&worker).expect("snapshot") else {
        panic!("Snapshot");
    };
    assert!(
        snap.cfg.iter().any(|b| !b.succs.is_empty()),
        "cfg query snapshot has edges: {:?}",
        snap.cfg
    );
}

#[test]
fn snapshot_of_busy_has_code_xrefs() {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/calls-x64-Od.exe");
    if !path.is_file() {
        vect_image::test_input::missing(format_args!("{}: not present", path.display()));
        return;
    }
    let worker = Worker::spawn(|| {});
    worker.send(Job::LoadFunctions {
        image_id: SCRATCH_IMAGE_ID,
        path: path.clone(),
        pdb: Some(path.with_extension("pdb")),
        overlay: BTreeMap::new(),
        project: None,
        sha: None,
        identity: None,
    });
    let Msg::Functions { rows, .. } = recv_reply(&worker).expect("functions") else {
        panic!("LoadFunctions");
    };
    let busy = rows.iter().find(|r| r.name == "busy").expect("busy");
    worker.send(Job::Snapshot {
        image_id: SCRATCH_IMAGE_ID,
        addr: busy.addr,
        rva: busy.rva,
        names: Arc::new(rows.iter().map(|r| (r.addr, r.name.clone())).collect()),
        display: vect_db::NameDisplay::default(),
        frame_names: false,
        prev_addr: None,
        next_addr: None,
        light: false,
        background: false,
        generation: 0,
        open_gen: 0,
        names_version: 0,
    });
    let Msg::Snapshot { snap, .. } = recv_reply(&worker).expect("snapshot") else {
        panic!("Snapshot");
    };
    assert!(snap.xrefs_to.iter().any(|x| x.name == "one"), "busy calls one: {:?}", snap.xrefs_to);
    assert!(
        snap.xrefs_from.iter().any(|x| x.name == "main"),
        "main calls busy: {:?}",
        snap.xrefs_from
    );
}

#[test]
fn search_string_and_hex_on_strings_corpus() {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/strings-x64-Od.exe");
    if !path.is_file() {
        vect_image::test_input::missing(format_args!("{}: not present", path.display()));
        return;
    }
    let worker = Worker::spawn(|| {});
    worker.send(Job::LoadFunctions {
        image_id: SCRATCH_IMAGE_ID,
        path: path.clone(),
        pdb: Some(path.with_extension("pdb")),
        overlay: BTreeMap::new(),
        project: None,
        sha: None,
        identity: None,
    });
    let Msg::Functions { rows, .. } = recv_reply(&worker).expect("functions") else {
        panic!("LoadFunctions");
    };
    worker.send(Job::Search {
        image_id: SCRATCH_IMAGE_ID,
        seq: 1,
        mode: SearchMode::String,
        query: "hello, world".into(),
        addr: None,
        options: Default::default(),
        overlay: BTreeMap::new(),
        names: Arc::new(rows.iter().map(|r| (r.addr, r.name.clone())).collect()),
    });
    let Msg::Search { hits, .. } = recv_reply(&worker).expect("search") else {
        panic!("Search");
    };
    let hit = hits.iter().find(|h| h.text.contains("hello, world")).expect("string hit");
    worker.send(Job::Search {
        image_id: SCRATCH_IMAGE_ID,
        seq: 2,
        mode: SearchMode::Hex,
        query: "68656c6c6f2c20776f726c64".into(),
        addr: None,
        options: Default::default(),
        overlay: BTreeMap::new(),
        names: Arc::new(BTreeMap::new()),
    });
    let Msg::Search { hits, .. } = recv_reply(&worker).expect("hex search") else {
        panic!("hex Search");
    };
    assert!(hits.iter().any(|h| h.addr == hit.addr), "hex {hits:?} missing {:#x}", hit.addr);
}

#[test]
fn catalog_reads_real_pe_imports_and_exports() {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/calls-x64-Od.exe");
    if !path.is_file() {
        vect_image::test_input::missing(format_args!("{}: not present", path.display()));
        return;
    }
    let worker = Worker::spawn(|| {});
    worker.send(Job::LoadCatalog {
        image_id: SCRATCH_IMAGE_ID,
        path: path.clone(),
        pdb: Some(path.with_extension("pdb")),
    });
    match recv_reply(&worker).expect("catalog") {
        Msg::Catalog { imports, exports, types, .. } => {
            assert!(
                !imports.is_empty() || !exports.is_empty(),
                "PE catalog should have imports or exports"
            );
            assert!(imports.iter().all(|i| !i.library.is_empty()));
            // IDA-parity: у EXE (calls-x64-Od.exe) EAT пустая, но
            // `AddressOfEntryPoint` из PE-заголовка виден в панели
            // Exports отдельной строкой `EntryPoint [main entry]`.
            let entry_row = exports.iter().find(|e| e.is_entry).expect("entry row");
            assert_eq!(
                entry_row.name, "EntryPoint",
                "EXE → EntryPoint (DLL — DllEntryPoint): {entry_row:?}"
            );
            assert!(entry_row.addr != 0, "entry addr non-zero");
            match types {
                Ok(rows) => {
                    for r in &rows {
                        assert!(!r.name.is_empty());
                        assert!(!r.definition.is_empty(), "{}", r.name);
                    }
                }
                Err(e) => panic!("sidecar PDB should parse: {e}"),
            }
        }
        Msg::CatalogFailed { err, .. } => panic!("LoadCatalog failed: {err}"),
        _ => panic!("LoadCatalog: unexpected message"),
    }
}

/// D1: `Slots::get` возвращает независимый снапшот — карта может отпустить
/// запись до того, как salsa-запросы на клоне завершатся. Это то, что
/// разрешает воркерам считать параллельно: карту держит только
/// микросекунды на клон, а не десятки миллисекунд на весь запрос.
/// F14 (rdex 14): слот экспорта с двумя именами на живом слоте воркера.
/// Строка функций — главное имя (как у `vectre functions`), `Ctrl+G` и
/// переход по `mod!name` знают и псевдоним (`data_names`), каталог
/// Экспортов несёт его в строке.
#[test]
fn a_slot_named_twice_names_the_function_by_its_primary_and_resolves_the_alias() {
    use crate::pe_fixture;
    let pe = pe_fixture::x64()
        .with_exports(vec![pe_fixture::Export { name: "Alpha", rva: pe_fixture::TEXT_RVA }])
        .with_export_alias(0, "Beta")
        .build();
    // Свой файл процесса — параллельный прогон его не трогает (F27).
    let path = std::env::temp_dir()
        .join(format!("vect-ui-worker-aliased-export-{}.dll", std::process::id()));
    std::fs::write(&path, &pe).unwrap();
    let slot = open_slot(&path, None, std::sync::Arc::from(Vec::<u64>::new())).expect("opens");
    let catalog = load_catalog(&path, None);
    let _ = std::fs::remove_file(&path);
    let va = pe_fixture::PREFERRED_BASE_64 + u64::from(pe_fixture::TEXT_RVA);
    let plain = vect_db::plain_function_names(&slot.db, slot.img, &[va]);
    assert_eq!(plain.get(&va).map(String::as_str), Some("Alpha"));
    let names = data_names(&slot);
    assert_eq!(names.lookup("Beta"), Some(va));
    assert_eq!(names.lookup("Alpha"), Some(va));
    assert_eq!(names.export_named("beta"), Some(va));
    let catalog = catalog.expect("catalog");
    let row = catalog.exports.iter().find(|e| e.addr == va).expect("export row");
    assert_eq!((row.name.as_str(), row.aliases.as_slice()), ("Alpha", &["Beta".to_string()][..]));
}

#[test]
fn slot_of_returns_an_independent_snapshot() {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/calls-x64-Od.exe");
    if !path.is_file() {
        vect_image::test_input::missing(format_args!("{}: not present", path.display()));
        return;
    }
    let slot = open_slot(&path, None, std::sync::Arc::from(Vec::<u64>::new())).expect("corpus");
    let opened = Slots::default();
    let jobs = JobInbox::new(mpsc::channel().0);
    assert!(opened.insert(&jobs, 1, slot));

    let cloned = opened.get(1).expect("slot");
    // Убираем запись — исходный слот уходит; клон обязан остаться жив.
    opened.remove(1, 0, false);
    assert!(!opened.contains(1));
    // Salsa-запросы на клоне отвечают и после удаления записи из карты:
    // клон делит storage через `Arc`, независимо от мьютекса.
    let parsed = cloned.img.parsed(&cloned.db);
    assert!(parsed.entry_point().is_some(), "cloned slot answers salsa after map dropped it");
}

/// B6: `Job::LoadStrings` возвращает `Msg::Strings` с непустым списком
/// строк для образа, у которого они есть; каждая строка имеет сегмент,
/// длину > 0 и текст. Салса-запрос `strings_of` мемоизирован — B4 уже
/// его пробовал, здесь он приходит из кэша.
#[test]
fn load_strings_returns_the_string_index_of_the_image() {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/strings-x64-Od.exe");
    if !path.is_file() {
        vect_image::test_input::missing(format_args!("{}: not present", path.display()));
        return;
    }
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
    // Ждём Msg::Functions, чтобы слот был в карте воркера.
    let _ = recv_until(&worker, |m| matches!(m, Msg::Functions { .. })).expect("functions");
    worker.send(Job::LoadStrings { image_id: SCRATCH_IMAGE_ID });
    let msg = recv_until(&worker, |m| matches!(m, Msg::Strings { .. } | Msg::StringsFailed { .. }))
        .expect("strings");
    let Msg::Strings { rows, .. } = msg else {
        panic!("StringsFailed вместо Strings");
    };
    assert!(!rows.is_empty(), "в strings-корпусе должен быть непустой индекс строк");
    // У всех строк ненулевая длина и непустой сегмент (все строки
    // корпуса лежат в разбираемых секциях).
    for r in &rows {
        assert!(r.len > 0, "нулевая длина: {r:?}");
        assert!(!r.segment.is_empty(), "пустой сегмент: {r:?}");
        assert!(!r.text.is_empty(), "пустой текст: {r:?}");
    }
}
