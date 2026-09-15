//! Ворота оракула 3, задача 4: контроль ABI на исходном `sign`.
//!
//! Не конструкторская матрица (задача 5) и не lua/ghidra (задача 6). Нет `cl`
//! — eprintln и выход, не красный: ворота с VS обязательны локально.

mod common;
mod oracle3;

use common::corpus::corpus_dir;
use oracle3::{
    cl_od_obj, compile_od, extract_sign_c, find_msvc, load_coff, run_c_function, run_pe_function,
    run_text, sabotaged_sign_c,
};
use vect_symbols::pdb_functions;
use vect_vir_interp::states::states;

fn skip_without_cl() -> bool {
    if find_msvc(64).is_some() {
        return false;
    }
    eprintln!("MSVC не найден, oracle3 пропущен");
    true
}

fn cond_x64_od() -> (Vec<u8>, Vec<u8>, u64) {
    let exe = corpus_dir().join("build").join("cond-x64-Od.exe");
    let pe = std::fs::read(&exe).unwrap_or_else(|e| panic!("{}: {e}", exe.display()));
    let pdb = std::fs::read(exe.with_extension("pdb")).unwrap();
    let image = vect_image::Image::open(&pe).unwrap();
    let sign = pdb_functions(&pdb, image.base())
        .unwrap()
        .into_iter()
        .find(|f| f.name.trim_start_matches('_') == "sign")
        .unwrap_or_else(|| panic!("sign: not in the PDB of {}", exe.display()));
    (pe, pdb, sign.addr)
}

fn eax(ret: u64) -> u32 {
    ret as u32
}

#[test]
fn extract_sign_takes_the_body_from_cond_c() {
    let c = extract_sign_c().unwrap();
    assert!(c.contains("int sign(int x)"), "{c}");
    assert!(c.contains("return -1"), "{c}");
    assert!(!c.contains("NOINLINE"), "{c}");
    assert!(!c.contains("classify"), "{c}");
}

/// RED→GREEN задачи 4: исходный `sign` тем же `cl /Od` + Engine против
/// `cond-x64-Od.exe` `sign` на 8 состояниях — EAX совпадает.
#[test]
fn original_sign_c_matches_cond_x64_od_exe_on_eight_states() {
    if skip_without_cl() {
        return;
    }
    let cl = find_msvc(64).unwrap();
    eprintln!("oracle3 cl: {}", cl.cl.display());

    let src = extract_sign_c().unwrap();
    let (pe, _pdb, entry) = cond_x64_od();
    let mut diverged = 0usize;
    for (i, st) in states().iter().take(8).enumerate() {
        let ours = run_c_function(&src, "sign", 64, st).unwrap_or_else(|e| panic!("obj #{i}: {e}"));
        let orig = run_pe_function(&pe, entry, 64, st).unwrap_or_else(|e| panic!("pe #{i}: {e}"));
        if eax(ours.0) != eax(orig.0) {
            diverged += 1;
            eprintln!(
                "state #{i}: obj EAX={:#x} pe EAX={:#x} a0={:#x}",
                eax(ours.0),
                eax(orig.0),
                st.gp[1] as u32
            );
        }
    }
    assert_eq!(diverged, 0, "контроль ABI: {diverged} расхождений EAX на 8 состояниях");
}

/// Саботаж: C с переставленным `if` расходится хотя бы на одном из 8.
#[test]
fn swapped_if_sign_c_diverges_from_cond_x64_od_exe() {
    if skip_without_cl() {
        return;
    }
    let src = sabotaged_sign_c().unwrap();
    assert!(src.contains("return 1;"), "{src}");
    let (pe, _pdb, entry) = cond_x64_od();
    let mut diverged = false;
    for (i, st) in states().iter().take(8).enumerate() {
        let ours = run_c_function(&src, "sign", 64, st).unwrap_or_else(|e| panic!("obj #{i}: {e}"));
        let orig = run_pe_function(&pe, entry, 64, st).unwrap_or_else(|e| panic!("pe #{i}: {e}"));
        if eax(ours.0) != eax(orig.0) {
            diverged = true;
            break;
        }
    }
    assert!(diverged, "саботаж переставленного if обязан расходиться на 8 состояниях");
}

/// Интерфейс `cl_od_obj` + `run_text`: у `sign` нет .rdata, `.text` достаточно.
#[test]
fn cl_od_obj_text_of_sign_runs_in_engine() {
    if skip_without_cl() {
        return;
    }
    let src = extract_sign_c().unwrap();
    let text = cl_od_obj(&src, 64).unwrap_or_else(|e| panic!("{e}"));
    assert!(!text.is_empty());
    let st = &states()[2];
    let (ret, _data) = run_text(&text, 64, st).unwrap_or_else(|e| panic!("{e}"));
    // состояние #2 — все единицы, a0 = -1 → sign возвращает -1.
    assert_eq!(eax(ret), (-1i32) as u32, "sign(-1)");
}

/// Спек §5: `switch` на 4 case кладёт таблицу/литерал в `.rdata`; без секции и
/// релоков оракул 3 падает, с ними — 0.
#[test]
fn switch_needs_rdata_and_relocs() {
    if skip_without_cl() {
        return;
    }
    let src = r#"
int dense(int x) {
    const char *s = "ABCD";
    switch (x) {
    case 0: return s[0];
    case 1: return s[1];
    case 2: return s[2];
    case 3: return s[3];
    default: return -1;
    }
}
"#;
    let obj = compile_od(src, 64).unwrap_or_else(|e| panic!("{e}"));
    let image = load_coff(&obj).unwrap_or_else(|e| panic!("{e}"));
    // /Od без /GF часто кладёт литерал в `.data`, не `.rdata`; оба — не `.text`.
    assert!(
        image.sections.iter().any(|s| {
            let n = s.name.split('$').next().unwrap_or(&s.name);
            n == ".rdata" || n == ".data"
        }),
        "секции: {:?}",
        image.sections.iter().map(|s| s.name.as_str()).collect::<Vec<_>>()
    );
    let st = &states()[7]; // gp = 1 → case 1 → 'B'
    let (ret, _) = run_c_function(src, "dense", 64, st).unwrap_or_else(|e| panic!("full: {e}"));
    assert_eq!(eax(ret), u32::from(b'B'));
    let text = image.text_bytes().unwrap();
    match run_text(&text, 64, st) {
        Err(_) => {}
        Ok((ret, _)) => {
            assert_ne!(eax(ret), u32::from(b'B'), "без .rdata+reloc не должен совпасть")
        }
    }
}
