//! `vectre signature`, `vectre frame`, `vectre high`, `vectre structure`,
//! `vectre decompile` и `vectre deobf` на бинаре корпуса.
//!
//! Тест гоняет собранную программу (`CARGO_BIN_EXE_vectre`), а не библиотеку:
//! проверяется разбор подкоманды, код выхода и то, что напечатано в stdout, —
//! то есть договор командной строки целиком. Адрес берётся из PDB по имени
//! функции, чтобы в тесте не было магической константы, которая протухнет от
//! пересборки корпуса.

use std::path::{Path, PathBuf};

fn corpus(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("corpus")
        .join("build")
        .join(name)
}

/// Адрес функции по имени из PDB рядом с образом.
fn addr_of(exe: &Path, name: &str) -> u64 {
    let image = vect_image::Image::open(&std::fs::read(exe).unwrap()).unwrap();
    let pdb = std::fs::read(exe.with_extension("pdb")).unwrap();
    vect_symbols::pdb_functions(&pdb, image.base())
        .unwrap()
        .into_iter()
        .find(|f| f.name.trim_start_matches('_') == name)
        .unwrap_or_else(|| panic!("{name} is not in the pdb of {}", exe.display()))
        .addr
}

fn run(args: &[String]) -> (String, String, bool) {
    let out =
        vect_perf::app_dir::test_command(env!("CARGO_BIN_EXE_vectre")).args(args).output().unwrap();
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        out.status.success(),
    )
}

#[test]
fn signature_of_a_two_argument_function_names_both_registers() {
    let exe = corpus("calls-x64-Od.exe");
    if !exe.is_file() {
        vect_image::test_input::missing(format_args!("{} is not built", exe.display()));
        return;
    }
    let addr = addr_of(&exe, "two");
    let (stdout, stderr, ok) =
        run(&["signature".into(), exe.display().to_string(), format!("{addr:#x}")]);
    assert!(ok, "exit failure: {stderr}");
    assert!(stdout.contains(&format!("signature of {addr:#x}")), "{stdout}");
    assert!(stdout.contains("  convention: win64"), "{stdout}");
    assert!(stdout.contains("  params: 2 (min arity 2, confirmed 2)"), "{stdout}");
    assert!(stdout.contains("    0: rcx "), "{stdout}");
    assert!(stdout.contains("    1: rdx "), "{stdout}");
    assert!(stdout.contains("  noreturn: no"), "{stdout}");
}

#[test]
fn frame_of_the_same_function_is_balanced_and_names_its_return_address_slot() {
    let exe = corpus("calls-x64-Od.exe");
    if !exe.is_file() {
        vect_image::test_input::missing(format_args!("{} is not built", exe.display()));
        return;
    }
    let addr = addr_of(&exe, "two");
    let (stdout, stderr, ok) =
        run(&["frame".into(), exe.display().to_string(), format!("{addr:#x}")]);
    assert!(ok, "exit failure: {stderr}");
    assert!(stdout.contains(&format!("frame of {addr:#x} (balanced)")), "{stdout}");
    assert!(stdout.contains("return address"), "{stdout}");
    assert!(stdout.contains("  tails: 0"), "{stdout}");
    assert!(stdout.contains("  diagnostics: none"), "{stdout}");
}

#[test]
fn high_of_the_same_function_prints_trees_not_c() {
    let exe = corpus("calls-x64-Od.exe");
    if !exe.is_file() {
        vect_image::test_input::missing(format_args!("{} is not built", exe.display()));
        return;
    }
    let addr = addr_of(&exe, "two");
    let (stdout, stderr, ok) =
        run(&["high".into(), exe.display().to_string(), format!("{addr:#x}")]);
    assert!(ok, "exit failure: {stderr}");
    assert!(stdout.contains(&format!("high of {addr:#x}")), "{stdout}");
    assert!(stdout.contains("(complete)") || stdout.contains("(partial)"), "{stdout}");
    assert!(stdout.contains("  vars:"), "{stdout}");
    assert!(stdout.contains("    a0 param 0 "), "{stdout}");
    assert!(stdout.contains("    return "), "{stdout}");
    assert!(stdout.contains("  diagnostics:"), "{stdout}");
    assert!(!stdout.contains("if "), "{stdout}");
    assert!(!stdout.contains("while "), "{stdout}");
}

#[test]
fn structure_of_sign_prints_if_as_a_tree_word_not_c() {
    let exe = corpus("cond-x64-Od.exe");
    if !exe.is_file() {
        vect_image::test_input::missing(format_args!("{} is not built", exe.display()));
        return;
    }
    let addr = addr_of(&exe, "sign");
    let (stdout, stderr, ok) =
        run(&["structure".into(), exe.display().to_string(), format!("{addr:#x}")]);
    assert!(ok, "exit failure: {stderr}");
    assert!(stdout.contains(&format!("structure of {addr:#x}")), "{stdout}");
    assert!(stdout.contains("(complete)") || stdout.contains("(partial)"), "{stdout}");
    assert!(stdout.contains("if"), "{stdout}");
    assert!(stdout.contains("  diagnostics:"), "{stdout}");
    assert!(!stdout.contains('{'), "{stdout}");
    assert!(!stdout.contains('}'), "{stdout}");
    assert!(!stdout.contains("int "), "{stdout}");
}

#[test]
fn decompile_of_sign_prints_c_if_not_tree_words() {
    let exe = corpus("cond-x64-Od.exe");
    if !exe.is_file() {
        vect_image::test_input::missing(format_args!("{} is not built", exe.display()));
        return;
    }
    let addr = addr_of(&exe, "sign");
    let (stdout, stderr, ok) =
        run(&["decompile".into(), exe.display().to_string(), format!("{addr:#x}")]);
    assert!(ok, "exit failure: {stderr}");
    assert!(stdout.contains(&format!("decompile of {addr:#x}")), "{stdout}");
    assert!(stdout.contains("#include <stdint.h>"), "{stdout}");
    assert!(stdout.contains("if ("), "{stdout}");
    assert!(!stdout.contains("then:"), "{stdout}");
}

#[test]
fn types_of_manhattan_prints_struct_point() {
    let exe = corpus("structs-x64-Od.exe");
    if !exe.is_file() {
        vect_image::test_input::missing(format_args!("{} is not built", exe.display()));
        return;
    }
    let addr = addr_of(&exe, "manhattan");
    let (stdout, stderr, ok) =
        run(&["types".into(), exe.display().to_string(), format!("{addr:#x}")]);
    assert!(ok, "exit failure: {stderr}");
    assert!(stdout.contains(&format!("types of {addr:#x}")), "{stdout}");
    assert!(stdout.contains("struct point"), "{stdout}");
}

/// G Task 6: явный `vectre deobf` на `trap_flatten` печатает `recovered`.
#[test]
fn deobf_of_trap_flatten_prints_recovered() {
    let exe = corpus("traps-x64-Od.exe");
    if !exe.is_file() {
        vect_image::test_input::missing(format_args!("{} is not built", exe.display()));
        return;
    }
    let addr = addr_of(&exe, "trap_flatten");
    let (stdout, stderr, ok) =
        run(&["deobf".into(), exe.display().to_string(), format!("{addr:#x}")]);
    assert!(ok, "exit failure: {stderr}");
    assert!(stdout.contains(&format!("deobf of {addr:#x}")), "{stdout}");
    assert!(stdout.contains("recovered"), "{stdout}");
    assert!(stdout.contains("Flattening"), "{stdout}");
}

/// Адрес, который не код, — единственная ошибка этих подкоманд: отвечать
/// там не о чем. Всё остальное, включая отказ разбора, печатается ответом с
/// кодом выхода 0.
#[test]
fn an_address_that_is_not_code_is_an_error_for_both_subcommands() {
    let exe = corpus("calls-x64-Od.exe");
    if !exe.is_file() {
        vect_image::test_input::missing(format_args!("{} is not built", exe.display()));
        return;
    }
    for sub in ["signature", "frame", "high", "structure", "decompile", "deobf", "types"] {
        let (stdout, stderr, ok) = run(&[sub.into(), exe.display().to_string(), "0x1".into()]);
        assert!(!ok, "{sub}: expected failure, got {stdout}");
        assert!(stderr.contains("is not executable code"), "{sub}: {stderr}");
    }
}
