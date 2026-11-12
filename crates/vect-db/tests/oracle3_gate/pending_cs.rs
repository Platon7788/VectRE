//! Функции корпуса, которые ждут пачку CS-4 (вынесено из `oracle3_gate.rs`).

use super::addr_of;
use crate::common::corpus::corpus_dir;
use vect_db::queries::Function;
use vect_db::{decompile, open};

/// Ждёт **CS-4** (аргументы вызовов из сводок). В VM остаётся вызов проверки
/// кадра из эпилога (RV-H H1); CS-3 сняла `return ret`, но аргумент вызова
/// берётся из сигнатуры вызываемого, она шире его входов (x64: `rdx` без
/// определения; x86: восьмибайтный аргумент). Не пропуск: [`expect_pending_cs`]
/// требует ровно эти диагностики и падает, когда функция проходит.
const PENDING_CS_WHY: &str = "batch CS-4 (call arguments and signature from summaries): the callee's signature is wider than its inputs, the frame-check call gets an argument without a definition";

/// `(bin, func, ровно эти диагностики, кроме `VmDispatcher`)`.
const PENDING_CS: &[(&str, &str, &[&str])] = &[
    (
        "traps-x64-Od.exe",
        "trap_vm",
        &[
            "выход из SSA: чтение неопределённого значения на каком-то пути (аргумент вызова; сигнатура вызываемого шире?): v293",
            "печать C: чтение без определения на каком-то пути: v293 (строка 70) — регистр rdx без определения (испорчен вызовом или не писан)",
        ],
    ),
    (
        "traps-x86-Od.exe",
        "trap_vm",
        &[
            "C emission: x86 wide intermediate representation is not modelled completely",
            "C emission: unresolved SubPiece (4 bytes); explicit provider boundary, not a recovered value",
        ],
    ),
];

/// Отмечена ли функция как ждущая CS-4; отмеченная обязана не пройти ровно
/// так, как записано, иначе — fail.
pub(crate) fn expect_pending_cs(bin: &str, func: &str) -> bool {
    let Some(&(_, _, expected)) = PENDING_CS.iter().find(|&&(b, f, _)| b == bin && f == func)
    else {
        return false;
    };
    let exe = corpus_dir().join("build").join(bin);
    let pe = std::fs::read(&exe).unwrap_or_else(|e| panic!("{}: {e}", exe.display()));
    let (db, img) = open(&pe).unwrap();
    let base = img.parsed(&db).base();
    let pdb = std::fs::read(exe.with_extension("pdb")).unwrap();
    let addr = addr_of(&pdb, base, func);
    let d = decompile(&db, img, Function::new(&db, addr));
    assert!(
        !d.done,
        "{func}@{bin}: done=true — отметка PENDING_CS устарела, её нужно снять ({PENDING_CS_WHY})"
    );
    let got: Vec<&str> = d
        .diagnostics
        .iter()
        .filter(|x| x.kind != vect_decomp::DiagnosticKind::VmDispatcher)
        .map(|x| x.message.as_str())
        .collect();
    assert_eq!(
        got, expected,
        "{func}@{bin}: отказ не тот, что ждёт CS-4 — разобрать ({PENDING_CS_WHY}); все: {:?}",
        d.diagnostics
    );
    eprintln!("{func}@{bin}: pending CS-4 ({PENDING_CS_WHY})");
    true
}
