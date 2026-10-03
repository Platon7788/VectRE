//! Инструкция `disasm` (LST-2): текст как был (`text`, NASM) и рядом
//! `framed` — тот же текст с именами кадра в операндах стека
//! (`mov edi,[ebp+arg_4]`), как в листинге GUI; поля нет, если имени нет.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use vect_db::queries::{Function, disassembler};
use vect_db::{Db, ImageInput};

use super::InsnOut;

/// Текст с именами кадра по адресу инструкции функции `addr` — только где
/// кадр доказал смещение (`vect_db::frame_refs`).
pub(crate) fn frame_texts(db: &dyn Db, img: ImageInput, addr: u64) -> BTreeMap<u64, String> {
    let refs = vect_db::frame_refs(db, img, Function::new(db, addr));
    if refs.ops.is_empty() {
        return BTreeMap::new();
    }
    let dis = disassembler(img.parsed(db).bits());
    let listing = vect_db::listing(db, img, Function::new(db, addr));
    let mut out = BTreeMap::new();
    for i in listing.blocks.iter().flat_map(|b| b.insns.iter()) {
        let Some(op) = refs.operand(i.addr) else { continue };
        let tokens = dis.decode_at(&i.bytes, i.addr).tokens;
        if let Some(pieces) = vect_db::frame_named(&tokens, &op) {
            out.insert(i.addr, pieces.iter().map(|p| p.text.as_str()).collect());
        }
    }
    out
}

impl InsnOut {
    /// Инструкция ответа и её строка текста `disasm` (в `text`, без имён
    /// кадра — текст ответа как до LST-2).
    pub(crate) fn of(i: &vect_db::Insn, framed: &BTreeMap<u64, String>, text: &mut String) -> Self {
        let bytes = crate::tools::hex(&i.bytes);
        let _ = writeln!(text, "{:#018x}  {bytes:<30}  {}", i.addr, i.text);
        InsnOut { addr: i.addr, bytes, text: i.text.clone(), framed: framed.get(&i.addr).cloned() }
    }
}
