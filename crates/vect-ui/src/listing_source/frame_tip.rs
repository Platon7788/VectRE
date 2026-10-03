//! LST-2: подсказка над именем кадра в операнде (`[ebp+arg_4]`) — операнд
//! как в машинном коде (`[ebp+0Ch]`): инструкция строки, разобранная заново
//! из её байтов.

use egui_listing::{HintKind, LineKind, TokenClass};

use super::NameTips;
use crate::i18n::Key;

impl NameTips {
    /// Подсказка к имени кадра; `false` — токен не оно.
    pub(crate) fn frame_hint(
        self,
        ctx: &egui_listing::LineContext<'_>,
        out: &mut egui_listing::Hint,
    ) -> bool {
        let Some(tok) = ctx.token else { return false };
        // Имя кадра — символ без адреса и ссылки в строке инструкции.
        let frame_name = ctx.line.kind == LineKind::Instruction
            && tok.class == TokenClass::Symbol
            && tok.symbol.is_none()
            && tok.link.is_none()
            && (tok.text.starts_with("arg_") || tok.text.starts_with("var_"));
        if !frame_name {
            return false;
        }
        let (Some(addr), Ok(dis)) = (ctx.line.address, vect_disasm::Disassembler::new(self.bits))
        else {
            return false;
        };
        let raw = dis.decode_at(&ctx.line.bytes, addr).text;
        out.title(tok.text.as_str());
        out.push(HintKind::Text, self.loc.t(Key::FrameNameTip));
        out.push(HintKind::Dim, self.loc.t(Key::FrameRawTip).replace("{op}", &raw));
        true
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use egui_listing::{Hint, LineContext};

    use super::*;
    use crate::line_build::{NameCtx, instruction};

    /// Над `arg_4` в `mov edi,[ebp+arg_4]` — операнд как в машинном коде.
    #[test]
    fn the_tip_over_a_frame_name_shows_the_machine_operand() {
        let bytes = [0x8B, 0x7D, 0x0C]; // mov edi, [ebp+0Ch]
        let dis = vect_disasm::Disassembler::new(32).unwrap();
        let d = dis.decode_at(&bytes, 0x1000);
        let op = vect_db::FrameOperand { disp: 12, residual: 0, name: "arg_4".into(), extra: 0 };
        let frame = BTreeMap::from([(0x1000, op)]);
        let names = BTreeMap::new();
        let labels = BTreeSet::new();
        let ctx = NameCtx {
            names: &names,
            sections: &[],
            funcs: &[],
            labels: &labels,
            data: None,
            frame: &frame,
        };
        let line = instruction(&d, &bytes, ".text", &ctx);
        let tok = line.operands.iter().find(|t| t.text == "arg_4").expect("the name");
        let tips = NameTips { bits: 32, ..NameTips::default() };
        let mut out = Hint::default();
        let cx = LineContext { index: 0, prev: None, line: &line, next: None, token: Some(tok) };
        assert!(tips.frame_hint(&cx, &mut out));
        let text: Vec<&str> = out.lines.iter().map(|l| l.text.as_str()).collect();
        assert_eq!(text[0], "arg_4");
        assert!(text.iter().any(|t| t.ends_with("mov edi,[ebp+0Ch]")), "{text:?}");
        // Не имя кадра — не эта подсказка; без разрядности — тоже.
        let reg = line.operands.iter().find(|t| t.text == "edi").expect("a register");
        let cx = LineContext { token: Some(reg), ..cx };
        assert!(!tips.frame_hint(&cx, &mut Hint::default()));
        let cx = LineContext { token: Some(tok), ..cx };
        assert!(!NameTips::default().frame_hint(&cx, &mut Hint::default()));
    }
}
