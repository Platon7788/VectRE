//! Токены инструкции с именем кадра вместо смещения: `[ebp+0Ch]` →
//! `[ebp+arg_4]`, `[esp+10h]` → `[esp+18h+var_8]`. Один разбор на листинг
//! GUI (токены) и MCP `disasm` (текст).

use vect_disasm::{Tok, TokKind};

use super::{FrameOperand, nasm_number};

/// Что за фрагмент: токен декодера (класс как у `Tok`) или имя кадра.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FramedKind {
    Tok(TokKind),
    /// Имя переменной кадра (`arg_4`, `var_8`).
    Name,
}

/// Фрагмент текста инструкции после подстановки.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FramedTok {
    pub kind: FramedKind,
    pub text: String,
}

impl FramedTok {
    fn tok(kind: TokKind, text: impl Into<String>) -> Self {
        Self { kind: FramedKind::Tok(kind), text: text.into() }
    }
}

/// Число токена NASM: `0Ch`, `8`.
fn number(text: &str) -> Option<i64> {
    match text.strip_suffix('h') {
        Some(hex) => i64::from_str_radix(hex, 16).ok(),
        None => text.parse().ok(),
    }
}

/// `+N` / `-N` перед именем; ноль не пишется.
fn push_signed(out: &mut Vec<FramedTok>, v: i64) {
    if v == 0 {
        return;
    }
    out.push(FramedTok::tok(TokKind::Operator, if v < 0 { "-" } else { "+" }));
    out.push(FramedTok::tok(TokKind::Number, nasm_number(v.unsigned_abs())));
}

/// Токены `tokens` с именем кадра в операнде памяти; `None` — операнда в
/// скобках нет или его смещение в тексте не то, что знает кадр (тогда
/// показывается как есть).
pub fn frame_named(tokens: &[Tok], op: &FrameOperand) -> Option<Vec<FramedTok>> {
    let is = |i: usize, kind: TokKind, text: &str| {
        tokens.get(i).is_some_and(|t| t.kind == kind && t.text == text)
    };
    let open = (0..tokens.len()).find(|&i| is(i, TokKind::Punct, "["))?;
    let close = (open + 1..tokens.len()).find(|&i| is(i, TokKind::Punct, "]"))?;
    // Смещение — последнее в скобках: `+ число` / `- число`, не масштаб
    // (`eax*4`).
    let (keep_to, disp) = if close >= open + 3
        && tokens[close - 1].kind == TokKind::Number
        && tokens[close - 2].kind == TokKind::Operator
        && matches!(tokens[close - 2].text.as_str(), "+" | "-")
    {
        let v = number(&tokens[close - 1].text)?;
        (close - 2, if tokens[close - 2].text == "-" { -v } else { v })
    } else {
        (close, 0)
    };
    if disp != op.disp {
        return None;
    }
    let mut out: Vec<FramedTok> = tokens[..keep_to]
        .iter()
        .map(|t| FramedTok { kind: FramedKind::Tok(t.kind), text: t.text.clone() })
        .collect();
    push_signed(&mut out, op.residual);
    out.push(FramedTok::tok(TokKind::Operator, "+"));
    out.push(FramedTok { kind: FramedKind::Name, text: op.name.clone() });
    push_signed(&mut out, op.extra);
    out.extend(
        tokens[close..]
            .iter()
            .map(|t| FramedTok { kind: FramedKind::Tok(t.kind), text: t.text.clone() }),
    );
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(kind: TokKind, text: &str) -> Tok {
        Tok { kind, text: text.into() }
    }

    fn text(v: &[FramedTok]) -> String {
        v.iter().map(|t| t.text.as_str()).collect()
    }

    fn op(disp: i64, residual: i64, name: &str, extra: i64) -> FrameOperand {
        FrameOperand { disp, residual, name: name.into(), extra }
    }

    /// `mov edi,[ebp+0Ch]` → `mov edi,[ebp+arg_4]`.
    #[test]
    fn an_ebp_displacement_becomes_the_name() {
        let toks = [
            t(TokKind::Mnemonic, "mov"),
            t(TokKind::Text, " "),
            t(TokKind::Register, "edi"),
            t(TokKind::Punct, ","),
            t(TokKind::Punct, "["),
            t(TokKind::Register, "ebp"),
            t(TokKind::Operator, "+"),
            t(TokKind::Number, "0Ch"),
            t(TokKind::Punct, "]"),
        ];
        let got = frame_named(&toks, &op(12, 0, "arg_4", 0)).expect("named");
        assert_eq!(text(&got), "mov edi,[ebp+arg_4]");
        assert_eq!(got.iter().filter(|t| t.kind == FramedKind::Name).count(), 1);
        // Смещение в тексте не то — как есть.
        assert_eq!(frame_named(&toks, &op(8, 0, "arg_0", 0)), None);
    }

    /// `lea ecx,[esp+eax*4+10h]` → `[esp+eax*4+18h+var_8]`; `[esp]` без
    /// смещения; отрицательный остаток и смещение внутри переменной.
    #[test]
    fn esp_operands_keep_the_index_and_add_the_residual() {
        let toks = [
            t(TokKind::Mnemonic, "lea"),
            t(TokKind::Text, " "),
            t(TokKind::Register, "ecx"),
            t(TokKind::Punct, ","),
            t(TokKind::Punct, "["),
            t(TokKind::Register, "esp"),
            t(TokKind::Operator, "+"),
            t(TokKind::Register, "eax"),
            t(TokKind::Operator, "*"),
            t(TokKind::Number, "4"),
            t(TokKind::Operator, "+"),
            t(TokKind::Number, "10h"),
            t(TokKind::Punct, "]"),
        ];
        let got = frame_named(&toks, &op(0x10, 0x18, "var_8", 0)).expect("named");
        assert_eq!(text(&got), "lea ecx,[esp+eax*4+18h+var_8]");

        let bare = [
            t(TokKind::Mnemonic, "mov"),
            t(TokKind::Text, " "),
            t(TokKind::Register, "eax"),
            t(TokKind::Punct, ","),
            t(TokKind::Punct, "["),
            t(TokKind::Register, "esp"),
            t(TokKind::Punct, "]"),
        ];
        let got = frame_named(&bare, &op(0, 0xC, "arg_0", 0)).expect("named");
        assert_eq!(text(&got), "mov eax,[esp+0Ch+arg_0]");
        let got = frame_named(&bare, &op(0, -0x10, "var_28", 8)).expect("named");
        assert_eq!(text(&got), "mov eax,[esp-10h+var_28+8]");
        // Масштаб без смещения — не смещение.
        let scaled = [
            t(TokKind::Punct, "["),
            t(TokKind::Register, "esp"),
            t(TokKind::Operator, "+"),
            t(TokKind::Register, "eax"),
            t(TokKind::Operator, "*"),
            t(TokKind::Number, "4"),
            t(TokKind::Punct, "]"),
        ];
        let got = frame_named(&scaled, &op(0, 4, "var_4", 0)).expect("named");
        assert_eq!(text(&got), "[esp+eax*4+4+var_4]");
    }

    #[test]
    fn a_negative_displacement_and_no_memory_operand() {
        let toks = [
            t(TokKind::Punct, "["),
            t(TokKind::Register, "rbp"),
            t(TokKind::Operator, "-"),
            t(TokKind::Number, "10h"),
            t(TokKind::Punct, "]"),
        ];
        let got = frame_named(&toks, &op(-0x10, 0, "var_8", 0)).expect("named");
        assert_eq!(text(&got), "[rbp+var_8]");
        assert_eq!(frame_named(&[t(TokKind::Register, "eax")], &op(0, 0, "var_4", 0)), None);
    }
}
