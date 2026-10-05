//! Строка инструкции: мнемоника и операнды по токенам декодера, имена и подсказки ссылок.

use egui_listing::{Line, LineBuilder, LineKind, SymbolId, Token, TokenClass};
use vect_db::FramedKind;
use vect_disasm::{Decoded, Tok, TokKind};

use super::NameCtx;
use super::data::target_token;

/// Строка инструкции: префикс, мнемоника и операнды по токенам декодера.
pub(crate) fn instruction(d: &Decoded, bytes: &[u8], segment: &str, ctx: &NameCtx<'_>) -> Line {
    let mut line = Line::default();
    let mut b = LineBuilder::new(&mut line);
    b.kind(LineKind::Instruction).address(d.addr).segment(segment).bytes(bytes);
    // Префиксы `rep`/`lock`/`bnd` перед мнемоникой — отдельным слотом
    // `prefix`: `mnemonic_str()` возвращает чистое `movsb`, а не
    // `"rep movsb"`. Без мнемоники (`(bad)`) префикса тоже нет — первый
    // токен идёт как мнемоника.
    let mn_pos = d.tokens.iter().position(|t| t.kind == TokKind::Mnemonic);
    let mn_end = mn_pos.map_or(d.tokens.len().min(1), |i| i + 1);
    if let Some(mn_at) = mn_pos {
        let mut prefix = String::new();
        for t in &d.tokens[..mn_at] {
            if t.kind == TokKind::Prefix {
                if !prefix.is_empty() {
                    prefix.push(' ');
                }
                prefix.push_str(&t.text);
            }
        }
        if !prefix.is_empty() {
            b.prefix(&prefix);
        }
        b.mnemonic(&d.tokens[mn_at].text);
    } else if let Some(first) = d.tokens.first() {
        b.mnemonic(&first.text);
    }
    let mut rest = &d.tokens[mn_end..];
    if let Some(first) = rest.first()
        && first.kind == TokKind::Text
        && first.text.trim().is_empty()
    {
        rest = &rest[1..];
    }
    // LST-2: операнд стека с именем кадра (`[ebp+arg_4]`); смещение в
    // тексте не то, что знает кадр, — как есть.
    let framed = ctx.frame.get(&d.addr).and_then(|op| vect_db::frame_named(rest, op));
    match framed {
        Some(pieces) => {
            for p in pieces {
                match p.kind {
                    FramedKind::Tok(kind) => {
                        operand(&mut b, &Tok { kind, text: p.text }, d, ctx);
                    }
                    FramedKind::Name => {
                        b.token(Token::new(&p.text, TokenClass::Symbol));
                    }
                }
            }
        }
        None => {
            for t in rest {
                operand(&mut b, t, d, ctx);
            }
        }
    }
    if let Some(hint) = ctx.data.and_then(|data| reference_hint(d, data)) {
        b.comment(&hint);
    }
    drop(b);
    line
}

/// Подсказка к инструкции по адресу, который она берёт или читает:
/// текст строки, класс RTTI. Цель перехода/вызова подсказки не даёт —
/// её имя уже в операнде.
fn reference_hint(d: &Decoded, data: &crate::data_items::DataIndex<'_>) -> Option<String> {
    [d.value_ref, d.mem_ref]
        .into_iter()
        .flatten()
        .filter(|&r| d.target != Some(r))
        .find_map(|r| data.hint_of(r))
}

fn operand(b: &mut LineBuilder<'_>, t: &Tok, d: &Decoded, ctx: &NameCtx<'_>) {
    match t.kind {
        TokKind::Register => {
            b.register(&t.text);
        }
        TokKind::Number => match parse_number(&t.text) {
            Some(v)
                if (wide_hex(&t.text) || decoded_address(d, v))
                    && (ctx.names.contains_key(&v) || ctx.in_sections(v)) =>
            {
                address(b, &t.text, v, ctx)
            }
            // LST-4: смещение от регистра — адрес, только если лежит в секции
            // (начало таблицы, `[eax+404068h]`) и не в коде; `[rsp+28h]` —
            // смещение кадра, и имя, совпавшее с числом, ему не даётся.
            Some(v)
                if d.based_disp == Some(v)
                    && ctx.in_sections(v)
                    && !ctx.data.is_some_and(|data| data.is_code(v)) =>
            {
                address(b, &t.text, v, ctx)
            }
            Some(v) if d.target == Some(v) => address(b, &t.text, v, ctx),
            _ => {
                b.immediate(&t.text);
            }
        },
        TokKind::LabelAddress | TokKind::FunctionAddress => match parse_number(&t.text) {
            Some(v) => address(b, &t.text, v, ctx),
            None => {
                b.plain(&t.text);
            }
        },
        TokKind::Keyword | TokKind::Directive | TokKind::Prefix => {
            b.keyword(&t.text);
        }
        TokKind::Operator | TokKind::Punct => {
            b.punct(&t.text);
        }
        TokKind::Mnemonic | TokKind::Data | TokKind::Text => {
            b.plain(&t.text);
        }
    }
}

/// Адресный операнд: имя функции, `sub_XXXX` для функции без пользовательского
/// имени, метка блока (если её строку сборщик пометил в labels-set), иначе
/// голый адрес.
fn address(b: &mut LineBuilder<'_>, text: &str, v: u64, ctx: &NameCtx<'_>) {
    if let Some(name) = ctx.names.get(&v) {
        b.symbol_ref(name, SymbolId(v), Some(v));
    } else if ctx.funcs.binary_search(&v).is_ok() {
        // Функция без имени: `sub_XXXX` через symbol_ref, а не `loc_XXXX`
        // через label_ref. См. поле `NameCtx::funcs`.
        b.symbol_ref(&format!("sub_{v:X}"), SymbolId(v), Some(v));
    } else if ctx.labels.contains(&v) {
        // BlockLabel по этому адресу сборщик уже запланировал — можно
        // ссылаться. См. поле `NameCtx::labels`: без этой проверки
        // fallback-путь эмитил `label_ref` без парной BlockLabel-строки.
        b.label_ref(&format!("loc_{v:X}"), SymbolId(v), v);
    } else if let Some(target) = ctx.data.and_then(|data| data.data_name(v)) {
        target_token(b, &target, v);
    } else {
        b.address_ref(text, v);
    }
}

/// Число NASM: `28h` / `0000000140001000h` — hex, `8` — десятичное.
fn parse_number(text: &str) -> Option<u64> {
    match text.strip_suffix('h') {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => text.parse().ok(),
    }
}

/// Число — тот адрес, который декодер знает за инструкцией: абсолютный
/// операнд памяти (`mov eax,[404068h]`, `[ecx*4+4030F8h]`) или значение
/// ширины адреса (`push 401480h`, `lea eax,[404068h]`). LST-3: у образа с
/// базой `0x400000` адреса — шесть цифр, и правило ширины их не видело
/// (сверка с IDA на корпусе: 150 операндов из 196 — числом).
fn decoded_address(d: &Decoded, v: u64) -> bool {
    d.mem_ref == Some(v) || d.value_ref == Some(v)
}

/// Hex-число, похожее на адрес: ≥ 8 цифр с суффиксом `h` — правило старого
/// `name_targets`, чтобы `[rsp+50h]` именем не становился.
fn wide_hex(text: &str) -> bool {
    text.strip_suffix('h').is_some_and(|h| h.len() >= 8 && h.bytes().all(|c| c.is_ascii_hexdigit()))
}
