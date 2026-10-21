//! Признаки начала функции по байтам: граница перед адресом
//! ([`starts_like_a_function`]) и пролог ([`starts_with_prologue`]). Общие
//! для прохода по указателям в данных (`discovery`) и поиска начал в коде
//! без единой затравки ([`seedless_starts`]).

use crate::CodeSource;
use crate::discovery::Bounds;

/// «Адрес выглядит как начало функции»: он числится в `bounds` (границы
/// `.pdata`), либо предыдущего байта нет (начало диапазона), либо этот
/// байт — типичный «хвост» кода перед функцией: `int3` (0xCC), `ret`
/// (0xC3), `nop` (0x90) или второй байт `ud2` (0x0B). Пропуск отсеивает
/// середины функций, на которые случайно указывают биты данных.
pub(crate) fn starts_like_a_function(code: &dyn CodeSource, addr: u64, bounds: &Bounds) -> bool {
    if bounds.end_of(addr).is_some() {
        return true;
    }
    let Some(prev) = addr.checked_sub(1) else {
        return true;
    };
    match code.bytes_at(prev, 1) {
        None => true,
        Some(b) => matches!(b[0], 0xCC | 0xC3 | 0x90 | 0x0B),
    }
}

/// Первые байты кандидата похожи на пролог функции. Дополнительный фильтр
/// прохода C2 по указателям в данных: `starts_like_a_function` пропустит
/// середину функции, у которой перед ней в коде оказался `ret`/`int3`;
/// прологовый набор (`push`, `sub rsp,imm`, thunk `jmp`, hot-patch
/// `mov edi,edi`) отсеивает такие середины без специального `.pdata`.
pub(crate) fn starts_with_prologue(code: &dyn CodeSource, addr: u64, bits: u32) -> bool {
    // Хватает 4 байт для любого признака ниже; ближе к концу секции
    // берём столько, сколько удаётся, но минимум 2 (пролог короче не бывает).
    let Some(bytes) = (2..=4).rev().find_map(|n| code.bytes_at(addr, n)) else {
        return false;
    };
    let b0 = bytes[0];
    // `jmp rel32`, `jmp rel8`, `jmp [imm]` — thunks (impruntime, IAT).
    if b0 == 0xE9 || b0 == 0xEB {
        return true;
    }
    if b0 == 0xFF && bytes.len() >= 2 && matches!(bytes[1], 0x25 | 0x15) {
        return true;
    }
    // `nop` (F3 90 endbr / 90 padding), `int3` — редко пролог, но
    // MS hot-patchable функции иногда начинаются с `90` (endbr64 = `F3 0F 1E FA`).
    if b0 == 0xF3 && bytes.len() >= 4 && bytes[..4] == [0xF3, 0x0F, 0x1E, 0xFA] {
        return true; // endbr64
    }
    match bits {
        64 => {
            // REX.W префикс + `sub rsp, imm` / `push rbp` / `mov [rsp+…], reg` /
            // REX-префикс + `push r8..r15` (`41 5x`).
            if b0 == 0x55 {
                return true; // push rbp
            }
            if (0x40..=0x4F).contains(&b0) && bytes.len() >= 2 {
                // REX-префикс, следующая инструкция — push/sub rsp/mov.
                let b1 = bytes[1];
                return matches!(b1, 0x50..=0x57) // push reg
                    || (b1 == 0x83 && bytes.len() >= 3 && bytes[2] == 0xEC) // sub rsp, imm8
                    || (b1 == 0x81 && bytes.len() >= 3 && bytes[2] == 0xEC) // sub rsp, imm32
                    || (b1 == 0x89 || b1 == 0x8B); // mov [rsp+…], reg / mov reg, [rsp+…]
            }
            // `mov edi, edi` hot-patch (`8B FF`) — WinAPI на x64 тоже.
            b0 == 0x8B && bytes.len() >= 2 && bytes[1] == 0xFF
        }
        _ => {
            // x86: push reg (50..57), sub esp,imm (83 EC / 81 EC), mov edi,edi (8B FF),
            // xor ebp,ebp (33 ED / 31 ED) — стартовые wrappers.
            matches!(b0, 0x50..=0x57)
                || (b0 == 0x83 && bytes.len() >= 2 && bytes[1] == 0xEC)
                || (b0 == 0x81 && bytes.len() >= 2 && bytes[1] == 0xEC)
                || (b0 == 0x8B && bytes.len() >= 2 && bytes[1] == 0xFF)
                || (b0 == 0x33 && bytes.len() >= 2 && bytes[1] == 0xED)
                || (b0 == 0x31 && bytes.len() >= 2 && bytes[1] == 0xED)
        }
    }
}

/// Кандидаты в начала функций в `[start, end)` — коде, куда не ведёт ни одна
/// затравка (у образа, чей вход затёр протектор, нет `.pdata` и экспортов):
/// граница перед адресом (или начало секции) и пролог, как у слота
/// указателя без ссылок
/// (`starts_like_a_function`, `starts_with_prologue`). Кандидат — ещё не
/// функция: обнаружение пропускает каждый через `looks_like_code` и
/// `sane_function`, как семя-эвристику.
#[must_use]
pub fn seedless_starts(code: &dyn CodeSource, bits: u32, start: u64, end: u64) -> Vec<u64> {
    let none = Bounds::new(&[]);
    (start..end)
        .filter(|&a| a == start || starts_like_a_function(code, a, &none))
        .filter(|&a| starts_with_prologue(code, a, bits))
        .collect()
}

/// Кандидаты `hole_prologue` (F24): начала функций, до которых не дошёл ни
/// один путь (не вызываются из найденного кода), в `[start, end)` секции,
/// где затравки есть. Признак строже, чем у [`seedless_starts`], потому что
/// прочёсывается и обычный код: перед адресом не меньше двух байт
/// заполнителя одного вида (`CC` или `90`), адрес выровнен по 16 (x86 с
/// hot-patch прологом — по 4: MSVC /O1 не выравнивает) и пролог из узкого
/// набора — x86 `8B FF 55 8B EC`, `55 8B EC`; x64 `48 89 5C 24`, `40 53`,
/// `48 83 EC`. Кандидат — семя с проверкой кода, как прочие эвристики.
/// Байты читаются кусками: прочёсывается весь исполняемый код образа.
#[must_use]
pub fn hole_starts(code: &dyn CodeSource, bits: u32, start: u64, end: u64) -> Vec<u64> {
    const CHUNK: u64 = 1 << 16;
    let mut out = Vec::new();
    let mut at = start;
    while at < end {
        let len = (end - at).min(CHUNK);
        // Окно с запасом: 2 байта до и 5 после каждого адреса куска.
        let lo = at.saturating_sub(2).max(start);
        let hi = (at + len + 5).min(end);
        let Ok(n) = usize::try_from(hi - lo) else { break };
        if let Some(bytes) = code.bytes_at(lo, n) {
            let first = at.next_multiple_of(4);
            let mut a = first;
            while a < at + len {
                let i = usize::try_from(a - lo).unwrap_or(usize::MAX);
                if i >= 2 && is_hole_start(&bytes, i, a, bits) {
                    out.push(a);
                }
                a += 4;
            }
        }
        at += len;
    }
    out
}

fn is_hole_start(bytes: &[u8], i: usize, addr: u64, bits: u32) -> bool {
    let pad = bytes[i - 1];
    if !matches!(pad, 0xCC | 0x90) || bytes[i - 2] != pad {
        return false;
    }
    let tail = &bytes[i..];
    let aligned16 = addr.is_multiple_of(16);
    match bits {
        64 => {
            aligned16
                && (tail.starts_with(&[0x48, 0x89, 0x5C, 0x24])
                    || tail.starts_with(&[0x40, 0x53])
                    || tail.starts_with(&[0x48, 0x83, 0xEC]))
        }
        _ => {
            let hot = tail.starts_with(&[0x8B, 0xFF, 0x55, 0x8B, 0xEC]);
            (hot && addr.is_multiple_of(4)) || (aligned16 && tail.starts_with(&[0x55, 0x8B, 0xEC]))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use vect_disasm::Disassembler;

    use super::*;
    use crate::{FunctionChunks, SANE_INSNS_MAX, discover_functions_checked};

    const CODE: u64 = 0x40_1000;

    /// Один исполняемый кусок по `CODE`.
    struct Text(Vec<u8>);

    impl CodeSource for Text {
        fn bytes_at(&self, addr: u64, len: usize) -> Option<Cow<'_, [u8]>> {
            let off = usize::try_from(addr.checked_sub(CODE)?).ok()?;
            self.0.get(off..off.checked_add(len)?).map(Cow::Borrowed)
        }

        fn is_executable(&self, addr: u64) -> bool {
            (CODE..CODE + self.0.len() as u64).contains(&addr)
        }
    }

    // f: push ebp; mov ebp,esp; mov eax,[ebp+8]; pop ebp; ret
    const F: [u8; 8] = [0x55, 0x8B, 0xEC, 0x8B, 0x45, 0x08, 0x5D, 0xC3];

    #[test]
    fn starts_are_found_after_padding_and_a_ret_but_not_inside_a_body() {
        let mut code = F.to_vec(); // CODE: начало секции
        code.extend([0xCC, 0xCC]);
        let g = CODE + code.len() as u64; // за int3
        code.extend(F);
        let h = CODE + code.len() as u64; // сразу за ret
        code.extend(F);
        // `8B 55 08` (mov edx,[ebp+8]): 0x55 внутри — за 0x8B, не граница.
        code.extend([0x90, 0x8B, 0x55, 0x08, 0xC3]);
        let text = Text(code);
        let end = CODE + text.0.len() as u64;
        assert_eq!(seedless_starts(&text, 32, CODE, end), vec![CODE, g, h]);
    }

    #[test]
    fn a_candidate_is_a_function_only_if_its_code_checks_out() {
        let mut code = F.to_vec();
        code.extend([0xCC]);
        // junk: push ebp; mov ebp,esp; aaa; ret — `aaa` компилятор не выпускает.
        let junk = CODE + code.len() as u64;
        code.extend([0x55, 0x8B, 0xEC, 0x37, 0xC3]);
        let text = Text(code);
        let dis = Disassembler::new(32).expect("valid bitness");
        let cands = seedless_starts(&text, 32, CODE, CODE + text.0.len() as u64);
        assert_eq!(cands, vec![CODE, junk]);
        assert_eq!(
            discover_functions_checked(
                &text,
                &dis,
                &cands,
                &cands,
                &[],
                &FunctionChunks::default()
            ),
            vec![CODE]
        );
    }

    #[test]
    fn a_candidate_whose_descent_runs_past_the_budget_is_refused_and_a_trusted_seed_is_not() {
        // push ebp; nop × (бюджет + 1000); ret — кандидат по прологу.
        let mut code = vec![0x55];
        code.resize(SANE_INSNS_MAX + 1001, 0x90);
        code.push(0xC3);
        let text = Text(code);
        let dis = Disassembler::new(32).expect("valid bitness");
        assert!(
            discover_functions_checked(
                &text,
                &dis,
                &[CODE],
                &[CODE],
                &[],
                &FunctionChunks::default()
            )
            .is_empty()
        );
        assert_eq!(
            discover_functions_checked(&text, &dis, &[CODE], &[], &[], &FunctionChunks::default()),
            vec![CODE]
        );
    }

    /// `f` по `CODE`, `int3` до `at`, затем `body`.
    fn at_offset(code: &mut Vec<u8>, at: usize, pad: u8, body: &[u8]) -> u64 {
        code.resize(at, pad);
        code.extend_from_slice(body);
        CODE + at as u64
    }

    // mov edi,edi; push ebp; mov ebp,esp; pop ebp; ret
    const HOT: [u8; 7] = [0x8B, 0xFF, 0x55, 0x8B, 0xEC, 0x5D, 0xC3];

    #[test]
    fn hole_starts_take_only_padded_aligned_strict_prologues() {
        let mut code = F.to_vec();
        let hot4 = at_offset(&mut code, 0x14, 0xCC, &HOT); // по 4, hot-patch
        let plain16 = at_offset(&mut code, 0x30, 0xCC, &F); // по 16, 55 8B EC
        let plain4 = at_offset(&mut code, 0x44, 0xCC, &F); // по 4, не hot-patch
        let nops = at_offset(&mut code, 0x60, 0x90, &F); // заполнитель nop
        // Один `int3` после `ret` — мало: `C3 CC` по 0x80.
        let one = at_offset(&mut code, 0x7F, 0xC3, &[0xCC]) + 1;
        code.extend(F);
        let text = Text(code);
        let end = CODE + text.0.len() as u64;
        let got = hole_starts(&text, 32, CODE, end);
        assert_eq!(got, vec![hot4, plain16, nops]);
        assert!(!got.contains(&plain4) && !got.contains(&one));
        // x64: `48 83 EC` по 16 за `CC CC`; `55` (push rbp) — не из узкого набора.
        let mut code = vec![0xC3];
        let sub = at_offset(
            &mut code,
            0x10,
            0xCC,
            &[0x48, 0x83, 0xEC, 0x28, 0x48, 0x83, 0xC4, 0x28, 0xC3],
        );
        let _push = at_offset(&mut code, 0x20, 0xCC, &[0x55, 0xC3]);
        let text = Text(code);
        assert_eq!(hole_starts(&text, 64, CODE, CODE + text.0.len() as u64), vec![sub]);
    }

    #[test]
    fn a_late_seed_counts_only_when_the_walk_did_not_reach_it() {
        // CODE: f, который зовёт g; h никто не зовёт.
        // f: push ebp; mov ebp,esp; call g; pop ebp; ret
        let mut code = vec![0x55, 0x8B, 0xEC, 0xE8, 0, 0, 0, 0, 0x5D, 0xC3];
        let g = at_offset(&mut code, 0x10, 0xCC, &HOT);
        let rel = i32::try_from(g - (CODE + 8)).unwrap();
        code[4..8].copy_from_slice(&rel.to_le_bytes());
        let h = at_offset(&mut code, 0x20, 0xCC, &HOT);
        let text = Text(code);
        let dis = Disassembler::new(32).expect("valid bitness");
        let late = hole_starts(&text, 32, CODE, CODE + text.0.len() as u64);
        assert_eq!(late, vec![g, h]);
        let (all, only_late) = crate::discover_functions_late(
            &text,
            &dis,
            &[CODE],
            &[],
            &late,
            &[],
            &FunctionChunks::default(),
        )
        .unwrap();
        assert_eq!(all, vec![CODE, g, h]);
        assert_eq!(only_late, vec![h], "g is reached by the call, not by its prologue");
    }
}
