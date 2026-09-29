//! Отпечаток функции (FID-1): хеш её тела, из которого вынуто всё, что
//! зависит от адреса загрузки и раскладки образа. Две функции с одним
//! отпечатком — одни и те же байты с точностью до того, где лежат они сами,
//! их данные и вызываемые, — в другом образе или в другой версии модуля.
//!
//! **Мелкий** отпечаток ([`shallow_fingerprint`]) — только тело: блоки CFG
//! по возрастанию адреса, в каждой инструкции байты полей, зависящих от
//! раскладки, заменены нулями, а их смысл дописан знаком:
//!
//! - переход или вызов внутрь функции — номер блока цели (и смещение в нём,
//!   если цель не начало блока);
//! - переход или вызов наружу — знак «внешняя цель» (сама цель — в
//!   [`Shallow::callees`]);
//! - `[rip + disp]` и абсолютный адрес образа (место base relocation;
//!   образ без релокаций — число внутри образа, [`FingerprintEnv::is_address`]):
//!   ячейка IAT — имя импорта, адрес внутри функции — номер блока, иное —
//!   знак «адрес»;
//! - смещение `[reg + idx*4 + disp]`, равное RVA внутри образа, — таблица
//!   переходов MSVC x64 от `__ImageBase`: знак «RVA».
//!
//! Прочие смещения от регистра и непосредственные операнды остаются: это
//! поля структур и константы программы, а не раскладка.
//!
//! **Глубокий** отпечаток ([`deep_fingerprints`]) — тело плюс глубокие
//! отпечатки прямых вызываемых, снизу вверх по компонентам сильной связности
//! графа вызовов: равенство глубоких — «сводка вызываемых та же», то есть
//! сводку функции (стадия CS) можно взять готовой.

use sha2::{Digest, Sha256};
use vect_disasm::{Disassembler, FieldKind, Flow};
use vect_ir::{Cfg, ImageHashMap, ImageHashSet};

use crate::CodeSource;

/// SHA-256 нормализованного тела.
pub type Hash = [u8; 32];

/// Что отпечатку нужно знать об образе, кроме байтов.
pub trait FingerprintEnv {
    /// Лежит ли в `len` байтах по адресу `at` абсолютный адрес образа со
    /// значением `value` (место base relocation, если они у образа есть).
    fn is_address(&self, at: u64, len: u8, value: u64) -> bool;
    /// Имя импорта, чья ячейка IAT — по адресу `slot`.
    fn import_name(&self, slot: u64) -> Option<&str>;
    /// RVA внутри образа — смещение таблицы от базы образа.
    fn is_image_rva(&self, value: u64) -> bool;
}

/// Мелкий отпечаток функции.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shallow {
    pub hash: Hash,
    /// Байтов в блоках (сумма длин инструкций).
    pub bytes: u32,
    pub insns: u32,
    /// Цели прямых вызовов и переходов наружу — по возрастанию, без повторов.
    pub callees: Vec<u64>,
}

/// Знаки нормализованного потока: каждый — отдельным байтом перед своими
/// данными, чтобы поток нельзя было прочитать двумя способами.
mod tag {
    pub const BLOCK: u8 = 0xB0;
    pub const INSN: u8 = 0x01;
    pub const INVALID: u8 = 0x02;
    pub const LOCAL: u8 = 0x10;
    pub const EXTERNAL: u8 = 0x11;
    pub const IMPORT: u8 = 0x12;
    pub const ADDRESS: u8 = 0x13;
    pub const RVA: u8 = 0x14;
    pub const DEEP: u8 = 0xD0;
    pub const MEMBER: u8 = 0xD1;
    pub const CALLEE: u8 = 0xD2;
    pub const UNKNOWN: u8 = 0xD3;
}

/// Мелкий отпечаток функции с графом `cfg` (см. модуль). Пустой граф — хеш
/// пустого потока и ноль инструкций.
pub fn shallow_fingerprint(
    code: &dyn CodeSource,
    dis: &Disassembler,
    cfg: &Cfg,
    env: &dyn FingerprintEnv,
) -> Shallow {
    let mut blocks: Vec<(u64, u64)> = cfg.blocks().map(|(_, b)| (b.start, b.end)).collect();
    blocks.sort_unstable();
    // Номер блока — его место по адресу; для цели из середины блока — и
    // смещение в нём.
    let local = |addr: u64| -> Option<(u32, u64)> {
        let i = blocks.partition_point(|&(s, _)| s <= addr).checked_sub(1)?;
        let (start, end) = blocks[i];
        (addr < end).then(|| (i as u32, addr - start))
    };
    let mut h = Sha256::new();
    let mut callees = Vec::new();
    let (mut bytes, mut insns) = (0u32, 0u32);
    let window = dis.max_insn_len();
    // Буферы инструкции — одни на функцию: горячий путь без выделений.
    let (mut body, mut notes): (Vec<u8>, Vec<u8>) = (Vec::with_capacity(16), Vec::new());
    for &(start, end) in &blocks {
        h.update([tag::BLOCK]);
        let mut at = start;
        while at < end {
            let avail = usize::try_from(end - at).unwrap_or(usize::MAX).min(window);
            let Some(raw) = code.bytes_at(at, avail) else { break };
            let insn = dis.decode_insn(&raw, at);
            let len = usize::from(insn.len).min(raw.len());
            bytes += len as u32;
            insns += 1;
            if insn.flow == Flow::Invalid {
                h.update([tag::INVALID]);
                h.update(&raw[..len]);
                at += len as u64;
                continue;
            }
            let fields = dis.fields(&raw, at);
            body.clear();
            body.extend_from_slice(&raw[..len]);
            notes.clear();
            for f in fields.iter() {
                let (from, to) = (usize::from(f.offset), usize::from(f.offset + f.size));
                let field_at = at + u64::from(f.offset);
                let masked = match f.kind {
                    FieldKind::Branch => {
                        match local(f.value) {
                            Some(place) => note_local(&mut notes, place),
                            None => {
                                notes.push(tag::EXTERNAL);
                                callees.push(f.value);
                            }
                        }
                        true
                    }
                    FieldKind::RipDisp => {
                        note_address(&mut notes, f.value, env, &local);
                        true
                    }
                    FieldKind::AbsDisp | FieldKind::Imm | FieldKind::RegDisp { .. }
                        if env.is_address(field_at, f.size, f.value) =>
                    {
                        note_address(&mut notes, f.value, env, &local);
                        true
                    }
                    FieldKind::RegDisp { indexed: true }
                        if dis.bits() == 64 && f.size == 4 && env.is_image_rva(f.value) =>
                    {
                        notes.push(tag::RVA);
                        true
                    }
                    _ => false,
                };
                if masked && to <= body.len() {
                    body[from..to].fill(0);
                }
            }
            h.update([tag::INSN, len as u8]);
            h.update(&body);
            h.update((notes.len() as u32).to_le_bytes());
            h.update(&notes);
            at += len as u64;
        }
    }
    callees.sort_unstable();
    callees.dedup();
    Shallow { hash: h.finalize().into(), bytes, insns, callees }
}

fn note_local(notes: &mut Vec<u8>, (block, offset): (u32, u64)) {
    notes.push(tag::LOCAL);
    notes.extend_from_slice(&block.to_le_bytes());
    notes.extend_from_slice(&offset.to_le_bytes());
}

fn note_address(
    notes: &mut Vec<u8>,
    value: u64,
    env: &dyn FingerprintEnv,
    local: &dyn Fn(u64) -> Option<(u32, u64)>,
) {
    if let Some(name) = env.import_name(value) {
        notes.push(tag::IMPORT);
        notes.extend_from_slice(&(name.len() as u32).to_le_bytes());
        notes.extend_from_slice(name.as_bytes());
    } else if let Some(place) = local(value) {
        note_local(notes, place);
    } else {
        notes.push(tag::ADDRESS);
    }
}

/// Глубокие отпечатки: для каждой функции `shallow` (вход → мелкий хеш и
/// вызываемые) — хеш её мелкого, мелких всех членов её компоненты сильной
/// связности графа вызовов (рекурсия: сводка члена зависит от всех) и
/// глубоких всех вызываемых вне компоненты (множество, по возрастанию
/// хеша). Вызываемый, которого в `shallow` нет (вызов в середину функции,
/// в не найденный код), — знак «неизвестный»: такой отпечаток равен только
/// такому же. Второй элемент — размер компоненты функции.
pub fn deep_fingerprints(
    shallow: &ImageHashMap<u64, (Hash, Vec<u64>)>,
) -> ImageHashMap<u64, (Hash, u32)> {
    let mut out = ImageHashMap::default();
    for scc in sccs_callees_first(shallow) {
        let members: ImageHashSet<u64> = scc.iter().copied().collect();
        let mut bodies: Vec<Hash> = scc.iter().map(|f| shallow[f].0).collect();
        bodies.sort_unstable();
        let mut outside: Vec<Hash> = Vec::new();
        let mut unknown = false;
        for f in &scc {
            for c in &shallow[f].1 {
                if members.contains(c) {
                    continue;
                }
                match out.get(c) {
                    Some(&(hash, _)) => outside.push(hash),
                    None => unknown = true,
                }
            }
        }
        outside.sort_unstable();
        outside.dedup();
        for &f in &scc {
            let mut h = Sha256::new();
            h.update([tag::DEEP]);
            h.update(shallow[&f].0);
            for b in &bodies {
                h.update([tag::MEMBER]);
                h.update(b);
            }
            for c in &outside {
                h.update([tag::CALLEE]);
                h.update(c);
            }
            if unknown {
                h.update([tag::UNKNOWN]);
            }
            out.insert(f, (h.finalize().into(), scc.len() as u32));
        }
    }
    out
}

/// Компоненты сильной связности графа вызовов — вызываемые раньше
/// вызывающих (Тарьян без рекурсии: граф System32 — десятки тысяч узлов).
/// Порядок обхода — по возрастанию адреса: результат детерминирован.
fn sccs_callees_first(graph: &ImageHashMap<u64, (Hash, Vec<u64>)>) -> Vec<Vec<u64>> {
    let mut nodes: Vec<u64> = graph.keys().copied().collect();
    nodes.sort_unstable();
    let mut index: ImageHashMap<u64, (u32, u32)> = ImageHashMap::default(); // (index, lowlink)
    let mut on_stack: ImageHashSet<u64> = ImageHashSet::default();
    let mut stack: Vec<u64> = Vec::new();
    let mut out = Vec::new();
    let mut next = 0u32;
    for &root in &nodes {
        if index.contains_key(&root) {
            continue;
        }
        // Кадр: узел и номер следующего вызываемого.
        let mut frames: Vec<(u64, usize)> = vec![(root, 0)];
        index.insert(root, (next, next));
        next += 1;
        stack.push(root);
        on_stack.insert(root);
        while let Some(&mut (v, ref mut i)) = frames.last_mut() {
            let callees = &graph[&v].1;
            if let Some(&w) = callees.get(*i) {
                *i += 1;
                if !graph.contains_key(&w) {
                    continue;
                }
                match index.get(&w) {
                    None => {
                        index.insert(w, (next, next));
                        next += 1;
                        stack.push(w);
                        on_stack.insert(w);
                        frames.push((w, 0));
                    }
                    Some(&(wi, _)) if on_stack.contains(&w) => {
                        let e = index.get_mut(&v).expect("indexed");
                        e.1 = e.1.min(wi);
                    }
                    Some(_) => {}
                }
                continue;
            }
            frames.pop();
            let (vi, vl) = index[&v];
            if let Some(&(u, _)) = frames.last() {
                let e = index.get_mut(&u).expect("indexed");
                e.1 = e.1.min(vl);
            }
            if vl == vi {
                let mut scc = Vec::new();
                while let Some(w) = stack.pop() {
                    on_stack.remove(&w);
                    scc.push(w);
                    if w == v {
                        break;
                    }
                }
                scc.sort_unstable();
                out.push(scc);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use vect_ir::CfgBuilder;

    /// Код одним куском по адресу `base`, всё исполняемо.
    struct Flat {
        base: u64,
        bytes: Vec<u8>,
    }

    impl CodeSource for Flat {
        fn bytes_at(&self, addr: u64, len: usize) -> Option<std::borrow::Cow<'_, [u8]>> {
            let off = usize::try_from(addr.checked_sub(self.base)?).ok()?;
            let end = (off + len).min(self.bytes.len());
            (off < end).then(|| std::borrow::Cow::Borrowed(&self.bytes[off..end]))
        }
        fn is_executable(&self, _: u64) -> bool {
            true
        }
    }

    /// Образ: релокации в `relocs`, ячейки IAT в `imports`, RVA — до `size`.
    #[derive(Default)]
    struct Env {
        relocs: Vec<u64>,
        imports: Vec<(u64, &'static str)>,
        size: u64,
    }

    impl FingerprintEnv for Env {
        fn is_address(&self, at: u64, len: u8, _: u64) -> bool {
            self.relocs.iter().any(|&r| r >= at && r < at + u64::from(len))
        }
        fn import_name(&self, slot: u64) -> Option<&str> {
            self.imports.iter().find(|(s, _)| *s == slot).map(|(_, n)| *n)
        }
        fn is_image_rva(&self, value: u64) -> bool {
            (0x1000..self.size).contains(&value)
        }
    }

    /// Один блок на весь код.
    fn one_block(base: u64, len: usize) -> Cfg {
        let mut b = CfgBuilder::new(base);
        b.add_block(base, base + len as u64);
        b.build()
    }

    fn fp(bits: u32, base: u64, bytes: &[u8], env: &Env) -> Shallow {
        let dis = Disassembler::new(bits).unwrap();
        let code = Flat { base, bytes: bytes.to_vec() };
        shallow_fingerprint(&code, &dis, &one_block(base, bytes.len()), env)
    }

    /// `call rel32` наружу и `mov rax, [rip+d]`, затем `ret`.
    fn call_and_load(base: u64, callee: u64, global: u64) -> Vec<u8> {
        let mut v = vec![0xE8];
        v.extend_from_slice(&((callee.wrapping_sub(base + 5)) as u32).to_le_bytes());
        v.extend_from_slice(&[0x48, 0x8B, 0x05]);
        v.extend_from_slice(&((global.wrapping_sub(base + 12)) as u32).to_le_bytes());
        v.push(0xC3);
        v
    }

    #[test]
    fn the_same_body_at_another_place_with_other_targets_has_the_same_fingerprint() {
        let env = Env::default();
        let a = fp(
            64,
            0x1_4000_1000,
            &call_and_load(0x1_4000_1000, 0x1_4000_5000, 0x1_4000_9000),
            &env,
        );
        let b = fp(
            64,
            0x1_8002_0000,
            &call_and_load(0x1_8002_0000, 0x1_8000_1234, 0x1_800f_0000),
            &env,
        );
        assert_eq!(a.hash, b.hash);
        assert_eq!((a.bytes, a.insns), (13, 3));
        assert_eq!(a.callees, [0x1_4000_5000]);
        assert_eq!(b.callees, [0x1_8000_1234]);
    }

    #[test]
    fn a_changed_constant_or_register_changes_the_fingerprint() {
        let env = Env::default();
        let base = 0x1000;
        // mov eax, 1; ret  против  mov eax, 2; ret  против  mov ecx, 1; ret
        let one = fp(64, base, &[0xB8, 1, 0, 0, 0, 0xC3], &env);
        let two = fp(64, base, &[0xB8, 2, 0, 0, 0, 0xC3], &env);
        let ecx = fp(64, base, &[0xB9, 1, 0, 0, 0, 0xC3], &env);
        assert_ne!(one.hash, two.hash);
        assert_ne!(one.hash, ecx.hash);
        // Поле структуры — не раскладка: [rcx+8] и [rcx+16] различны.
        let f8 = fp(64, base, &[0x48, 0x8B, 0x41, 0x08, 0xC3], &env);
        let f16 = fp(64, base, &[0x48, 0x8B, 0x41, 0x10, 0xC3], &env);
        assert_ne!(f8.hash, f16.hash);
    }

    #[test]
    fn an_import_slot_is_named_so_calls_to_different_imports_differ() {
        // x86: call dword [slot]; ret — абсолютный адрес ячейки под релокацией.
        let body = |slot: u32| {
            let mut v = vec![0xFF, 0x15];
            v.extend_from_slice(&slot.to_le_bytes());
            v.push(0xC3);
            v
        };
        let at = |base: u64, slot: u64, name: &'static str| Env {
            relocs: vec![base + 2],
            imports: vec![(slot, name)],
            size: 0x10000,
        };
        let a =
            fp(32, 0x40_1000, &body(0x40_3000), &at(0x40_1000, 0x40_3000, "KERNEL32.dll!Sleep"));
        let moved =
            fp(32, 0x50_1000, &body(0x50_4000), &at(0x50_1000, 0x50_4000, "KERNEL32.dll!Sleep"));
        let other = fp(
            32,
            0x40_1000,
            &body(0x40_3000),
            &at(0x40_1000, 0x40_3000, "KERNEL32.dll!ExitProcess"),
        );
        assert_eq!(a.hash, moved.hash, "the same import at another slot");
        assert_ne!(a.hash, other.hash, "another import");
        // Без релокации число — константа программы, не адрес.
        let unrelocated = fp(32, 0x40_1000, &body(0x40_3000), &Env::default());
        let unrelocated2 = fp(32, 0x40_1000, &body(0x40_3004), &Env::default());
        assert_ne!(unrelocated.hash, unrelocated2.hash);
    }

    #[test]
    fn an_absolute_immediate_under_a_relocation_is_masked() {
        // push imm32 (68 xx xx xx xx); ret
        let body = |v: u32| {
            let mut b = vec![0x68];
            b.extend_from_slice(&v.to_le_bytes());
            b.push(0xC3);
            b
        };
        let env = |base: u64| Env { relocs: vec![base + 1], ..Env::default() };
        let a = fp(32, 0x40_1000, &body(0x40_5000), &env(0x40_1000));
        let b = fp(32, 0x60_1000, &body(0x60_7000), &env(0x60_1000));
        assert_eq!(a.hash, b.hash);
    }

    #[test]
    fn a_switch_table_rva_is_masked_on_x64() {
        // mov ecx, [rdx+rax*4+rva]; ret
        let body = |rva: u32| {
            let mut b = vec![0x8B, 0x8C, 0x82];
            b.extend_from_slice(&rva.to_le_bytes());
            b.push(0xC3);
            b
        };
        let env = Env { size: 0x10_0000, ..Env::default() };
        assert_eq!(
            fp(64, 0x1000, &body(0x2_0000), &env).hash,
            fp(64, 0x1000, &body(0x3_0000), &env).hash
        );
        // Вне образа — это смещение поля, не таблица.
        assert_ne!(
            fp(64, 0x1000, &body(0x20_0000), &env).hash,
            fp(64, 0x1000, &body(0x30_0000), &env).hash
        );
    }

    #[test]
    fn local_branches_become_block_numbers() {
        // Блок 0: jz +1 (74 01); блок 1: nop (90); блок 2: ret (c3).
        let bytes = [0x74, 0x01, 0x90, 0xC3];
        let build = |base: u64| {
            let mut b = CfgBuilder::new(base);
            let b0 = b.add_block(base, base + 2);
            let b1 = b.add_block(base + 2, base + 3);
            let b2 = b.add_block(base + 3, base + 4);
            b.add_edge(b0, b2);
            b.add_edge(b0, b1);
            b.add_edge(b1, b2);
            b.build()
        };
        let dis = Disassembler::new(64).unwrap();
        let env = Env::default();
        let at = |base: u64| {
            shallow_fingerprint(&Flat { base, bytes: bytes.to_vec() }, &dis, &build(base), &env)
        };
        let (a, b) = (at(0x1000), at(0x7_0000));
        assert_eq!(a.hash, b.hash);
        assert!(a.callees.is_empty(), "a local branch is not a callee");
        // Та же функция одним блоком — другой отпечаток: блоки часть тела.
        let flat = fp(64, 0x1000, &bytes, &env);
        assert_ne!(flat.hash, a.hash);
    }

    #[test]
    fn an_empty_graph_has_no_instructions() {
        let dis = Disassembler::new(64).unwrap();
        let code = Flat { base: 0x1000, bytes: vec![] };
        let s = shallow_fingerprint(&code, &dis, &CfgBuilder::new(0x1000).build(), &Env::default());
        assert_eq!((s.bytes, s.insns), (0, 0));
    }

    fn h(n: u8) -> Hash {
        [n; 32]
    }

    #[test]
    fn deep_fingerprints_follow_callees_bottom_up() {
        // a → c, b → d; c и d с одним телом → a и b одинаковы глубоко. e → f,
        // f с другим телом → e отличается от a глубоко, хотя мелко равен.
        let mut g: ImageHashMap<u64, (Hash, Vec<u64>)> = ImageHashMap::default();
        g.insert(1, (h(1), vec![3]));
        g.insert(2, (h(1), vec![4]));
        g.insert(3, (h(9), vec![]));
        g.insert(4, (h(9), vec![]));
        g.insert(5, (h(1), vec![6]));
        g.insert(6, (h(8), vec![]));
        let d = deep_fingerprints(&g);
        assert_eq!(d[&1].0, d[&2].0);
        assert_ne!(d[&1].0, d[&5].0);
        assert_eq!(d[&3].0, d[&4].0);
        assert!(d.values().all(|&(_, scc)| scc == 1));
    }

    #[test]
    fn recursion_and_unknown_callees_are_part_of_the_deep_fingerprint() {
        let mut g: ImageHashMap<u64, (Hash, Vec<u64>)> = ImageHashMap::default();
        // 1 ↔ 2 — взаимная рекурсия; 3 ↔ 4 — та же пара тел в другом месте.
        g.insert(1, (h(1), vec![2]));
        g.insert(2, (h(2), vec![1]));
        g.insert(3, (h(1), vec![4]));
        g.insert(4, (h(2), vec![3]));
        // 5 ↔ 6: у 6 другое тело — меняется и глубокий 5.
        g.insert(5, (h(1), vec![6]));
        g.insert(6, (h(3), vec![5]));
        // 7 зовёт то, чего нет в графе; 8 — листовая с тем же телом.
        g.insert(7, (h(4), vec![0xdead]));
        g.insert(8, (h(4), vec![]));
        let d = deep_fingerprints(&g);
        assert_eq!(d[&1].0, d[&3].0);
        assert_eq!(d[&2].0, d[&4].0);
        assert_ne!(d[&1].0, d[&2].0);
        assert_ne!(d[&1].0, d[&5].0);
        assert_eq!((d[&1].1, d[&5].1, d[&7].1), (2, 2, 1));
        assert_ne!(d[&7].0, d[&8].0);
    }

    #[test]
    fn a_long_call_chain_does_not_overflow_the_stack() {
        let n = 200_000u64;
        let g: ImageHashMap<u64, (Hash, Vec<u64>)> =
            (0..n).map(|i| (i, (h(1), if i + 1 < n { vec![i + 1] } else { vec![] }))).collect();
        let d = deep_fingerprints(&g);
        assert_eq!(d.len(), n as usize);
        assert_ne!(d[&0].0, d[&1].0, "chains of different length differ");
    }
}
