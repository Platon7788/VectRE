use std::cell::RefCell;

use iced_x86::code_asm::*;
use vect_analysis::{CodeSource, recover_cfg};
use vect_disasm::{Disassembler, Flow};

const ORIGIN: u64 = 0x1_4000_1000;

/// Простейший источник кода: один срез, лежащий по фиксированному адресу.
struct Slice {
    base: u64,
    bytes: Vec<u8>,
}

impl CodeSource for Slice {
    fn bytes_at(&self, addr: u64, len: usize) -> Option<std::borrow::Cow<'_, [u8]>> {
        let off = usize::try_from(addr.checked_sub(self.base)?).ok()?;
        let end = off.checked_add(len)?;
        (end <= self.bytes.len()).then(|| std::borrow::Cow::Borrowed(&self.bytes[off..end]))
    }

    fn is_executable(&self, addr: u64) -> bool {
        (self.base..self.base + self.bytes.len() as u64).contains(&addr)
    }
}

fn source(f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Slice {
    let mut a = CodeAssembler::new(64).expect("assembler");
    f(&mut a).expect("assembles");
    Slice { base: ORIGIN, bytes: a.assemble(ORIGIN).expect("encodes") }
}

#[test]
fn a_straight_line_function_is_one_block() {
    let code = source(|a| {
        a.mov(rax, 1i64)?;
        a.add(rax, 2i32)?;
        a.ret()
    });
    let dis = Disassembler::new(64).expect("valid bitness");

    let cfg = recover_cfg(&code, &dis, ORIGIN, None);
    assert_eq!(cfg.len(), 1);
    let entry = cfg.entry().expect("a one-block graph has an entry");
    assert_eq!(cfg.block(entry).start, ORIGIN);
    assert!(cfg.block(entry).succs.is_empty(), "ret has no successor");
}

#[test]
fn a_conditional_branch_splits_into_three_blocks() {
    let mut a = CodeAssembler::new(64).expect("assembler");
    let mut taken = a.create_label();
    a.test(rax, rax).expect("test");
    a.jz(taken).expect("jz");
    a.mov(rax, 1i64).expect("mov"); // fallthrough
    a.ret().expect("ret");
    a.set_label(&mut taken).expect("label");
    a.mov(rax, 2i64).expect("mov"); // taken
    a.ret().expect("ret");
    let code = Slice { base: ORIGIN, bytes: a.assemble(ORIGIN).expect("encodes") };

    let dis = Disassembler::new(64).expect("valid bitness");
    let cfg = recover_cfg(&code, &dis, ORIGIN, None);

    assert_eq!(cfg.len(), 3, "head, fallthrough, taken");
    let entry = cfg.entry().expect("a non-empty graph has an entry");
    assert_eq!(cfg.block(entry).succs.len(), 2);
}

#[test]
fn conditional_branch_successors_are_taken_then_fallthrough() {
    // Тот же граф, что и выше, но здесь важен порядок дуг: `succs[0]` — взятая
    // ветвь (цель `jz`), `succs[1]` — проваливание (следующая инструкция).
    // Следующая стадия без этого не отличит ветви `if`.
    let mut a = CodeAssembler::new(64).expect("assembler");
    let mut taken = a.create_label();
    a.test(rax, rax).expect("test");
    a.jz(taken).expect("jz");
    a.mov(rax, 1i64).expect("mov"); // fallthrough
    a.ret().expect("ret");
    a.set_label(&mut taken).expect("label");
    a.mov(rax, 2i64).expect("mov"); // taken
    a.ret().expect("ret");
    let code = Slice { base: ORIGIN, bytes: a.assemble(ORIGIN).expect("encodes") };

    let dis = Disassembler::new(64).expect("valid bitness");
    let cfg = recover_cfg(&code, &dis, ORIGIN, None);

    let entry = cfg.entry().expect("a non-empty graph has an entry");
    let head = cfg.block(entry);
    assert_eq!(head.succs.len(), 2, "the two targets differ, so two successors");

    let branch = cfg.block(head.succs[0]);
    let fallthrough = cfg.block(head.succs[1]);
    assert_eq!(
        fallthrough.start, head.end,
        "succs[1] is the not-taken branch: the instruction right after the jz"
    );
    assert!(
        branch.start > head.end,
        "succs[0] is the taken branch, placed past the fall-through block"
    );
}

#[test]
fn a_jump_backwards_closes_a_loop_without_looping_forever() {
    let mut a = CodeAssembler::new(64).expect("assembler");
    let mut top = a.create_label();
    a.set_label(&mut top).expect("label");
    a.dec(rax).expect("dec");
    a.jnz(top).expect("jnz");
    a.ret().expect("ret");
    let code = Slice { base: ORIGIN, bytes: a.assemble(ORIGIN).expect("encodes") };

    let dis = Disassembler::new(64).expect("valid bitness");
    let cfg = recover_cfg(&code, &dis, ORIGIN, None);

    let entry = cfg.entry().expect("a non-empty graph has an entry");
    assert!(cfg.block(entry).succs.contains(&entry), "the loop head is its own successor");
}

#[test]
fn a_call_does_not_leave_the_function() {
    let mut a = CodeAssembler::new(64).expect("assembler");
    let mut callee = a.create_label();
    a.call(callee).expect("call");
    a.ret().expect("ret");
    a.set_label(&mut callee).expect("label");
    a.ret().expect("ret");
    let code = Slice { base: ORIGIN, bytes: a.assemble(ORIGIN).expect("encodes") };

    let dis = Disassembler::new(64).expect("valid bitness");
    let cfg = recover_cfg(&code, &dis, ORIGIN, None);

    // Тело вызываемого — отдельная функция, а не блок этой. Один блок:
    // `call` + `ret`, потому что `call` не завершает базовый блок.
    assert_eq!(cfg.len(), 1);
}

#[test]
fn recovery_stops_at_the_limit_even_if_the_code_runs_on() {
    let code = source(|a| {
        a.nop()?;
        a.nop()?;
        a.nop()?;
        a.ret()
    });
    let dis = Disassembler::new(64).expect("valid bitness");

    // Граница из `.pdata` обрезает функцию раньше, чем встретится `ret`.
    let cfg = recover_cfg(&code, &dis, ORIGIN, Some(ORIGIN + 2));
    assert_eq!(cfg.len(), 1);
    let entry = cfg.entry().expect("a one-block graph has an entry");
    assert!(cfg.block(entry).end <= ORIGIN + 2);
}

#[test]
fn an_entry_outside_the_code_yields_an_empty_graph() {
    let code = source(|a| a.ret());
    let dis = Disassembler::new(64).expect("valid bitness");

    let cfg = recover_cfg(&code, &dis, ORIGIN + 0x1_0000, None);
    assert!(cfg.is_empty());
}

#[test]
fn a_rep_instruction_is_its_own_block_with_an_edge_to_itself_and_onward() {
    // mov rcx, 4 ; rep movsb ; ret  →  три блока: голова, цикл из одной
    // инструкции с ребром на себя и на `ret`, хвост.
    let code = source(|a| {
        a.mov(rcx, 4i64)?;
        a.rep().movsb()?;
        a.ret()
    });
    let dis = Disassembler::new(64).expect("valid bitness");
    let cfg = recover_cfg(&code, &dis, ORIGIN, None);
    assert_eq!(cfg.len(), 3, "head, rep, ret");
    // `rep movsb` (2 байта) + `ret` (1 байт) закрывают буфер: старт цикла —
    // это конец буфера минус три байта, без завязки на длину `mov rcx, imm`.
    let rep_start = ORIGIN + (code.bytes.len() - 3) as u64;
    let rep_id = cfg.block_at(rep_start).expect("rep block");
    let rep = cfg.block(rep_id);
    assert_eq!(rep.end, rep_start + 2, "rep movsb — два байта, блок из одной инструкции");
    assert!(rep.succs.iter().any(|&s| cfg.block(s).start == rep_start), "ребро на себя");
    assert!(rep.succs.iter().any(|&s| cfg.block(s).start == rep_start + 2), "ребро дальше");
    assert_eq!(rep.succs.len(), 2);
}

/// Образ из кода и данных: код исполняем, данные — нет.
struct Memory {
    code: (u64, Vec<u8>),
    data: (u64, Vec<u8>),
}

impl Memory {
    fn slice(region: &(u64, Vec<u8>), addr: u64, len: usize) -> Option<&[u8]> {
        let off = usize::try_from(addr.checked_sub(region.0)?).ok()?;
        let end = off.checked_add(len)?;
        (end <= region.1.len()).then(|| &region.1[off..end])
    }
}

impl CodeSource for Memory {
    fn bytes_at(&self, addr: u64, len: usize) -> Option<std::borrow::Cow<'_, [u8]>> {
        if let Some(s) = Self::slice(&self.code, addr, len) {
            return Some(std::borrow::Cow::Borrowed(s));
        }
        // Адрес в коде, но окно длиннее хвоста — не подставлять данные,
        // иначе `window` примет нули `.data` вместо укороченного кода.
        if self.is_executable(addr) {
            return None;
        }
        Self::slice(&self.data, addr, len).map(std::borrow::Cow::Borrowed)
    }

    fn is_executable(&self, addr: u64) -> bool {
        (self.code.0..self.code.0 + self.code.1.len() as u64).contains(&addr)
    }
}

fn le32(v: u64) -> [u8; 4] {
    (v as u32).to_le_bytes()
}

#[test]
fn an_x86_jump_table_makes_case_bodies_block_successors() {
    const CODE: u64 = 0x40_1000;
    let mut a = CodeAssembler::new(32).expect("assembler");
    let mut case0 = a.create_label();
    let mut case1 = a.create_label();
    let mut table = a.create_label();
    a.jmp(dword_ptr(eax * 4 + 0x1234_5678u32)).expect("jmp through the table");
    a.set_label(&mut case0).expect("label");
    a.mov(eax, 0).expect("case 0");
    a.ret().expect("ret");
    a.set_label(&mut case1).expect("label");
    a.mov(eax, 1).expect("case 1");
    a.ret().expect("ret");
    a.set_label(&mut table).expect("label");
    a.db(&[0; 8]).expect("table placeholder");
    let mut bytes = a.assemble(CODE).expect("encodes");
    let case0_addr = CODE + 7;
    let case1_addr = case0_addr + 6;
    let table_addr = case1_addr + 6;
    bytes[3..7].copy_from_slice(&le32(table_addr));
    let t = (table_addr - CODE) as usize;
    bytes[t..t + 4].copy_from_slice(&le32(case0_addr));
    bytes[t + 4..t + 8].copy_from_slice(&le32(case1_addr));
    let code = Slice { base: CODE, bytes };
    let dis = Disassembler::new(32).expect("valid bitness");
    let cfg = recover_cfg(&code, &dis, CODE, None);
    let entry = cfg.entry().expect("entry");
    let jmp = cfg.block(entry);
    let starts: Vec<u64> = jmp.succs.iter().map(|&s| cfg.block(s).start).collect();
    assert!(starts.contains(&case0_addr), "case0 {case0_addr:#x} succs={starts:x?}");
    assert!(starts.contains(&case1_addr), "case1 {case1_addr:#x} succs={starts:x?}");
    assert!(cfg.block_at(case0_addr).is_some());
    assert!(cfg.block_at(case1_addr).is_some());
}

#[test]
fn two_x86_jump_tables_do_not_mix_successors() {
    const CODE: u64 = 0x40_1000;
    let mut a = CodeAssembler::new(32).expect("assembler");
    let mut switch2 = a.create_label();
    let mut c1a = a.create_label();
    let mut c1b = a.create_label();
    let mut c2a = a.create_label();
    let mut c2b = a.create_label();
    a.test(eax, eax).expect("test");
    a.jz(switch2).expect("jz");
    a.jmp(dword_ptr(ecx * 4 + 0x1111_1111u32)).expect("j1");
    a.set_label(&mut c1a).expect("c1a");
    a.mov(eax, 10i32).expect("10");
    a.ret().expect("ret");
    a.set_label(&mut c1b).expect("c1b");
    a.mov(eax, 11i32).expect("11");
    a.ret().expect("ret");
    a.set_label(&mut switch2).expect("s2");
    a.jmp(dword_ptr(ecx * 4 + 0x2222_2222u32)).expect("j2");
    a.set_label(&mut c2a).expect("c2a");
    a.mov(eax, 20i32).expect("20");
    a.ret().expect("ret");
    a.set_label(&mut c2b).expect("c2b");
    a.mov(eax, 21i32).expect("21");
    a.ret().expect("ret");
    // Две таблицы по 8 байт, между ними ноль — иначе jump_table не кончится.
    a.db(&[0; 8]).expect("t1");
    a.db(&[0; 4]).expect("term1");
    a.db(&[0; 8]).expect("t2");
    a.db(&[0; 4]).expect("term2");
    let mut bytes = a.assemble(CODE).expect("encodes");
    let find_mov = |imm: u32| -> u64 {
        let mut needle = vec![0xB8];
        needle.extend_from_slice(&imm.to_le_bytes());
        let pos = bytes.windows(5).position(|w| w == needle.as_slice()).expect("mov eax, imm");
        CODE + pos as u64
    };
    let c1a_addr = find_mov(10);
    let c1b_addr = find_mov(11);
    let c2a_addr = find_mov(20);
    let c2b_addr = find_mov(21);
    let t2_addr = CODE + bytes.len() as u64 - 12;
    let t1_addr = t2_addr - 12;
    let patch_imm = |bytes: &mut [u8], old: u32, new: u32| {
        let needle = old.to_le_bytes();
        let pos = bytes.windows(4).position(|w| w == needle).expect("imm");
        bytes[pos..pos + 4].copy_from_slice(&new.to_le_bytes());
    };
    patch_imm(&mut bytes, 0x1111_1111, t1_addr as u32);
    patch_imm(&mut bytes, 0x2222_2222, t2_addr as u32);
    let t1 = (t1_addr - CODE) as usize;
    bytes[t1..t1 + 4].copy_from_slice(&le32(c1a_addr));
    bytes[t1 + 4..t1 + 8].copy_from_slice(&le32(c1b_addr));
    let t2 = (t2_addr - CODE) as usize;
    bytes[t2..t2 + 4].copy_from_slice(&le32(c2a_addr));
    bytes[t2 + 4..t2 + 8].copy_from_slice(&le32(c2b_addr));

    let code = Slice { base: CODE, bytes };
    let dis = Disassembler::new(32).expect("valid bitness");
    let cfg = recover_cfg(&code, &dis, CODE, None);

    let last_flow = |start: u64, end: u64| -> Flow {
        let mut addr = start;
        loop {
            let d = dis.decode_at(&code.bytes_at(addr, 16).unwrap_or_default(), addr);
            if d.next_addr() >= end {
                return d.flow;
            }
            addr = d.next_addr();
        }
    };
    let jmp_succs: Vec<Vec<u64>> = cfg
        .blocks()
        .filter(|(_, b)| last_flow(b.start, b.end) == Flow::IndirectJump)
        .map(|(_, b)| b.succs.iter().map(|&s| cfg.block(s).start).collect())
        .collect();
    assert_eq!(jmp_succs.len(), 2, "two IndirectJump blocks, got {jmp_succs:x?}");
    let has = |s: &[u64], a: u64, b: u64| s.contains(&a) && s.contains(&b);
    let t1 = jmp_succs
        .iter()
        .any(|s| has(s, c1a_addr, c1b_addr) && !s.contains(&c2a_addr) && !s.contains(&c2b_addr));
    let t2 = jmp_succs
        .iter()
        .any(|s| has(s, c2a_addr, c2b_addr) && !s.contains(&c1a_addr) && !s.contains(&c1b_addr));
    assert!(
        t1 && t2,
        "tables mixed: jmp succs={jmp_succs:x?} c1={c1a_addr:#x},{c1b_addr:#x} c2={c2a_addr:#x},{c2b_addr:#x}"
    );
}

#[test]
fn an_x64_rva_table_makes_case_bodies_block_successors() {
    const BASE: u64 = 0x1_4000_0000;
    const CODE: u64 = BASE + 0x1000;
    let mut bytes: Vec<u8> = vec![0x48, 0x8D, 0x15];
    bytes.extend_from_slice(&(-(0x1007i32)).to_le_bytes());
    let mut a = CodeAssembler::new(64).expect("assembler");
    let mut case0 = a.create_label();
    let mut case1 = a.create_label();
    a.mov(ecx, dword_ptr(rdx + rax * 4 + 0x2000)).expect("load rva");
    a.add(rcx, rdx).expect("add");
    a.jmp(rcx).expect("jmp");
    a.set_label(&mut case0).expect("label");
    a.mov(eax, 0).expect("case 0");
    a.ret().expect("ret");
    a.set_label(&mut case1).expect("label");
    a.mov(eax, 1).expect("case 1");
    a.ret().expect("ret");
    bytes.extend(a.assemble(CODE + 7).expect("encodes"));
    let case0_addr = CODE + 7 + 7 + 3 + 2;
    let case1_addr = case0_addr + 6;
    let mut data = vec![0u8; 0x2000 + 8];
    data[0] = b'M';
    data[1] = b'Z';
    data[0x2000..0x2004].copy_from_slice(&le32(case0_addr - BASE));
    data[0x2004..0x2008].copy_from_slice(&le32(case1_addr - BASE));
    let code = Memory { code: (CODE, bytes), data: (BASE, data) };
    let dis = Disassembler::new(64).expect("valid bitness");
    let cfg = recover_cfg(&code, &dis, CODE, None);
    let entry = cfg.entry().expect("entry");
    let starts: Vec<u64> = cfg.block(entry).succs.iter().map(|&s| cfg.block(s).start).collect();
    assert!(
        starts.contains(&case0_addr),
        "case0 {case0_addr:#x} succs={starts:x?} blocks={:?}",
        cfg.blocks().map(|(_, b)| (b.start, b.end)).collect::<Vec<_>>()
    );
    assert!(starts.contains(&case1_addr), "case1 {case1_addr:#x} succs={starts:x?}");
    assert!(cfg.complete_indirects().is_empty(), "the unbounded index supplies hints only");
}

#[test]
fn a_short_jmp_over_a_prefix_byte_keeps_the_live_inc_path() {
    // trap_overlap: `mov eax, ecx; jmp +3; db 0xB8; inc eax; ret`
    let bytes = vec![0x8B, 0xC1, 0xEB, 0x01, 0xB8, 0xFF, 0xC0, 0xC3];
    let code = Slice { base: ORIGIN, bytes };
    let dis = Disassembler::new(64).expect("valid bitness");
    let cfg = recover_cfg(&code, &dis, ORIGIN, None);
    assert_eq!(cfg.len(), 2);
    let entry = cfg.entry().expect("entry");
    let live = ORIGIN + 5;
    assert_eq!(cfg.block(entry).end, ORIGIN + 4);
    let succs: Vec<u64> = cfg.block(entry).succs.iter().map(|&s| cfg.block(s).start).collect();
    assert_eq!(succs, [live]);
    assert!(cfg.block_at(ORIGIN + 4).is_none(), "B8 is not a leader");
    assert!(cfg.block_at(live).is_some());
}

/// `mov rax, other; jmp rax`: `other` исполняем и начинается с `MZ`. Проба
/// ImageBase не читает `other` — иначе salsa `cfg` зависела бы от чужой
/// страницы кода.
#[test]
fn an_executable_value_ref_is_not_probed_as_image_base() {
    const CODE: u64 = 0x1_4000_1000;
    const OTHER: u64 = 0x1_4001_0000;
    struct TwoExec {
        code: (u64, Vec<u8>),
        other: (u64, Vec<u8>),
        reads: RefCell<Vec<(u64, usize)>>,
    }
    impl CodeSource for TwoExec {
        fn bytes_at(&self, addr: u64, len: usize) -> Option<std::borrow::Cow<'_, [u8]>> {
            self.reads.borrow_mut().push((addr, len));
            Memory::slice(&self.code, addr, len)
                .or_else(|| Memory::slice(&self.other, addr, len))
                .map(std::borrow::Cow::Borrowed)
        }
        fn is_executable(&self, addr: u64) -> bool {
            Memory::slice(&self.code, addr, 1).is_some()
                || Memory::slice(&self.other, addr, 1).is_some()
        }
    }
    let mut a = CodeAssembler::new(64).expect("assembler");
    a.mov(rax, OTHER).expect("imm64");
    a.jmp(rax).expect("jmp");
    let src = TwoExec {
        code: (CODE, a.assemble(CODE).expect("encodes")),
        other: (OTHER, b"MZ\0\0\0\0\0\0".to_vec()),
        reads: RefCell::new(Vec::new()),
    };
    let dis = Disassembler::new(64).expect("valid bitness");
    let _ = recover_cfg(&src, &dis, CODE, None);
    let probes: Vec<(u64, usize)> =
        src.reads.into_inner().into_iter().filter(|&(a, _)| a == OTHER).collect();
    assert!(probes.is_empty(), "ImageBase probe of executable {OTHER:#x}: {probes:x?}");
}

/// Незаполненный хвост секции (виртуальный размер больше сырого — упакованный
/// образ, Engine.dll под `.ncg0`: 29 МБ нулей): `00 00` = `add [rax], al`,
/// поток не уходит, и спуск прежде декодировал нули до конца секции —
/// миллионы инструкций на каждый корень в этой области (10–20 с на корень,
/// полчаса обнаружения). Блок обрывается на первой такой инструкции.
#[test]
fn zero_fill_ends_the_block_instead_of_running_to_the_end_of_the_section() {
    let mut bytes = source(|a| {
        a.mov(rax, 1i64)?;
        a.add(rax, 2i32)
    })
    .bytes;
    let code_len = bytes.len() as u64;
    bytes.resize(bytes.len() + 4 * 1024 * 1024, 0);
    let code = Slice { base: ORIGIN, bytes };
    let dis = Disassembler::new(64).expect("valid bitness");

    let cfg = recover_cfg(&code, &dis, ORIGIN, None);
    assert_eq!(cfg.len(), 1);
    let entry = cfg.entry().expect("one block");
    assert_eq!(cfg.block(entry).end, ORIGIN + code_len + 2, "code + one `00 00`, not 4 MiB");

    // Корень посреди нулей — один «блок» из одной инструкции.
    let inside = recover_cfg(&code, &dis, ORIGIN + 0x10_0000, None);
    let entry = inside.entry().expect("one block");
    assert_eq!(inside.block(entry).end, ORIGIN + 0x10_0002);
}

/// Хвостовой вызов без `.pdata` (x86): прямой `jmp` на известное начало
/// чужой функции кончает спуск — её тело не входит в CFG; `jmp` на метку,
/// которая функцию не начинает, и переход на своё начало (петля) — блоки
/// этой функции.
#[test]
fn a_jump_to_a_known_start_is_a_tail_call_but_a_label_and_the_own_entry_are_not() {
    const BASE: u64 = 0x40_1000;
    #[rustfmt::skip]
    let bytes = vec![
        0x85, 0xC0,       // +00: test eax, eax
        0x74, 0x04,       // +02: jz +08
        0x85, 0xD2,       // +04: test edx, edx
        0x74, 0xF8,       // +06: jz +00     (own entry: a loop)
        0x85, 0xC9,       // +08: test ecx, ecx
        0x75, 0x02,       // +0A: jnz +0E
        0xEB, 0x02,       // +0C: jmp +10    (a known start: tail call)
        0xEB, 0x02,       // +0E: jmp +12    (a label: followed)
        0xC3,             // +10: ret        (the other function)
        0xCC,             // +11: int3
        0x90, 0xC3,       // +12: nop; ret
    ];
    let code = Slice { base: BASE, bytes };
    let dis = Disassembler::new(32).expect("valid bitness");
    let stops = [BASE, BASE + 0x10];
    let extent = vect_analysis::Extent::up_to(None).tail_calls_at(BASE, &stops);
    let cfg = vect_analysis::recover_cfg_in(
        &code,
        &dis,
        BASE,
        extent,
        &vect_analysis::AllReturn,
        &|| false,
    )
    .expect("no stop");
    let starts: Vec<u64> = cfg.blocks().map(|(_, b)| b.start - BASE).collect();
    assert!(!starts.contains(&0x10), "the tail target's body was absorbed: {starts:x?}");
    assert!(starts.contains(&0x12), "the label was not followed: {starts:x?}");
    let tail = cfg.block(cfg.block_at(BASE + 0x0C).expect("the tail block"));
    assert!(tail.succs.is_empty(), "a tail call leaves the function: {:?}", tail.succs);
    let entry = cfg.entry().expect("entry");
    let looped = cfg.block(cfg.block_at(BASE + 0x04).expect("the loop block"));
    assert!(looped.succs.contains(&entry), "the jump to the own entry is a loop");
    // Без стопов — прежнее поглощение: тело цели — блок этой функции.
    let absorbed = recover_cfg(&code, &dis, BASE, None);
    assert!(absorbed.block_at(BASE + 0x10).is_some());
}

/// Условный переход на известное начало без `.pdata` — не стоп: условного
/// хвостового вызова High не представляет, тело цели остаётся в CFG, как
/// прежде. На начало записи `.pdata` — стоп и у условного.
#[test]
fn a_conditional_jump_to_a_known_start_is_followed_but_not_to_a_pdata_entry() {
    const BASE: u64 = 0x40_1000;
    // +0: jz +4; +2: ret; +3: int3; +4: ret (the other function).
    let code = Slice { base: BASE, bytes: vec![0x74, 0x02, 0xC3, 0xCC, 0xC3] };
    let dis = Disassembler::new(32).expect("valid bitness");
    let stops = [BASE, BASE + 4];
    let walk = |extent| {
        vect_analysis::recover_cfg_in(&code, &dis, BASE, extent, &vect_analysis::AllReturn, &|| {
            false
        })
        .expect("no stop")
    };
    let known = walk(vect_analysis::Extent::up_to(None).tail_calls_at(BASE, &stops));
    assert!(
        known.block_at(BASE + 4).is_some(),
        "a conditional tail into a known start is followed"
    );
    let pdata = walk(vect_analysis::Extent::up_to(None).stopping_at(BASE, &stops));
    assert!(pdata.block_at(BASE + 4).is_none(), "a .pdata entry stops a conditional jump too");
}

/// Известное начало, до которого спуск дошёл своим путём, — метка этой
/// функции, а не чужая: `default` таблицы `switch` GCC/MinGW (слот таблицы
/// в `.rdata` делает его «функцией» discovery) достижим условным `ja` перед
/// таблицей, и `jmp default` в конце ветви — дуга, а не хвостовой вызов.
#[test]
fn a_known_start_reached_by_a_conditional_jump_is_a_label() {
    const BASE: u64 = 0x40_1000;
    #[rustfmt::skip]
    let bytes = vec![
        0x83, 0xF8, 0x03, // +00: cmp eax, 3
        0x77, 0x07,       // +03: ja +0C      (default, a "known start")
        0x41,             // +05: inc ecx     (a case)
        0xEB, 0x04,       // +06: jmp +0C     (to default: an edge)
        0xCC, 0xCC, 0xCC, 0xCC,
        0xC3,             // +0C: default: ret
    ];
    let code = Slice { base: BASE, bytes };
    let dis = Disassembler::new(32).expect("valid bitness");
    let stops = [BASE, BASE + 0x0C];
    let extent = vect_analysis::Extent::up_to(None).tail_calls_at(BASE, &stops);
    let cfg = vect_analysis::recover_cfg_in(
        &code,
        &dis,
        BASE,
        extent,
        &vect_analysis::AllReturn,
        &|| false,
    )
    .expect("no stop");
    let default = cfg.block_at(BASE + 0x0C).expect("the default label is a block");
    assert_eq!(cfg.block(default).start, BASE + 0x0C);
    let case = cfg.block(cfg.block_at(BASE + 0x06).expect("the case block"));
    assert_eq!(case.succs.as_slice(), [default], "the jump to the label is an edge");
}

/// Известное начало, в которое функция проваливается сама, — тоже метка:
/// безусловный `jmp` туда получает дугу, а метка — свой блок (без этого
/// переход уходил в середину блока, где лежит метка, без дуги).
#[test]
fn a_known_start_the_function_falls_into_is_a_label() {
    const BASE: u64 = 0x40_1000;
    #[rustfmt::skip]
    let bytes = vec![
        0x85, 0xC0,       // +00: test eax, eax
        0x75, 0x02,       // +02: jnz +06
        0xEB, 0x02,       // +04: jmp +08     (to S)
        0x41,             // +06: inc ecx
        0x90,             // +07: nop         (falls into S)
        0xC3,             // +08: S: ret      (a "known start")
    ];
    let code = Slice { base: BASE, bytes };
    let dis = Disassembler::new(32).expect("valid bitness");
    let stops = [BASE, BASE + 0x08];
    let extent = vect_analysis::Extent::up_to(None).tail_calls_at(BASE, &stops);
    let cfg = vect_analysis::recover_cfg_in(
        &code,
        &dis,
        BASE,
        extent,
        &vect_analysis::AllReturn,
        &|| false,
    )
    .expect("no stop");
    let s = cfg.block_at(BASE + 0x08).expect("S is code of the function");
    assert_eq!(cfg.block(s).start, BASE + 0x08, "S starts its own block");
    let jump = cfg.block(cfg.block_at(BASE + 0x04).expect("the jump block"));
    assert_eq!(jump.succs.as_slice(), [s], "the jump to S is an edge");
    let fall = cfg.block(cfg.block_at(BASE + 0x06).expect("the fall-through block"));
    assert_eq!(fall.succs.as_slice(), [s], "the fall-through into S is an edge");
}

struct CompressedSwitch {
    image: Slice,
    unprotected_byte: Option<u64>,
    unreadable_byte: Option<u64>,
    jump: u64,
    table: u64,
    remap: u64,
    case0: u64,
    case1: u64,
    unselected: u64,
}

impl CodeSource for CompressedSwitch {
    fn bytes_at(&self, addr: u64, len: usize) -> Option<std::borrow::Cow<'_, [u8]>> {
        let end = addr.checked_add(len as u64)?;
        if self.unreadable_byte.is_some_and(|byte| (addr..end).contains(&byte)) {
            return None;
        }
        self.image.bytes_at(addr, len)
    }

    fn is_executable(&self, addr: u64) -> bool {
        self.image.is_executable(addr)
    }

    fn is_read_only(&self, addr: u64, len: u64) -> bool {
        addr.checked_add(len).is_some_and(|end| {
            self.unprotected_byte.is_none_or(|byte| !(addr..end).contains(&byte))
        }) && usize::try_from(len).ok().is_some_and(|len| self.image.bytes_at(addr, len).is_some())
    }
}

impl CompressedSwitch {
    fn new(selector_bytes: &[u8]) -> Self {
        const BASE: u64 = 0x40_1000;
        const REMAP_PLACEHOLDER: u32 = 0x1666_7711;
        const TABLE_PLACEHOLDER: u32 = 0x2444_8833;
        let mut a = CodeAssembler::new(32).expect("assembler");
        let (mut default, mut jump) = (a.create_label(), a.create_label());
        let (mut case0, mut case1, mut unselected) =
            (a.create_label(), a.create_label(), a.create_label());
        let mut table = a.create_label();
        a.cmp(eax, 2).unwrap();
        a.ja(default).unwrap();
        a.movzx(eax, byte_ptr(eax + REMAP_PLACEHOLDER)).unwrap();
        a.set_label(&mut jump).unwrap();
        a.jmp(dword_ptr(eax * 4 + TABLE_PLACEHOLDER)).unwrap();
        a.set_label(&mut default).unwrap();
        a.mov(eax, 40).unwrap();
        a.ret().unwrap();
        a.set_label(&mut case0).unwrap();
        a.mov(eax, 10).unwrap();
        a.ret().unwrap();
        a.set_label(&mut unselected).unwrap();
        a.mov(eax, 30).unwrap();
        a.ret().unwrap();
        a.set_label(&mut case1).unwrap();
        a.mov(eax, 20).unwrap();
        a.ret().unwrap();
        a.set_label(&mut table).unwrap();
        a.db(&[0; 16]).unwrap(); // three pointer slots and the legacy zero terminator
        let r = a
            .assemble_options(BASE, iced_x86::BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS)
            .expect("encodes");
        let [jump, table, case0, case1, unselected] =
            [jump, table, case0, case1, unselected].map(|l| r.label_ip(&l).unwrap());
        let mut bytes = r.inner.code_buffer;
        let remap = BASE + bytes.len() as u64;
        for (placeholder, addr) in [(REMAP_PLACEHOLDER, remap), (TABLE_PLACEHOLDER, table)] {
            let at = bytes
                .windows(4)
                .position(|w| w == placeholder.to_le_bytes())
                .expect("encoded displacement");
            bytes[at..at + 4].copy_from_slice(&le32(addr));
        }
        let offset = (table - BASE) as usize;
        for (i, addr) in [case0, case1, unselected].into_iter().enumerate() {
            bytes[offset + i * 4..offset + i * 4 + 4].copy_from_slice(&le32(addr));
        }
        // The remap is the very last object, so a short map contains a real
        // unreadable selector byte, not an implicitly zero-filled slot.
        bytes.extend_from_slice(selector_bytes);
        let image = Slice { base: BASE, bytes };
        Self {
            image,
            unprotected_byte: None,
            unreadable_byte: None,
            jump,
            table,
            remap,
            case0,
            case1,
            unselected,
        }
    }

    fn recover(&self, limit: u64) -> vect_ir::Cfg {
        let dis = Disassembler::new(32).expect("valid bitness");
        let jump_bytes = self.bytes_at(self.jump, 7).expect("native indexed jump");
        let insn = dis.decode_insn(&jump_bytes, self.jump);
        assert_eq!((insn.flow, insn.mem_ref), (Flow::IndirectJump, Some(self.table)));
        recover_cfg(self, &dis, self.image.base, Some(limit))
    }

    fn targets(&self, cfg: &vect_ir::Cfg) -> Vec<u64> {
        let block = cfg.block(cfg.block_at(self.jump).expect("decoded jump block"));
        let mut starts: Vec<_> = block.succs.iter().map(|&id| cfg.block(id).start).collect();
        starts.sort_unstable();
        starts
    }
}

#[test]
fn guarded_compressed_jump_excludes_unselected_pointer_slots() {
    // All three selector values are admitted, but map to only slots 1 and 0.
    // Physically present slot 2 is a plausible local body that is never selected.
    let f = CompressedSwitch::new(&[1, 0, 1]);
    assert!(f.case0 < f.unselected && f.unselected < f.case1);
    let cfg = f.recover(f.table);
    assert_eq!(
        f.targets(&cfg),
        [f.case0, f.case1],
        "the guard and remap admit only the two selected pointer targets"
    );
    assert!(cfg.block_at(f.unselected).is_none(), "dead guessed body is not a function exit");
    assert!(
        cfg.indirect_targets_complete(f.jump),
        "every selected pointer is owned, immutable, and covered by the guard"
    );
}

#[test]
fn guarded_compressed_jump_visits_a_selected_slot_after_an_unselected_hole() {
    let mut f = CompressedSwitch::new(&[2, 0, 2]);
    let slot1 = (f.table - f.image.base) as usize + 4;
    f.image.bytes[slot1..slot1 + 4].copy_from_slice(&le32(0x500000));
    let cfg = f.recover(f.table);
    assert_eq!(f.targets(&cfg), [f.case0, f.unselected]);
    assert!(cfg.indirect_targets_complete(f.jump));
}

#[test]
fn compressed_jump_with_an_alternate_entry_after_the_comparison_is_not_complete() {
    for offset in [1, 3] {
        let mut f = CompressedSwitch::new(&[1, 0, 1]);
        let start = (f.case0 - f.image.base) as usize;
        let displacement = (f.image.base + offset) as i64 - (f.case0 + 5) as i64;
        f.image.bytes[start] = 0xe9;
        f.image.bytes[start + 1..start + 5].copy_from_slice(&(displacement as i32).to_le_bytes());
        let cfg = f.recover(f.table);
        assert!(!cfg.indirect_targets_complete(f.jump), "alternate entry +{offset}");
    }
}

#[test]
fn compressed_jump_with_an_unresolved_indirect_sibling_is_not_complete() {
    let mut f = CompressedSwitch::new(&[1, 0, 1]);
    let start = (f.case0 - f.image.base) as usize;
    f.image.bytes[start..start + 2].copy_from_slice(&[0xff, 0xe0]); // jmp eax
    let cfg = f.recover(f.table);
    assert!(!cfg.indirect_targets_complete(f.jump));
    assert!(!cfg.indirect_targets_complete(f.case0));
}

#[test]
fn an_excluded_compressed_target_leaves_only_the_owned_prefix() {
    let f = CompressedSwitch::new(&[1, 0, 1]);
    assert!(f.is_executable(f.case1), "the target exists outside the supplied extent");
    let cfg = f.recover(f.case1);
    assert_eq!(f.targets(&cfg), [f.case0], "only the existing locally owned prefix is a hint");
    assert!(cfg.block_at(f.case1).is_none());
    assert!(!cfg.indirect_targets_complete(f.jump), "the foreign selected target is uncovered");
}

#[test]
fn a_selected_known_function_start_outside_an_owned_extent_is_not_a_certificate() {
    let f = CompressedSwitch::new(&[1, 0, 1]);
    let dis = Disassembler::new(32).unwrap();
    let entry = f.image.base;
    let starts = [f.case1];
    let extent = vect_analysis::Extent::up_to(None).tail_calls_at(entry, &starts);
    let cfg =
        vect_analysis::recover_cfg_in(&f, &dis, entry, extent, &vect_analysis::AllReturn, &|| {
            false
        })
        .unwrap();
    assert!(!cfg.indirect_targets_complete(f.jump));
}

#[test]
fn a_partially_unreadable_selected_pointer_is_not_a_certificate() {
    let mut f = CompressedSwitch::new(&[1, 0, 1]);
    f.unreadable_byte = Some(f.table + 6);
    assert!(f.is_read_only(f.table, 8), "permission is not proof of byte availability");
    let cfg = f.recover(f.table);
    assert_eq!(f.targets(&cfg), [f.case0]);
    assert!(!cfg.indirect_targets_complete(f.jump));
}

#[test]
fn a_missing_compressed_remap_byte_keeps_the_legacy_targets_only_as_hints() {
    let f = CompressedSwitch::new(&[1, 0]);
    // Both observed selector bytes lead to owned targets. The missing third
    // byte alone invalidates the proof, without an unowned destination.
    let cfg = f.recover(f.table);
    assert_eq!(
        f.targets(&cfg),
        [f.case0, f.unselected, f.case1],
        "a missing selector byte leaves the old pointer-walk hints"
    );
    assert!(!cfg.indirect_targets_complete(f.jump), "the unreadable selector byte is uncovered");
}

#[test]
fn guarded_compressed_jump_needs_its_code_and_both_tables_to_be_read_only() {
    let mut f = CompressedSwitch::new(&[1, 0, 1]);
    assert!(f.is_read_only(f.table, 8) && f.is_read_only(f.remap, 3));
    for (addr, kind) in
        [(f.table, "pointer table"), (f.remap, "selector map"), (f.image.base, "guard")]
    {
        f.unprotected_byte = Some(addr);
        let cfg = f.recover(f.table);
        assert_eq!(
            f.targets(&cfg),
            [f.case0, f.unselected, f.case1],
            "the legacy pointer hints remain with an unprotected {kind}"
        );
        assert!(
            !cfg.indirect_targets_complete(f.jump),
            "an unprotected {kind} cannot establish exhaustive targets"
        );
    }
}

/// F3: a call in a case body does not decide the certificate, on x86 as on
/// x64 (`x64_rva_table_test`): the CFG of every function already rests on a
/// call returning to its next instruction or not at all.
#[test]
fn a_call_in_a_case_body_keeps_the_compressed_certificate() {
    let mut f = CompressedSwitch::new(&[1, 0, 1]);
    let start = (f.case0 - f.image.base) as usize;
    // `mov eax, 10; ret` becomes `call eax; nop; nop; nop; ret`.
    f.image.bytes[start..start + 6].copy_from_slice(&[0xff, 0xd0, 0x90, 0x90, 0x90, 0xc3]);
    let cfg = f.recover(f.table);
    assert_eq!(f.targets(&cfg), [f.case0, f.case1]);
    assert!(cfg.indirect_targets_complete(f.jump));
}

/// F3: a direct jump with no known target (here to address 0) may land
/// after the comparison: no certificate, the hints stay.
#[test]
fn an_untargeted_jump_keeps_the_compressed_hints() {
    let mut f = CompressedSwitch::new(&[1, 0, 1]);
    let start = (f.case0 - f.image.base) as usize;
    let displacement = -((f.case0 + 5) as i64);
    f.image.bytes[start] = 0xe9;
    f.image.bytes[start + 1..start + 5].copy_from_slice(&(displacement as i32).to_le_bytes());
    let dis = Disassembler::new(32).unwrap();
    let jump = dis.decode_insn(&f.image.bytes[start..start + 5], f.case0);
    assert_eq!((jump.flow, jump.target), (Flow::Jump, None));
    let cfg = f.recover(f.table);
    assert!(!cfg.indirect_targets_complete(f.jump));
    assert_eq!(f.targets(&cfg), [f.case0, f.unselected, f.case1]);
}

/// F3: code that takes an address inside the guarded sequence as a value
/// can enter it later (a function pointer, a pushed continuation): no
/// certificate.
#[test]
fn an_address_taken_inside_the_guard_keeps_the_compressed_hints() {
    let mut f = CompressedSwitch::new(&[1, 0, 1]);
    let start = (f.case0 - f.image.base) as usize;
    let inside = f.image.base + 3;
    f.image.bytes[start + 1..start + 5].copy_from_slice(&le32(inside));
    let dis = Disassembler::new(32).unwrap();
    let mov = dis.decode_insn(&f.image.bytes[start..start + 5], f.case0);
    assert_eq!(mov.value_ref, Some(inside));
    let cfg = f.recover(f.table);
    assert!(!cfg.indirect_targets_complete(f.jump));
}
