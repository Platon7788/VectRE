use iced_x86::code_asm::*;
use vect_analysis::{CodeSource, recover_cfg};
use vect_disasm::Disassembler;

const ORIGIN: u64 = 0x1_4000_1000;

/// Простейший источник кода: один срез, лежащий по фиксированному адресу.
struct Slice {
    base: u64,
    bytes: Vec<u8>,
}

impl CodeSource for Slice {
    fn bytes_at(&self, addr: u64, len: usize) -> Option<&[u8]> {
        let off = usize::try_from(addr.checked_sub(self.base)?).ok()?;
        let end = off.checked_add(len)?;
        (end <= self.bytes.len()).then(|| &self.bytes[off..end])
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
