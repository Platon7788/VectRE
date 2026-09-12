//! Подъём функции целиком: блоки по адресам, операции подряд.
//!
//! Тест на реальном образе живёт не здесь, а в `vect-cli/tests` — см. R1 в
//! журнале стадии A3: `impl CodeSource for Image` в `vect-image`, которая уже
//! зависит от `vect-analysis`, и завести здесь `[dev-dependencies] vect-image`
//! значило бы завести цикл зависимостей на этот же крейт.
use iced_x86::code_asm::*;
use vect_analysis::{CodeSource, lift_function, recover_cfg};
use vect_disasm::Disassembler;
use vect_ir::OpCode;
use vect_lift::x86::X86Lifter;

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

fn func(f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Slice {
    let mut a = CodeAssembler::new(64).expect("assembler");
    f(&mut a).expect("assembles");
    Slice { base: ORIGIN, bytes: a.assemble(ORIGIN).expect("encodes") }
}

#[test]
fn a_two_block_function_lifts_into_two_ranges_in_address_order() {
    let code = func(|a| {
        let mut done = a.create_label();
        a.test(rax, rax)?;
        a.jz(done)?;
        a.mov(rax, 1i64)?;
        a.set_label(&mut done)?;
        a.ret()
    });
    let dis = Disassembler::new(64).expect("valid bitness");
    let cfg = recover_cfg(&code, &dis, ORIGIN, None);
    let lifted = lift_function(&code, &dis, &cfg, &X86Lifter::new(64));

    assert!(lifted.is_complete());
    assert_eq!(lifted.ir.blocks().len(), cfg.len());
    // Адреса операций не убывают.
    let addrs: Vec<u64> = lifted.ir.ops().map(|(id, _)| lifted.ir.addr_of(id)).collect();
    assert!(addrs.windows(2).all(|w| w[0] <= w[1]));
    // Последняя операция функции — Return.
    assert_eq!(lifted.ir.ops().last().unwrap().1.code, OpCode::Return);
    assert_eq!(lifted.entry, ORIGIN);
    assert_eq!(lifted.end, ORIGIN + code.bytes.len() as u64);
}

#[test]
fn a_refused_instruction_marks_its_block_but_the_rest_still_lifts() {
    // `hlt` — отказ по имени, без единой операции: см. журнал — проверка
    // партии показала, что `hlt` эту арену вообще не трогает, но откат
    // сработал бы точно так же и для частичного отказа с уже выданными
    // операциями.
    let code = func(|a| {
        a.mov(rax, 1i64)?;
        a.hlt()?;
        a.ret()
    });
    let dis = Disassembler::new(64).expect("valid bitness");
    let cfg = recover_cfg(&code, &dis, ORIGIN, None);
    let lifted = lift_function(&code, &dis, &cfg, &X86Lifter::new(64));

    assert!(!lifted.is_complete());
    assert_eq!(lifted.refused.len(), 1);
    // `mov rax, 1i64` кодируется как `B8 + imm64` — десять байт, не семь:
    // `CodeAssembler` не сжимает её в короткую форму со знаковым
    // расширением сама. Адрес `hlt` считается от фактической длины, а не от
    // догадки о кодировке.
    let want = dis.max_insn_len().min(code.bytes.len());
    let mov_len = dis.decode_at(code.bytes_at(ORIGIN, want).unwrap(), ORIGIN).len as u64;
    let hlt_addr = ORIGIN + mov_len;
    assert_eq!(lifted.refused[0].addr, hlt_addr);
    assert_eq!(lifted.ir.ops_at(hlt_addr).count(), 0, "отказавшая инструкция не оставила операций");
    assert!(lifted.ir.ops().any(|(_, op)| op.code == OpCode::Return), "ret после отказа поднят");
}
