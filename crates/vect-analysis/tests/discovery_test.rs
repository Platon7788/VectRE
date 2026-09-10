use iced_x86::code_asm::*;
use vect_analysis::{CodeSource, discover_functions};
use vect_disasm::Disassembler;

const ORIGIN: u64 = 0x1_4000_1000;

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

#[test]
fn a_direct_call_makes_its_target_a_function() {
    let mut a = CodeAssembler::new(64).expect("assembler");
    let mut callee = a.create_label();
    a.call(callee).expect("call");
    a.ret().expect("ret");
    a.set_label(&mut callee).expect("label");
    a.mov(rax, 7i64).expect("mov");
    a.ret().expect("ret");
    let code = Slice {
        base: ORIGIN,
        bytes: a.assemble(ORIGIN).expect("encodes"),
    };

    let dis = Disassembler::new(64).expect("valid bitness");
    let found = discover_functions(&code, &dis, &[ORIGIN], &[]);

    assert_eq!(found.len(), 2, "the entry and the thing it calls");
    assert_eq!(found[0], ORIGIN);
    assert!(found[1] > ORIGIN);
}

#[test]
fn results_are_sorted_and_deduplicated() {
    let mut a = CodeAssembler::new(64).expect("assembler");
    let mut callee = a.create_label();
    a.call(callee).expect("first call");
    a.call(callee).expect("second call to the same place");
    a.ret().expect("ret");
    a.set_label(&mut callee).expect("label");
    a.ret().expect("ret");
    let code = Slice {
        base: ORIGIN,
        bytes: a.assemble(ORIGIN).expect("encodes"),
    };

    let dis = Disassembler::new(64).expect("valid bitness");
    let found = discover_functions(&code, &dis, &[ORIGIN], &[]);

    assert_eq!(found.len(), 2);
    assert!(
        found.windows(2).all(|w| w[0] < w[1]),
        "sorted, no duplicates"
    );
}

#[test]
fn pdata_bounds_are_seeds_on_their_own() {
    // Функция, на которую никто не ссылается, но которую объявляет `.pdata`.
    // Спуск её бы не нашёл — а компилятор про неё знает.
    let mut a = CodeAssembler::new(64).expect("assembler");
    a.ret().expect("ret");
    a.nop().expect("padding");
    a.mov(rax, 1i64).expect("orphan body");
    a.ret().expect("ret");
    let bytes = a.assemble(ORIGIN).expect("encodes");
    let orphan = ORIGIN + 2;
    let code = Slice {
        base: ORIGIN,
        bytes,
    };

    let dis = Disassembler::new(64).expect("valid bitness");
    let found = discover_functions(&code, &dis, &[ORIGIN], &[(orphan, orphan + 8)]);

    assert!(found.contains(&ORIGIN));
    assert!(
        found.contains(&orphan),
        ".pdata declares it, so it is a function"
    );
}

#[test]
fn a_seed_outside_executable_memory_is_dropped() {
    let code = Slice {
        base: ORIGIN,
        bytes: CodeAssembler::new(64)
            .and_then(|mut a| {
                a.ret()?;
                a.assemble(ORIGIN)
            })
            .expect("encodes"),
    };
    let dis = Disassembler::new(64).expect("valid bitness");

    let found = discover_functions(&code, &dis, &[ORIGIN, ORIGIN + 0x10_0000], &[]);
    assert_eq!(found, vec![ORIGIN]);
}

#[test]
fn no_seeds_means_no_functions_rather_than_a_linear_sweep() {
    let code = Slice {
        base: ORIGIN,
        bytes: CodeAssembler::new(64)
            .and_then(|mut a| {
                a.ret()?;
                a.assemble(ORIGIN)
            })
            .expect("encodes"),
    };
    let dis = Disassembler::new(64).expect("valid bitness");

    assert!(discover_functions(&code, &dis, &[], &[]).is_empty());
}
