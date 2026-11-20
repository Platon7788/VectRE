//! Вывод снятий x86-вызовов без тела вызываемого из баланса вызывающей
//! функции (`infer_call_purges`): цикл с `stdcall`-вызовом через регистр,
//! `cdecl` с очисткой и отложенной очисткой, пролог с сохранением регистров.

use iced_x86::code_asm::*;
use vect_analysis::{
    CodeSource, LiftedFunc, PurgeKind, infer_call_purges, lift_function, recover_cfg,
};
use vect_disasm::Disassembler;
use vect_ir::{ImageHashMap, OpCode};
use vect_lift::x86::X86Lifter;

const ORIGIN: u64 = 0x40_1000;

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

fn lift(build: impl FnOnce(&mut CodeAssembler)) -> LiftedFunc {
    let mut a = CodeAssembler::new(32).expect("assembler");
    build(&mut a);
    let code = Slice { base: ORIGIN, bytes: a.assemble(ORIGIN).expect("encodes") };
    let dis = Disassembler::new(32).expect("bitness");
    let cfg = recover_cfg(&code, &dis, ORIGIN, None);
    let low = lift_function(&code, &dis, &cfg, &X86Lifter::new(32));
    assert!(low.is_complete());
    low
}

/// Адреса всех вызовов функции по порядку.
fn calls(low: &LiftedFunc) -> Vec<u64> {
    low.ir
        .ops()
        .filter(|(_, o)| matches!(o.code, OpCode::Call | OpCode::CallInd))
        .map(|(id, _)| low.ir.addr_of(id))
        .collect()
}

#[test]
fn a_loop_balances_an_indirect_stdcall_and_a_cdecl_with_cleanup() {
    // FPO-функция: сохранение esi в прологе, цикл: stdcall через ecx (8 байт
    // аргументов, очистки нет), cdecl через [slot] (4 байта, add esp,4).
    let low = lift(|a| {
        let mut top = a.create_label();
        a.push(esi).unwrap();
        a.mov(esi, 3u32).unwrap();
        a.set_label(&mut top).unwrap();
        a.push(1u32).unwrap();
        a.push(2u32).unwrap();
        a.call(ecx).unwrap();
        a.push(eax).unwrap();
        a.call(dword_ptr(0x40_3000u32)).unwrap();
        a.add(esp, 4).unwrap();
        a.dec(esi).unwrap();
        a.jnz(top).unwrap();
        a.pop(esi).unwrap();
        a.ret().unwrap();
    });
    let at = calls(&low);
    let got = infer_call_purges(&low, &ImageHashMap::default(), &at, &[]).expect("balanced");
    // Цикл даёт только `p0 + p1 = 8`: (8, 0), (4, 4) и (0, 8) балансируют
    // стек одинаково. Заголовок цикла — не сильная точка покоя, и `add esp, 4`
    // за вызовом не доказывает `p1 = 0`: ответ — догадка по месту вызова, и
    // в SSA она не идёт.
    assert_eq!(got.purges[&at[0]], (8, PurgeKind::Guessed), "stdcall through a register");
    assert_eq!(got.purges[&at[1]], (0, PurgeKind::Guessed), "cdecl cleaned by the caller");
}

#[test]
fn deferred_cleanup_covers_two_cdecl_calls_and_the_prologue_save_is_not_an_argument() {
    let low = lift(|a| {
        a.push(ebx).unwrap();
        a.push(7u32).unwrap();
        a.call(dword_ptr(0x40_3000u32)).unwrap();
        a.push(8u32).unwrap();
        a.call(dword_ptr(0x40_3004u32)).unwrap();
        a.add(esp, 8).unwrap();
        a.push(9u32).unwrap();
        a.call(ecx).unwrap();
        a.pop(ebx).unwrap();
        a.ret().unwrap();
    });
    let at = calls(&low);
    let got = infer_call_purges(&low, &ImageHashMap::default(), &at, &[]).expect("balanced");
    assert_eq!(got.purges[&at[0]].0, 0);
    assert_eq!(got.purges[&at[1]].0, 0);
    // `ret` после `pop ebx` требует, чтобы последний вызов снял свои 4 байта.
    assert_eq!(got.purges[&at[2]], (4, PurgeKind::Proven), "fixed by the return equation");
}

#[test]
fn an_unbalanceable_function_gets_no_answer() {
    // Ветви расходятся на 4 байта при любом неотрицательном снятии.
    let low = lift(|a| {
        let mut skip = a.create_label();
        let mut join = a.create_label();
        a.test(eax, eax).unwrap();
        a.jz(skip).unwrap();
        a.push(1u32).unwrap();
        a.jmp(join).unwrap();
        a.set_label(&mut skip).unwrap();
        a.call(ecx).unwrap();
        a.set_label(&mut join).unwrap();
        a.ret().unwrap();
    });
    let at = calls(&low);
    assert_eq!(infer_call_purges(&low, &ImageHashMap::default(), &at, &[]), None);
}

#[test]
fn a_frame_building_helper_is_not_a_purge_and_hides_the_caller_sp() {
    // `__EH_prolog3`: строит кадр вызывающего — SP из памяти.
    let helper = lift(|a| {
        a.push(eax).unwrap();
        a.sub(esp, dword_ptr(esp + 0xC)).unwrap();
        a.ret().unwrap();
    });
    assert_eq!(vect_analysis::stack_effect(&helper), vect_analysis::StackEffect::Reshapes);
    assert_eq!(vect_analysis::stack_purge(&helper), None, "its ret is not a purge");
    // Вызывающий: `push 10h; call helper; push 1; call ecx; ret`. Без отметки
    // `ret` «доказал» бы снятие `call ecx` из выдуманного баланса.
    let caller = lift(|a| {
        a.push(0x10u32).unwrap();
        a.call(dword_ptr(0x40_3000u32)).unwrap();
        a.push(1u32).unwrap();
        a.call(ecx).unwrap();
        a.ret().unwrap();
    });
    let at = calls(&caller);
    let got = infer_call_purges(&caller, &ImageHashMap::default(), &at[1..], &at[..1]);
    assert!(
        got.as_ref().is_none_or(|g| g.proven_purges().next().is_none()),
        "nothing is proven past a frame builder: {got:?}"
    );
}

#[test]
fn leave_and_pops_are_not_frame_building() {
    let f = lift(|a| {
        a.push(ebp).unwrap();
        a.mov(ebp, esp).unwrap();
        a.push(esi).unwrap();
        a.pop(esi).unwrap();
        a.leave().unwrap();
        a.ret_1(4).unwrap();
    });
    assert_eq!(vect_analysis::stack_effect(&f), vect_analysis::StackEffect::Purge(4));
}

#[test]
fn a_merge_that_never_reaches_a_return_does_not_bind_sp() {
    // Два пути входят в общий блок отказа с разным SP: компилятор стек перед
    // вызовом, который не возвращается, не выравнивает. `call [X]` — cdecl
    // без очистки; прежде слияние «доказывало» ему снятие 4.
    let low = lift(|a| {
        let mut ret = a.create_label();
        let mut fail = a.create_label();
        a.test(eax, eax).unwrap();
        a.jz(ret).unwrap();
        a.test(ecx, ecx).unwrap();
        a.jz(fail).unwrap();
        a.push(1u32).unwrap();
        a.call(dword_ptr(0x40_3000u32)).unwrap();
        a.jmp(fail).unwrap();
        a.set_label(&mut ret).unwrap();
        a.ret().unwrap();
        a.set_label(&mut fail).unwrap();
        a.call(dword_ptr(0x40_3004u32)).unwrap();
        // Без `ret`: вечный цикл, как за `call` отказа без модели noreturn.
        let mut spin = a.create_label();
        a.set_label(&mut spin).unwrap();
        a.jmp(spin).unwrap();
    });
    let at = calls(&low);
    let got = infer_call_purges(&low, &ImageHashMap::default(), &at, &[]);
    assert!(
        got.as_ref().is_none_or(|g| g.proven_purges().next().is_none()),
        "no equation binds the calls: {got:?}"
    );
}

/// Хвосты функции, свидетели её снятия ([`vect_analysis::own_exits`]): только
/// переходы с SP входа, доказанно. `lstop` (`lua-x86-O2` `0x422e00`):
/// вызов, очищенный `add esp, 10h` от входа, запись в свой слот аргумента и
/// `jmp luaL_error` — SP у перехода входной.
#[test]
fn a_tail_after_a_cleaned_call_witnesses_the_purge() {
    let low = lift(|a| {
        a.push(0u32).unwrap();
        a.push(0u32).unwrap();
        a.push(0u32).unwrap();
        a.push(dword_ptr(esp + 0x10)).unwrap();
        a.call(ecx).unwrap();
        a.add(esp, 0x10).unwrap();
        a.mov(dword_ptr(esp + 8), 0x43_00B4u32).unwrap();
        a.jmp(0x40_2000u64).unwrap();
    });
    let exits = vect_analysis::own_exits(&low, &|t| t == ORIGIN);
    assert_eq!(exits.tails, vec![0x40_2000]);
    assert_eq!(exits.rets, vect_analysis::OwnRets::Absent);
}

/// `push x; jmp g` снимает со стека вызывающего на 4 меньше, чем `g`, — не
/// свидетель; переход после вызова, чьё снятие не доказано (`call ecx` без
/// очистки: `stdcall` или `cdecl`?), — тоже.
#[test]
fn an_unbalanced_or_unproven_tail_is_no_witness() {
    let pushed = lift(|a| {
        a.push(1u32).unwrap();
        a.jmp(0x40_2000u64).unwrap();
    });
    assert!(vect_analysis::own_exits(&pushed, &|t| t == ORIGIN).tails.is_empty());
    let unproven = lift(|a| {
        a.push(1u32).unwrap();
        a.call(ecx).unwrap();
        a.jmp(0x40_2000u64).unwrap();
    });
    assert!(vect_analysis::own_exits(&unproven, &|t| t == ORIGIN).tails.is_empty());
}

/// `ret 4` на одном пути и `ret 8` на другом — разногласие, а не «не
/// прочесть» ([`vect_analysis::OwnRets`]).
#[test]
fn disagreeing_own_returns_are_told_apart() {
    let low = lift(|a| {
        let mut other = a.create_label();
        a.test(eax, eax).unwrap();
        a.jz(other).unwrap();
        a.ret_1(4).unwrap();
        a.set_label(&mut other).unwrap();
        a.ret_1(8).unwrap();
    });
    let exits = vect_analysis::own_exits(&low, &|_| true);
    assert_eq!(exits.rets, vect_analysis::OwnRets::Disagree);
}
