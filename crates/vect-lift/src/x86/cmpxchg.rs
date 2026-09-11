//! `cmpxchg`, `cmpxchg8b`, `cmpxchg16b`: сравнение с аккумулятором и запись
//! по исходу — без ветвления, через `select`, как `cmovcc`.
//!
//! `cmpxchg r/m, r`: флаги — полная формула `cmp acc, dst`, все шесть
//! определены. При равенстве `dst = src`, иначе — по документации SDM про
//! заблокированное чтение-запись — `dst = dst`: настоящая запись назад того
//! же значения, нужная шине памяти для атомарности locked-цикла.
//!
//! Но это верно только для памяти. Для регистровой формы измерено `asm!` на
//! хосте (`cmpxchg ecx, edx` с заведомым несовпадением): верх `rcx` при
//! несовпадении остаётся точно таким, каким был, — записи не происходит
//! вовсе, не только по содержимому, но и по обнулению верха, которое дала
//! бы настоящая запись 32-битного имени в 64-битном режиме. У формы без
//! памяти писать через шину нечего, и мнимая «запись того же значения»,
//! которую подразумевает документация про блокировку, для неё не
//! происходит. Поэтому для 32-битного регистрового приёмника в 64-битном
//! режиме — тот же приём, что у аккумулятора ниже: выбор в полной ширине
//! общего регистра между расширенным нулями источником (равенство —
//! настоящая запись) и нетронутым исходным значением (неравенство —
//! записи не было). Для памяти и для прочих ширин записывать безусловно
//! безопасно: обнулять там нечего, и «записать то же самое» неотличимо от
//! «не писать».
//!
//! Аккумулятор — по SDM пишется только в ветке неравенства
//! («accumulator = TEMP»); в ветке равенства его не пишут вовсе. Разница не
//! умозрительная: измерено на хосте и подтверждено remu64 — `cmpxchg [m32],
//! r32` при равенстве оставляет верх `rax` как был, а при неравенстве кладёт
//! в `eax` прочитанное с обнулением верха, как любая запись 32-битного имени
//! в 64-битном режиме. Безветвенно «не писать» выражается тем же приёмом,
//! что и у приёмника-регистра: выбор между тем, что уже лежит в полном
//! регистре, и новым значением, расширенным до той же ширины, — для
//! 32-битной формы в 64-битном режиме в восемь байт, иначе в ширину самого
//! аккумулятора.
//!
//! Когда приёмник — сам аккумулятор (`cmpxchg eax, ecx`), сравнение
//! вырождается в тождество: `old` — снимок приёмника, взятый до всякой
//! записи, и он же и есть предыдущее значение аккумулятора, так что `ZF`
//! обязан быть единицей. Запись приёмника в этом случае — реальная запись
//! (ветка равенства всегда берёт верх), и она уже кладёт в регистр верное
//! итоговое значение с обнулением верха; позднейший выбор для аккумулятора
//! читает уже записанное туда же и лишь подтверждает то же самое значение.
//!
//! `cmpxchg8b m64` / `cmpxchg16b m128`: `edx:eax` (`rdx:rax`) против `[m]`;
//! при равенстве `[m] = ecx:ebx`, иначе `edx:eax = [m]`. Пишется только
//! `ZF` — прочие пять флагов SDM оставляет незатронутыми, и лифтер их не
//! трогает вовсе, поэтому они и остаются тем, чем были. Пара собирается
//! `Piece` и раздаётся `SubPiece`; ровно то же правило «пишем только когда
//! пишем», что у одиночного `cmpxchg`, применяется к `cmpxchg8b` в
//! 64-битном режиме: имена в паре — 32-битные `edx:eax`, и при равенстве
//! процессор их не трогает, а при неравенстве обычная запись обнулила бы
//! верх `rdx`/`rax`. `cmpxchg16b` этой поправки не просит — там имена сами
//! по себе восьмибайтовые, и обнулять для них нечего.

use iced_x86::{Instruction, Mnemonic, Register};
use vect_ir::{Op, OpCode, Varnode};

use super::alu::{alu_result_flags, aux_flag};
use super::data::select;
use super::operand::{Emitter, effective_address, read_operand, read_place, write_place};
use super::regfile::{self, CF, OF, ZF};
use crate::LiftError;

impl super::X86Lifter {
    pub(super) fn lift_cmpxchg(
        &self,
        insn: &Instruction,
        out: &mut vect_ir::FuncIr,
    ) -> Result<(), LiftError> {
        match insn.mnemonic() {
            Mnemonic::Cmpxchg => self.cmpxchg(insn, out),
            Mnemonic::Cmpxchg8b | Mnemonic::Cmpxchg16b => self.cmpxchg_pair(insn, out),
            other => Err(LiftError::Unsupported(format!("{other:?}"))),
        }
    }

    fn cmpxchg(&self, insn: &Instruction, out: &mut vect_ir::FuncIr) -> Result<(), LiftError> {
        let ptr = self.pointer_size_inner();
        let bits = self.bits_inner();
        let mut e = Emitter::new(out, insn.ip());

        // Всё читается до всякой записи: приёмник вместе с адресом
        // (`read_place` считает адрес один раз), затем источник — он у
        // `cmpxchg` всегда регистр.
        let dst = read_place(&mut e, insn, 0, ptr)?;
        let src = read_operand(&mut e, insn, 1, ptr)?;
        let w = dst.value.size;
        if src.size != w {
            return Err(LiftError::Unsupported(format!(
                "{:?}: ширины операндов {w} и {} разошлись",
                insn.mnemonic(),
                src.size
            )));
        }
        let acc_name = match w {
            1 => Register::AL,
            2 => Register::AX,
            4 => Register::EAX,
            8 => Register::RAX,
            _ => return Err(LiftError::Unsupported(format!("{:?}: ширина {w}", insn.mnemonic()))),
        };
        let acc = regfile::varnode_of(acc_name).expect("аккумулятор есть в модели");
        let old = e.temp(w);
        e.unary(OpCode::Copy, old, dst.value);

        // Флаги `cmp acc, old` — все шесть определены, формула та же, что у
        // `sub`/`cmp` в `alu.rs`.
        let diff = e.temp(w);
        e.binary(OpCode::IntSub, diff, acc, old);
        e.binary(OpCode::IntLess, CF, acc, old);
        e.binary(OpCode::IntSBorrow, OF, acc, old);
        aux_flag(&mut e, acc, old, true);
        alu_result_flags(&mut e, diff);
        let eq = e.temp(1);
        e.unary(OpCode::Copy, eq, ZF);

        // Приёмник-регистр 32-битным именем в 64-битном режиме — особый
        // случай по той же причине, что и аккумулятор: измерено на хосте
        // (`cmpxchg ecx, edx`, гарантированное несовпадение) — при
        // несовпадении верх `rcx` остаётся, каким был, ни один байт назад
        // не кладётся. Это расходится с памятной формой и с тем, что
        // говорит SDM про заблокированное чтение-запись: там `DEST = TEMP`
        // на несовпадении — настоящий цикл записи, нужный шине для
        // атомарности, а у формы без памяти писать через шину нечего, и
        // повторная запись того же значения не происходит вовсе. Обычная
        // запись через `write_register` этого не знает и обнулила бы верх
        // безусловно, поэтому для этого случая — тот же приём с выбором в
        // полной ширине общего регистра, что и у аккумулятора.
        if bits == 64 && w == 4 && insn.op_kind(0) == iced_x86::OpKind::Register {
            let full_dst = Varnode::reg(dst.value.offset, 8);
            let src_wide = e.temp(8);
            e.unary(OpCode::IntZExt, src_wide, src);
            let chosen = select(&mut e, eq, src_wide, full_dst);
            e.unary(OpCode::Copy, full_dst, chosen);
        } else {
            // Память или ширина без риска обнуления верха: приёмник — всегда,
            // при равенстве источник, иначе то, что там было. Для памяти это
            // и есть «записать назад прочитанное» из документации SDM про
            // заблокированное чтение-запись.
            let new_dst = select(&mut e, eq, src, old);
            write_place(&mut e, insn, 0, &dst, new_dst, ptr, bits)?;
        }

        // Аккумулятор — при неравенстве получает `old`, при равенстве
        // остаётся каким был, включая верх `rax` у 32-битной формы: выбор
        // идёт в полной ширине общего регистра, а не в ширине операнда,
        // чтобы обнуление верха применялось только тогда, когда запись
        // реально происходит.
        if bits == 64 && w == 4 {
            let full = Varnode::reg(acc.offset, 8);
            let old_wide = e.temp(8);
            e.unary(OpCode::IntZExt, old_wide, old);
            let chosen = select(&mut e, eq, full, old_wide);
            e.unary(OpCode::Copy, full, chosen);
        } else {
            let chosen = select(&mut e, eq, acc, old);
            e.unary(OpCode::Copy, acc, chosen);
        }
        Ok(())
    }

    fn cmpxchg_pair(&self, insn: &Instruction, out: &mut vect_ir::FuncIr) -> Result<(), LiftError> {
        let ptr = self.pointer_size_inner();
        let bits = self.bits_inner();
        let mut e = Emitter::new(out, insn.ip());
        let half: u16 = if insn.mnemonic() == Mnemonic::Cmpxchg8b { 4 } else { 8 };
        let (ax, dx, bx, cx) = if half == 4 {
            (Register::EAX, Register::EDX, Register::EBX, Register::ECX)
        } else {
            (Register::RAX, Register::RDX, Register::RBX, Register::RCX)
        };
        let name = |r: Register| regfile::varnode_of(r).expect("общий регистр есть в модели");

        // Операнд всегда один и это память: адрес, память по нему и обе
        // половины обеих пар читаются до всякой записи.
        let addr = effective_address(&mut e, insn, ptr)?;
        let mem = e.temp(half * 2);
        e.unary(OpCode::Load, mem, addr);
        let expect = e.temp(half * 2);
        e.binary(OpCode::Piece, expect, name(dx), name(ax));
        let replacement = e.temp(half * 2);
        e.binary(OpCode::Piece, replacement, name(cx), name(bx));

        e.binary(OpCode::IntEqual, ZF, expect, mem);
        let eq = e.temp(1);
        e.unary(OpCode::Copy, eq, ZF);

        // Память — всегда, тем же приёмом, что у `cmpxchg`: при неравенстве
        // назад ложится то же, что было прочитано.
        let new_mem = select(&mut e, eq, replacement, mem);
        e.push(Op::new(OpCode::Store, &[addr, new_mem]));

        let mem_lo = e.temp(half);
        let mem_hi = e.temp(half);
        e.binary(OpCode::SubPiece, mem_lo, mem, Varnode::constant(0, 1));
        e.binary(OpCode::SubPiece, mem_hi, mem, Varnode::constant(u64::from(half), 1));

        if bits == 64 && half == 4 {
            // `cmpxchg8b` в 64-битном режиме: имена пары — 32-битные, и
            // обычная запись обнулила бы верх `rax`/`rdx` в обеих ветках.
            // Процессор обнуляет его только тогда, когда запись реально
            // происходит — при неравенстве; при равенстве `edx:eax` не
            // трогает вовсе — измерено на хосте (`cmpxchg8b`, совпадение по
            // `[m]`: верхние половины `rdx`/`rax` сохранились в точности), а
            // не только по аналогии с одиночным `cmpxchg`. Поэтому тот же
            // приём — выбор в полной ширине общего регистра.
            let full_ax = Varnode::reg(name(ax).offset, 8);
            let full_dx = Varnode::reg(name(dx).offset, 8);
            let lo_wide = e.temp(8);
            let hi_wide = e.temp(8);
            e.unary(OpCode::IntZExt, lo_wide, mem_lo);
            e.unary(OpCode::IntZExt, hi_wide, mem_hi);
            let new_ax = select(&mut e, eq, full_ax, lo_wide);
            let new_dx = select(&mut e, eq, full_dx, hi_wide);
            e.unary(OpCode::Copy, full_ax, new_ax);
            e.unary(OpCode::Copy, full_dx, new_dx);
        } else {
            // 32-битный режим или `cmpxchg16b`: имена уже во всю ширину
            // общего регистра — обнулять нечего, обычная запись через
            // `write_register` верна как есть.
            let new_ax = select(&mut e, eq, name(ax), mem_lo);
            let new_dx = select(&mut e, eq, name(dx), mem_hi);
            super::operand::write_register(&mut e, ax, new_ax, bits)
                .expect("общий регистр есть в модели");
            super::operand::write_register(&mut e, dx, new_dx, bits)
                .expect("общий регистр есть в модели");
        }
        Ok(())
    }
}
