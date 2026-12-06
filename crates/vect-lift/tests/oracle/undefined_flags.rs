//! The handwritten differential oracle's undefined-flag policy.

use iced_x86::{Instruction, OpKind};
use remu64::Flags;

/// Флаги, которые архитектура оставляет неопределёнными после `insn`
/// (Intel SDM, том 2, раздел «Flags Affected» соответствующей инструкции).
///
/// Сравнивать их — тюнинг под внутренности эмулятора, не проверка
/// семантики: процессор в этих битах отдаёт то, что удобно его схеме, и
/// два разных процессора отдают разное. Лифтер их не пишет, и оракул за
/// них не спрашивает.
///
/// Таблица — рукописная и по SDM, а не `rflags_undefined()` из iced: список
/// исключений оракула должен быть перечислен там, где его читают, и
/// ручаться за него — читающий, а не чужая таблица. Аргумент — инструкция,
/// а не мнемоника, потому что у части инструкций неопределённость зависит
/// от операнда: у поворотов OF определён только при счётчике-единице.
pub(super) fn undefined_flags(insn: &Instruction) -> Flags {
    use iced_x86::Mnemonic as M;
    match insn.mnemonic() {
        // «The SF, ZF, AF, and PF flags are undefined.»
        M::Imul | M::Mul => Flags::PF | Flags::AF | Flags::ZF | Flags::SF,
        // «The CF, OF, SF, ZF, AF, and PF flags are undefined.»
        M::Div | M::Idiv => Flags::CF | Flags::PF | Flags::AF | Flags::ZF | Flags::SF | Flags::OF,
        // «The CF flag contains the value of the selected bit. The ZF flag
        // is unaffected. The OF, SF, AF, and PF flags are undefined.» CF —
        // тот бит, ради которого инструкция и существует; ZF не
        // неопределён, а нетронут, и это определённость: он обязан остаться
        // каким был, и сравнение с него это спросит. Первая редакция
        // исключала и ZF — цитата из SDM была искажена, и финальное ревью
        // это заметило; лифтер всё это время писал один CF.
        M::Bt | M::Bts | M::Btr | M::Btc => Flags::PF | Flags::AF | Flags::SF | Flags::OF,
        // SDM: CF tests zero input; ZF tests zero count. Compare both.
        M::Tzcnt | M::Lzcnt => Flags::PF | Flags::AF | Flags::SF | Flags::OF,
        // «The OF flag is affected only for single-bit rotates; it is
        // undefined for multi-bit rotates.» А при нулевом счётчике после
        // маски флаги не трогаются вовсе — OF в том числе, и это
        // определено. Поэтому OF исключается, только когда счётчик после
        // маски не ноль и не единица. Счётчик берётся из кодировки и
        // маскируется шириной операнда, как это делает процессор:
        // `ror rax, 64` — ноль, `ror eax, 33` — единица. У формы с `cl`
        // счётчик лежит в состоянии, и оракул не знает, что там, — OF у неё
        // не сравнивается никогда.
        //
        // Первая редакция исключала OF всюду, кроме литеральной единицы, и
        // пропускала лифтер, пишущий OF при нулевом счётчике: проверено
        // мутацией, а не предположено.
        M::Rol | M::Ror | M::Rcl | M::Rcr => {
            if insn.op1_kind() != OpKind::Immediate8 {
                return Flags::OF;
            }
            let width = match insn.op0_kind() {
                OpKind::Register => insn.op0_register().size(),
                _ => insn.memory_size().size(),
            };
            let mask = if width == 8 { 0x3F } else { 0x1F };
            match insn.immediate8() & mask {
                0 | 1 => Flags::empty(),
                _ => Flags::OF,
            }
        }
        // «The AF flag is undefined.» — для and/or/xor/test.
        M::And | M::Or | M::Xor | M::Test => Flags::AF,
        // «The OF flag is affected only for 1-bit shifts; otherwise, it is
        // undefined. … The AF flag is undefined.» — при ненулевом счётчике;
        // при нуле после маски флаги не тронуты, и это определено. Та же
        // форма, что у поворотов: счётчик из кодировки маскируется шириной;
        // у формы с `cl` счётчик в состоянии — OF и AF не сравниваются.
        M::Shl | M::Shr | M::Sar => {
            if insn.op1_kind() != OpKind::Immediate8 {
                return Flags::OF | Flags::AF;
            }
            let width = match insn.op0_kind() {
                OpKind::Register => insn.op0_register().size(),
                _ => insn.memory_size().size(),
            };
            let mask = if width == 8 { 0x3F } else { 0x1F };
            match insn.immediate8() & mask {
                0 => Flags::empty(),
                1 => Flags::AF,
                _ => Flags::OF | Flags::AF,
            }
        }
        // «If the count is 1, OF is set if a sign change occurred; otherwise
        // it is undefined. … AF is undefined» (при ненулевом счётчике).
        // Счётчик — операнд 2, маскируется шириной; у формы с `cl` он в
        // состоянии, и OF с AF не сравниваются никогда.
        M::Shrd | M::Shld => {
            if insn.op2_kind() != OpKind::Immediate8 {
                return Flags::OF | Flags::AF;
            }
            let width = match insn.op0_kind() {
                OpKind::Register => insn.op0_register().size(),
                _ => insn.memory_size().size(),
            };
            let mask = if width == 8 { 0x3F } else { 0x1F };
            match insn.immediate8() & mask {
                0 => Flags::empty(),
                1 => Flags::AF,
                _ => Flags::OF | Flags::AF,
            }
        }
        _ => Flags::empty(),
    }
}
