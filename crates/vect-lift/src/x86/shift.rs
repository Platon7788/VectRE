use iced_x86::{Instruction, Mnemonic};
use vect_ir::{OpCode, Varnode};

use super::operand::{Emitter, read_operand, write_operand};
use super::regfile::{CF, OF, PF, SF, ZF};
use crate::LiftError;

/// Смешать два кандидата в `flag` по предикатам, которые в сумме дают
/// единицу: `flag = a_val * a_pred + b_val * b_pred`.
///
/// IR не умеет ветвиться внутри инструкции, поэтому выбор между «новым» и
/// «старым» значением флага — умножение на предикат, а не `if`. Один и тот же
/// варнод может быть входом и выходом: обе операции `IntMult` читают его
/// раньше, чем финальный `IntOr` в него запишет.
pub(super) fn mux_flag(
    e: &mut Emitter<'_>,
    flag: Varnode,
    a_val: Varnode,
    a_pred: Varnode,
    b_val: Varnode,
    b_pred: Varnode,
) {
    let ta = e.temp(1);
    let tb = e.temp(1);
    e.binary(OpCode::IntMult, ta, a_val, a_pred);
    e.binary(OpCode::IntMult, tb, b_val, b_pred);
    e.binary(OpCode::IntOr, flag, ta, tb);
}

/// Бит `index` значения как однобайтовый предикат.
fn bit_of(e: &mut Emitter<'_>, v: Varnode, index: u64) -> Varnode {
    let shifted = e.temp(v.size);
    e.binary(OpCode::IntRight, shifted, v, Varnode::constant(index, v.size));
    let low = e.temp(1);
    e.binary(OpCode::SubPiece, low, shifted, Varnode::constant(0, 1));
    let bit = e.temp(1);
    e.binary(OpCode::IntAnd, bit, low, Varnode::constant(1, 1));
    bit
}

/// Старший бит значения как однобайтовый предикат.
pub(super) fn msb_of(e: &mut Emitter<'_>, v: Varnode) -> Varnode {
    bit_of(e, v, u64::from(v.size) * 8 - 1)
}

/// Маска счётчика сдвига и поворота: шесть бит для восьмибайтового
/// операнда, пять для всех остальных.
fn count_mask(size: u16) -> u64 {
    if size == 8 { 0x3F } else { 0x1F }
}

/// Счётчик, приведённый к ширине операнда и замаскированный.
///
/// Общий для сдвигов и поворотов: маска у них одна, и одна же семантика
/// нуля после маски — «флаги не тронуты». Различаются они тем, что делают
/// со счётчиком дальше.
fn masked_count(e: &mut Emitter<'_>, raw_count: Varnode, size: u16) -> Varnode {
    let narrowed = e.temp(size);
    if raw_count.size == size {
        e.unary(OpCode::Copy, narrowed, raw_count);
    } else {
        e.unary(OpCode::IntZExt, narrowed, raw_count);
    }
    let count = e.temp(size);
    e.binary(OpCode::IntAnd, count, narrowed, Varnode::constant(count_mask(size), size));
    count
}

impl super::X86Lifter {
    pub(super) fn lift_shift(
        &self,
        insn: &Instruction,
        out: &mut vect_ir::FuncIr,
    ) -> Result<(), LiftError> {
        let ptr = self.pointer_size_inner();
        let bits = self.bits_inner();
        let mut e = Emitter::new(out, insn.ip());
        let m = insn.mnemonic();

        let a = read_operand(&mut e, insn, 0, ptr)?;
        let raw_count = read_operand(&mut e, insn, 1, ptr)?;
        let count = masked_count(&mut e, raw_count, a.size);

        let result = e.temp(a.size);
        let code = match m {
            Mnemonic::Shl => OpCode::IntLeft,
            Mnemonic::Shr => OpCode::IntRight,
            Mnemonic::Sar => OpCode::IntSRight,
            other => return Err(LiftError::Unsupported(format!("{other:?}"))),
        };
        e.binary(code, result, a, count);

        // Последний выдвинутый бит становится CF. Для влево это бит
        // `width - count`, для вправо — `count - 1`.
        let cf_bit = e.temp(a.size);
        match m {
            Mnemonic::Shl => {
                let width = Varnode::constant(u64::from(a.size) * 8, a.size);
                let from = e.temp(a.size);
                e.binary(OpCode::IntSub, from, width, count);
                e.binary(OpCode::IntRight, cf_bit, a, from);
            }
            _ => {
                let from = e.temp(a.size);
                e.binary(OpCode::IntSub, from, count, Varnode::constant(1, a.size));
                let shifted = e.temp(a.size);
                e.binary(
                    if m == Mnemonic::Sar { OpCode::IntSRight } else { OpCode::IntRight },
                    shifted,
                    a,
                    from,
                );
                e.unary(OpCode::Copy, cf_bit, shifted);
            }
        }
        let cf_value = e.temp(1);
        let low = e.temp(1);
        e.binary(OpCode::SubPiece, low, cf_bit, Varnode::constant(0, 1));
        e.binary(OpCode::IntAnd, cf_value, low, Varnode::constant(1, 1));

        // Сдвиг на ноль не трогает ни одного флага — архитектура формулирует
        // это без исключений («if the count is 0, the flags are not
        // affected»), не только для CF. Оракул подтвердил это на практике:
        // первая версия этого файла считала CF условно, а ZF/SF/PF безусловно
        // от результата, и `shl rax, 64` (счётчик маскируется в ноль) разошлась
        // по PF — лифтер пересчитал чётность результата, хотя маска обнулила
        // сдвиг и настоящий процессор флаг не тронул. Поэтому предикат общий,
        // и под ним — все шесть флагов, а не только перенос.
        let nonzero = e.temp(1);
        e.binary(OpCode::IntNotEqual, nonzero, count, Varnode::constant(0, a.size));
        let not_nonzero = e.temp(1);
        e.unary(OpCode::BoolNot, not_nonzero, nonzero);

        // CF: новое значение при ненулевом счётчике, иначе прежнее.
        mux_flag(&mut e, CF, cf_value, nonzero, CF, not_nonzero);

        // OF при сдвиге ровно на единицу архитектура определяет — и определяет
        // по-своему для каждой из трёх инструкций. Обнулять его и здесь, как
        // делала первая редакция, значит расходиться с процессором на всяком
        // `shl`/`shr` на единицу, где условие выполняется. Ревью нашло это,
        // посмотрев в эмулятор, а не в тесты: единственный тест со счётчиком
        // один проходил по совпадению — у его операнда оба старших бита
        // нулевые.
        //
        // При счётчике больше единицы архитектура OF не задаёт — и он не
        // пишется вовсе: прежнее значение проходит через `mux_flag`, точно
        // как у поворотов ниже. При нулевом счётчике он остаётся прежним по
        // той же общей причине, что и все прочие флаги, — отдельного
        // случая для нуля здесь нет: и «не единица», и «ноль» ведут к одному
        // и тому же исходу «не писать», так что выбор — из двух, а не из
        // трёх.
        let is_one = e.temp(1);
        e.binary(OpCode::IntEqual, is_one, count, Varnode::constant(1, a.size));
        let not_one = e.temp(1);
        e.unary(OpCode::BoolNot, not_one, is_one);

        let of_at_one = e.temp(1);
        match m {
            // Старший бит результата в XOR с перенесённым — то же самое, что
            // «старшие два бита исходного различаются».
            Mnemonic::Shl => {
                let msb_res = msb_of(&mut e, result);
                e.binary(OpCode::IntXor, of_at_one, msb_res, cf_value);
            }
            // Старший бит исходного значения.
            Mnemonic::Shr => {
                let msb_a = msb_of(&mut e, a);
                e.unary(OpCode::Copy, of_at_one, msb_a);
            }
            // У `sar` OF ноль при любом счётчике — это точное правило, а не
            // приближение.
            _ => e.unary(OpCode::Copy, of_at_one, Varnode::constant(0, 1)),
        }

        // OF определён только при счётчике-единице; при большем SDM его не
        // задаёт — и он не пишется: прежнее значение остаётся, как у
        // поворотов. Первая редакция обнуляла его, потому что так делал
        // remu64, — тюнинг под эмулятор, а не под архитектуру.
        mux_flag(&mut e, OF, of_at_one, is_one, OF, not_one);

        // AF после сдвига не определён — и не пишется вовсе.

        // ZF/SF/PF считает общий `alu_result_flags`, который пишет прямо в
        // регистры флагов, — поэтому старые значения снимаются заранее, а
        // после вызова записанные им «новые» смешиваются со снятыми по тому
        // же предикату.
        let old_zf = e.temp(1);
        let old_sf = e.temp(1);
        let old_pf = e.temp(1);
        e.unary(OpCode::Copy, old_zf, ZF);
        e.unary(OpCode::Copy, old_sf, SF);
        e.unary(OpCode::Copy, old_pf, PF);

        super::alu_result_flags(&mut e, result);

        mux_flag(&mut e, ZF, ZF, nonzero, old_zf, not_nonzero);
        mux_flag(&mut e, SF, SF, nonzero, old_sf, not_nonzero);
        mux_flag(&mut e, PF, PF, nonzero, old_pf, not_nonzero);

        write_operand(&mut e, insn, 0, result, ptr, bits)
    }

    /// `rol`, `ror`, `rcl`, `rcr`.
    ///
    /// Поворот трогает только CF и OF: SF, ZF, AF и PF архитектура оставляет
    /// прежними при любом счётчике («The SF, ZF, AF, and PF flags are not
    /// affected»), поэтому `alu_result_flags` здесь не зовётся — он бы их
    /// пересчитал от результата, и оракул разошёлся бы по PF на первом же
    /// состоянии.
    ///
    /// Счётчик проходит два правила. Первое — маска ширины, та же, что у
    /// сдвигов. Второе — модуль: ширина в битах для `rol`/`ror`, ширина плюс
    /// единица для `rcl`/`rcr`, где в кольцо входит и CF. Флаги смотрят на
    /// счётчик после маски, а не после модуля: `ror ax, 16` оставляет
    /// значение прежним, но CF пишет, а `ror rax, 64` — маска даёт ноль — не
    /// трогает ничего. Для r32 и r64 оба правила `rol`/`ror` совпадают, и
    /// разница видна только на r8 и r16.
    ///
    /// Инвариант: `CF` читается до того, как в него что-то записано. У
    /// `rcl`/`rcr` старый перенос — часть значения, а у `rol` новый перенос
    /// — часть OF; первой же операцией снимается однобайтовая копия старого,
    /// и ниже читается только она.
    pub(super) fn lift_rotate(
        &self,
        insn: &Instruction,
        out: &mut vect_ir::FuncIr,
    ) -> Result<(), LiftError> {
        let ptr = self.pointer_size_inner();
        let bits = self.bits_inner();
        let mut e = Emitter::new(out, insn.ip());
        let m = insn.mnemonic();

        let old_cf = e.temp(1);
        e.unary(OpCode::Copy, old_cf, CF);

        let a = read_operand(&mut e, insn, 0, ptr)?;
        let raw_count = read_operand(&mut e, insn, 1, ptr)?;
        let count = masked_count(&mut e, raw_count, a.size);
        let w = u64::from(a.size) * 8;

        let result = e.temp(a.size);
        let of_at_one = e.temp(1);
        let cf_value = match m {
            Mnemonic::Rol | Mnemonic::Ror => {
                // Модуль ширины — степень двойки, то есть маска `w − 1`. Для
                // четырёх и восьми байт она совпадает с маской счётчика, и
                // вторая операция была бы тождеством.
                let n = if w - 1 == count_mask(a.size) {
                    count
                } else {
                    let n = e.temp(a.size);
                    e.binary(OpCode::IntAnd, n, count, Varnode::constant(w - 1, a.size));
                    n
                };
                // Поворот — пара сдвигов навстречу. При `n = 0` встречный
                // сдвиг — на всю ширину, и в семантике `IntRight`/`IntLeft`
                // это ноль, а не мусор: результат равен исходному.
                let back = e.temp(a.size);
                e.binary(OpCode::IntSub, back, Varnode::constant(w, a.size), n);
                let (left_by, right_by) = if m == Mnemonic::Rol { (n, back) } else { (back, n) };
                let left = e.temp(a.size);
                e.binary(OpCode::IntLeft, left, a, left_by);
                let right = e.temp(a.size);
                e.binary(OpCode::IntRight, right, a, right_by);
                e.binary(OpCode::IntOr, result, left, right);

                // CF — бит, который перешёл через край: младший результата
                // для `rol`, старший для `ror`. OF при единице: для влево —
                // старший бит результата против CF, для вправо — два старших
                // бита результата между собой.
                let msb = msb_of(&mut e, result);
                if m == Mnemonic::Rol {
                    let lsb = bit_of(&mut e, result, 0);
                    e.binary(OpCode::IntXor, of_at_one, msb, lsb);
                    lsb
                } else {
                    let below = bit_of(&mut e, result, w - 2);
                    e.binary(OpCode::IntXor, of_at_one, msb, below);
                    msb
                }
            }
            Mnemonic::Rcl | Mnemonic::Rcr => {
                // Кольцо из `w + 1` бит: старый CF над значением. Ширины
                // варнодов — байты, поэтому кольцо живёт в `2w` байтах; для
                // восьмибайтового операнда это шестнадцать, и интерпретатор их
                // держит. Счётчик — по модулю `w + 1`, а это не степень
                // двойки: отсюда `IntRem`, а не маска.
                let wide = a.size * 2;
                let ring = w + 1;
                let n = e.temp(a.size);
                e.binary(OpCode::IntRem, n, count, Varnode::constant(ring, a.size));
                let n2 = e.temp(wide);
                e.unary(OpCode::IntZExt, n2, n);
                let back = e.temp(wide);
                e.binary(OpCode::IntSub, back, Varnode::constant(ring, wide), n2);

                let a2 = e.temp(wide);
                e.unary(OpCode::IntZExt, a2, a);
                let cf2 = e.temp(wide);
                e.unary(OpCode::IntZExt, cf2, old_cf);
                let cf_on_top = e.temp(wide);
                e.binary(OpCode::IntLeft, cf_on_top, cf2, Varnode::constant(w, wide));
                let x = e.temp(wide);
                e.binary(OpCode::IntOr, x, a2, cf_on_top);

                // Та же пара встречных сдвигов, что и без переноса, только в
                // кольце. Маски `2^(w+1) − 1` здесь нет, и не по забывчивости:
                // выше бита `w` в `rotated` остаётся мусор от левого сдвига,
                // но ниже читаются только младшие `w` бит (результат) и сам
                // бит `w` (CF), а в него сверху ничего не приходит — правый
                // сдвиг на `w + 1 − n` не дотягивает до него ни при каком
                // `n`. Маска чистила бы биты, которых никто не смотрит, а для
                // `w = 64` её ещё и не выразить константой.
                let (left_by, right_by) = if m == Mnemonic::Rcl { (n2, back) } else { (back, n2) };
                let left = e.temp(wide);
                e.binary(OpCode::IntLeft, left, x, left_by);
                let right = e.temp(wide);
                e.binary(OpCode::IntRight, right, x, right_by);
                let rotated = e.temp(wide);
                e.binary(OpCode::IntOr, rotated, left, right);
                e.binary(OpCode::SubPiece, result, rotated, Varnode::constant(0, 1));

                // CF — то, что оказалось над значением: при `n = 0` (полный
                // оборот кольца, `rcl ax, 17`) это прежний CF, и он же
                // вернётся в регистр — как и должно.
                let cf = bit_of(&mut e, rotated, w);
                let msb = msb_of(&mut e, result);
                if m == Mnemonic::Rcl {
                    e.binary(OpCode::IntXor, of_at_one, msb, cf);
                } else {
                    let below = bit_of(&mut e, result, w - 2);
                    e.binary(OpCode::IntXor, of_at_one, msb, below);
                }
                cf
            }
            other => return Err(LiftError::Unsupported(format!("{other:?}"))),
        };

        // Нулевой счётчик после маски не трогает ни одного флага — то же
        // правило, что у сдвигов, и тот же приём: выбор предикатом, а не
        // ветвлением.
        let nonzero = e.temp(1);
        e.binary(OpCode::IntNotEqual, nonzero, count, Varnode::constant(0, a.size));
        let not_nonzero = e.temp(1);
        e.unary(OpCode::BoolNot, not_nonzero, nonzero);
        mux_flag(&mut e, CF, cf_value, nonzero, old_cf, not_nonzero);

        // OF определён только при счётчике-единице; при любом другом — не
        // определён, и эта машина оставляет его прежним, а не обнуляет: с
        // A2c у сдвигов то же самое, так что противопоставлять здесь больше
        // нечему — «не определён» и «не тронут» сливаются в один исход что
        // тут, что там, и выбор — из двух, а не из трёх. Единица после
        // маски — ненулевой счётчик, так что отдельного предиката
        // «ненулевой» этому флагу не нужно.
        let is_one = e.temp(1);
        e.binary(OpCode::IntEqual, is_one, count, Varnode::constant(1, a.size));
        let not_one = e.temp(1);
        e.unary(OpCode::BoolNot, not_one, is_one);
        mux_flag(&mut e, OF, of_at_one, is_one, OF, not_one);

        write_operand(&mut e, insn, 0, result, ptr, bits)
    }

    /// `shrd dst, src, count` / `shld dst, src, count`: сдвиг `dst` с
    /// затягиванием битов из `src`. Счётчик — по маске ширины, как у сдвигов;
    /// ноль после маски — ничего не пишется. `CF` — последний вытолкнутый
    /// бит `dst`; `OF` — только при единице (иначе не пишется); `AF` — не
    /// пишется никогда; `ZF`/`SF`/`PF` — по результату.
    ///
    /// Для 16-битных форм счётчик больше ширины SDM оставляет неопределённым
    /// — результат здесь вычисляется как для маскированного, оракул таких
    /// счётчиков не генерирует.
    ///
    /// Инвариант чтения-до-записи: `dst`, `src` и `raw_count` читаются
    /// раньше любой записи, старшие биты `dst` снимаются в `msb_dst` до того,
    /// как `write_operand` тронет приёмник, а старые `ZF`/`SF`/`PF` — до
    /// того, как `alu_result_flags` их перепишет.
    pub(super) fn lift_double_shift(
        &self,
        insn: &Instruction,
        out: &mut vect_ir::FuncIr,
    ) -> Result<(), LiftError> {
        let ptr = self.pointer_size_inner();
        let bits = self.bits_inner();
        let mut e = Emitter::new(out, insn.ip());
        let m = insn.mnemonic();

        let dst = read_operand(&mut e, insn, 0, ptr)?;
        let src = read_operand(&mut e, insn, 1, ptr)?;
        if src.size != dst.size {
            return Err(LiftError::Unsupported(format!(
                "{m:?}: ширины операндов {} и {} разошлись",
                dst.size, src.size
            )));
        }
        let raw_count = read_operand(&mut e, insn, 2, ptr)?;
        let count = masked_count(&mut e, raw_count, dst.size);
        let w = u64::from(dst.size) * 8;
        let width = Varnode::constant(w, dst.size);

        // Встречный сдвиг на `w − count`; при `count = 0` это сдвиг на всю
        // ширину — ноль по семантике `IntLeft`/`IntRight`, и результат
        // равен `dst` (он всё равно не пишется: см. `nonzero` ниже).
        let back = e.temp(dst.size);
        e.binary(OpCode::IntSub, back, width, count);
        let own = e.temp(dst.size);
        let borrowed = e.temp(dst.size);
        let cf_bit = e.temp(dst.size);
        match m {
            Mnemonic::Shrd => {
                e.binary(OpCode::IntRight, own, dst, count);
                e.binary(OpCode::IntLeft, borrowed, src, back);
                // Последний вытолкнутый — бит `count − 1` исходного dst.
                let from = e.temp(dst.size);
                e.binary(OpCode::IntSub, from, count, Varnode::constant(1, dst.size));
                e.binary(OpCode::IntRight, cf_bit, dst, from);
            }
            Mnemonic::Shld => {
                e.binary(OpCode::IntLeft, own, dst, count);
                e.binary(OpCode::IntRight, borrowed, src, back);
                // Последний вытолкнутый — бит `w − count` исходного dst.
                e.binary(OpCode::IntRight, cf_bit, dst, back);
            }
            other => return Err(LiftError::Unsupported(format!("{other:?}"))),
        }
        let result = e.temp(dst.size);
        e.binary(OpCode::IntOr, result, own, borrowed);
        let cf_value = bit_of(&mut e, cf_bit, 0);

        let nonzero = e.temp(1);
        e.binary(OpCode::IntNotEqual, nonzero, count, Varnode::constant(0, dst.size));
        let not_nonzero = e.temp(1);
        e.unary(OpCode::BoolNot, not_nonzero, nonzero);
        let is_one = e.temp(1);
        e.binary(OpCode::IntEqual, is_one, count, Varnode::constant(1, dst.size));
        let not_one = e.temp(1);
        e.unary(OpCode::BoolNot, not_one, is_one);

        mux_flag(&mut e, CF, cf_value, nonzero, CF, not_nonzero);

        // OF при единице — «знак изменился»: старший бит результата против
        // старшего бита исходного dst, одной формулой для обоих направлений,
        // ровно как в SDM. Это и есть смена знака приёмника, а у `shrd`
        // старший бит результата — младший бит src, затянутый наверх. Одно
        // время эта машина считала `shrd` иначе (различие старших битов dst и
        // src), подгоняясь под remu64, — но железо, измеренное на хосте
        // (ruling R5), даёт именно смену знака, а ошибался remu64: его
        // `execute_shrd` сравнивал старший бит src вместо старшего бита
        // результата. remu64 исправлен в A2c, формула здесь вернулась к SDM.
        let msb_res = msb_of(&mut e, result);
        let msb_dst = msb_of(&mut e, dst);
        let of_at_one = e.temp(1);
        e.binary(OpCode::IntXor, of_at_one, msb_res, msb_dst);
        mux_flag(&mut e, OF, of_at_one, is_one, OF, not_one);

        // AF после двойного сдвига не определён — и не пишется вовсе.

        // ZF/SF/PF — по результату при ненулевом счётчике, иначе прежние;
        // старые снимаются до `alu_result_flags`, как у обычного сдвига.
        let old_zf = e.temp(1);
        let old_sf = e.temp(1);
        let old_pf = e.temp(1);
        e.unary(OpCode::Copy, old_zf, ZF);
        e.unary(OpCode::Copy, old_sf, SF);
        e.unary(OpCode::Copy, old_pf, PF);
        super::alu_result_flags(&mut e, result);
        mux_flag(&mut e, ZF, ZF, nonzero, old_zf, not_nonzero);
        mux_flag(&mut e, SF, SF, nonzero, old_sf, not_nonzero);
        mux_flag(&mut e, PF, PF, nonzero, old_pf, not_nonzero);

        // Приёмник при нулевом счётчике получает себя же — наблюдаемо то же,
        // что «не тронут», и даёт `write_operand` применить правило верха.
        let chosen = super::data::select(&mut e, nonzero, result, dst);
        write_operand(&mut e, insn, 0, chosen, ptr, bits)
    }
}
