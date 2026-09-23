use iced_x86::{Instruction, OpKind};
use vect_ir::{FuncIr, Op, OpCode, Varnode};

use super::regfile;
use crate::LiftError;

/// Выдача операций с раздачей временных варнодов.
///
/// Существует потому, что почти каждая инструкция заводит промежуточные
/// величины, и раздавать им смещения вручную — верный способ переиспользовать
/// одно дважды.
pub struct Emitter<'a> {
    pub ir: &'a mut FuncIr,
    pub addr: u64,
    next_temp: u64,
}

impl<'a> Emitter<'a> {
    pub fn new(ir: &'a mut FuncIr, addr: u64) -> Self {
        Self { ir, addr, next_temp: 0 }
    }

    /// Свежий временный варнод указанного размера.
    ///
    /// Не шире шестнадцати байт: это ширина xmm, самой широкой величины,
    /// которую стадия вообще носит, и ширина шага ниже.
    pub fn temp(&mut self, size: u16) -> Varnode {
        // Шаг в 16 байт, чтобы соседние временные никогда не перекрывались,
        // какой бы ширины ни были, — «какой бы» здесь значит «до шага
        // включительно», и это не само собой разумеется: временный в
        // семнадцать байт лёг бы на первый байт соседа, и ни одна проверка
        // ниже по течению этого не заметила бы — интерпретатор честно
        // прочитал бы затёртое. Поэтому инвариант сказан здесь, где он
        // живёт, а не полагается на то, что все вызывающие его помнят.
        debug_assert!(size <= 16, "временный варнод в {size} байт шире шага в 16");
        let vn = Varnode::temp(self.next_temp, size);
        self.next_temp += 16;
        vn
    }

    pub fn push(&mut self, op: Op) {
        self.ir.push(self.addr, op);
    }

    /// `out = op(a, b)`.
    pub fn binary(&mut self, code: OpCode, out: Varnode, a: Varnode, b: Varnode) {
        self.push(Op::with_output(code, out, &[a, b]));
    }

    /// `out = op(a)`.
    pub fn unary(&mut self, code: OpCode, out: Varnode, a: Varnode) {
        self.push(Op::with_output(code, out, &[a]));
    }
}

/// Размер операнда в байтах.
///
/// Открыт соседям ради тех, кому нужна ширина без чтения: `bt m, r` берёт у
/// операнда памяти только ширину, а читает байт по другому адресу, и `Load`
/// от `read_operand` был бы лишним чтением не того места.
pub(super) fn op_size(insn: &Instruction, i: u32) -> Option<u16> {
    match insn.op_kind(i) {
        OpKind::Register => regfile::varnode_of(insn.op_register(i)).map(|v| v.size),
        OpKind::Memory => match insn.memory_size().size() {
            0 => None,
            n => u16::try_from(n).ok(),
        },
        _ => None,
    }
}

/// Вычислить эффективный адрес операнда памяти в свежий временный варнод.
///
/// Адрес считается в VIR, а не в лифтере: смещение и масштаб лифтер знает,
/// а содержимое базы и индекса — нет.
pub fn effective_address(
    e: &mut Emitter<'_>,
    insn: &Instruction,
    ptr_size: u16,
) -> Result<Varnode, LiftError> {
    // LIFT-1: имя мнемоники — только в тексте отказа, строка не собирается
    // на каждом операнде памяти каждой инструкции.
    let mnemonic = || mnemonic_of(insn);
    let addr = e.temp(ptr_size);

    // Сегментный префикс молчаливо выбрасывать нельзя. `gs:[0x30]` — это не
    // линейный адрес 0x30, а смещение от базы сегмента. Разница не
    // теоретическая: по `gs:[0x30]` лежит TEB, а по `gs:[0x28]` — стековый
    // маркер, и в прологах MSVC под x64 они встречаются постоянно. Подъём
    // без префикса дал бы чтение по адресу 0x30 с тем же уверенным видом,
    // что и настоящее.
    //
    // Поэтому база — ещё одно слагаемое адреса, и слагаемое это — варнод, а
    // не число: чему равна база, лифтер не знает и знать не должен; это
    // кладёт в регистровый файл тот, кто исполняет. `segment_prefix()`
    // отвечает `None` без явного байта префикса, так что неявный `ss` у
    // `[rsp]` сюда не попадает.
    let seg_base = match insn.segment_prefix() {
        iced_x86::Register::None => None,
        // В плоской модели у `cs`, `ds`, `es`, `ss` база ноль: в 64-битном
        // режиме — по определению архитектуры, в 32-битном — потому что
        // единственная модель этой стадии — Windows, а там они плоские. Байт
        // префикса при них ничего не меняет, и отказывать на нём значило бы
        // терять обычную инструкцию.
        iced_x86::Register::CS
        | iced_x86::Register::DS
        | iced_x86::Register::ES
        | iced_x86::Register::SS => None,
        iced_x86::Register::FS => Some(regfile::FS_BASE),
        iced_x86::Register::GS => Some(regfile::GS_BASE),
        // Других сегментных префиксов нет, но если декодер однажды назовёт
        // что-то ещё — это отказ, а не нулевая база.
        other => {
            return Err(LiftError::Unsupported(format!("{} с сегментом {other:?}", mnemonic())));
        }
    };

    let base = insn.memory_base();
    let disp = insn.memory_displacement64();

    // RIP-относительная адресация: iced уже сложила смещение с адресом
    // следующей инструкции, так что здесь это просто константа. Ветка, а не
    // ранний `return`: `gs:[rip+x]` не встречается, но и не запрещён, и
    // база сегмента должна сложиться с ним так же, как со всем остальным,
    // — в общем хвосте ниже.
    if base == iced_x86::Register::RIP || base == iced_x86::Register::EIP {
        e.unary(OpCode::Copy, addr, Varnode::constant(disp, ptr_size));
    } else {
        add_register_terms(e, insn, addr, ptr_size)?;
    }

    // База сегмента хранится восьмибайтовой, а складывается в ширине
    // указателя: в 32-битном режиме это младшие четыре байта того же
    // варнода — как `EAX` в `RAX`, — и смешивать ширины в одном сложении
    // интерпретатор не даст.
    if let Some(base) = seg_base {
        let b = if ptr_size == base.size { base } else { Varnode::reg(base.offset, ptr_size) };
        e.binary(OpCode::IntAdd, addr, addr, b);
    }
    Ok(addr)
}

/// Сложить в `addr` базу, масштабированный индекс и смещение операнда.
///
/// Всё, что в адресе зависит от регистров; сюда не попадают ни
/// RIP-относительная форма, у которой всё известно декодеру, ни база
/// сегмента, которая прибавляется к любой форме одинаково.
fn add_register_terms(
    e: &mut Emitter<'_>,
    insn: &Instruction,
    addr: Varnode,
    ptr_size: u16,
) -> Result<(), LiftError> {
    let base = insn.memory_base();
    let index = insn.memory_index();
    let disp = insn.memory_displacement64();

    // Префикс переопределения размера адреса (`0x67`) заставляет декодер
    // отдавать базу и индекс 32-битными именами, а считать адрес всё равно
    // пришлось бы в указательной ширине. Смешивать варноды разной ширины в
    // одном сложении — значит посчитать неверный адрес молча, поэтому такая
    // форма отвергается. Поддержка адресации с переопределением — работа A2b;
    // до тех пор лучше отказ, чем правдоподобный неверный адрес.
    for reg in [base, index] {
        if reg != iced_x86::Register::None {
            let width = regfile::varnode_of(reg).map_or(0, |v| v.size);
            if width != ptr_size {
                return Err(LiftError::Unsupported(format!(
                    "{} with an address-size override",
                    mnemonic_of(insn)
                )));
            }
        }
    }

    let mut have_term = false;

    if base != iced_x86::Register::None {
        let b = regfile::varnode_of(base).ok_or_else(|| LiftError::UnsupportedOperand {
            mnemonic: mnemonic_of(insn),
            index: 0,
        })?;
        e.unary(OpCode::Copy, addr, b);
        have_term = true;
    }

    if index != iced_x86::Register::None {
        let idx = regfile::varnode_of(index).ok_or_else(|| LiftError::UnsupportedOperand {
            mnemonic: mnemonic_of(insn),
            index: 0,
        })?;
        let scaled = e.temp(ptr_size);
        e.binary(
            OpCode::IntMult,
            scaled,
            idx,
            Varnode::constant(u64::from(insn.memory_index_scale()), ptr_size),
        );
        if have_term {
            e.binary(OpCode::IntAdd, addr, addr, scaled);
        } else {
            e.unary(OpCode::Copy, addr, scaled);
            have_term = true;
        }
    }

    if disp != 0 || !have_term {
        let d = Varnode::constant(disp, ptr_size);
        if have_term {
            e.binary(OpCode::IntAdd, addr, addr, d);
        } else {
            e.unary(OpCode::Copy, addr, d);
        }
    }
    Ok(())
}

/// Прочитать операнд `i` в варнод, из которого можно считать.
///
/// Для регистра и константы это сам операнд; для памяти — свежий временный,
/// в который выдана операция `LOAD`.
pub fn read_operand(
    e: &mut Emitter<'_>,
    insn: &Instruction,
    i: u32,
    ptr_size: u16,
) -> Result<Varnode, LiftError> {
    let refuse = || LiftError::UnsupportedOperand { mnemonic: mnemonic_of(insn), index: i };
    match insn.op_kind(i) {
        OpKind::Register => regfile::varnode_of(insn.op_register(i)).ok_or_else(refuse),
        OpKind::Memory => load_memory(e, insn, i, ptr_size).map(|(value, _)| value),
        OpKind::Immediate8
        | OpKind::Immediate16
        | OpKind::Immediate32
        | OpKind::Immediate64
        | OpKind::Immediate8to16
        | OpKind::Immediate8to32
        | OpKind::Immediate8to64
        | OpKind::Immediate32to64 => {
            // `immediate(i)` возвращает значение уже с учётом знакового
            // расширения, которое кодировка подразумевает.
            let size = other_operand_size(insn, i, ptr_size);
            Ok(Varnode::constant(insn.immediate(i), size))
        }
        _ => Err(refuse()),
    }
}

/// Прочитать операнд памяти `i`: значение и адрес, по которому оно взято.
///
/// Адрес возвращается вместе со значением, потому что инструкции с двумя
/// приёмниками к нему возвращаются — и обязаны вернуться к тому же, а не к
/// пересчитанному.
fn load_memory(
    e: &mut Emitter<'_>,
    insn: &Instruction,
    i: u32,
    ptr_size: u16,
) -> Result<(Varnode, Varnode), LiftError> {
    let size = op_size(insn, i).ok_or_else(|| LiftError::UnsupportedOperand {
        mnemonic: format!("{:?}", insn.mnemonic()),
        index: i,
    })?;
    let addr = effective_address(e, insn, ptr_size)?;
    let value = e.temp(size);
    e.unary(OpCode::Load, value, addr);
    Ok((value, addr))
}

/// Операнд, который инструкция читает, а после записи в другой операнд пишет
/// сама.
///
/// У `xchg [rax], rax` регистр из адреса меняется первой же записью, и адрес,
/// посчитанный заново для второй, был бы уже другим: вторая половина обмена
/// ушла бы по значению, которое только что положили в `rax`. Поэтому адрес
/// памятной формы берётся один раз, до всех записей, и хранится здесь; у
/// регистровой формы хранить нечего — `write_operand` находит регистр по
/// имени.
pub struct Place {
    /// Прочитанное значение: сам регистр или временный с результатом `Load`.
    pub value: Varnode,
    addr: Option<Varnode>,
}

/// Прочитать операнд `i`, запомнив, куда потом писать.
pub fn read_place(
    e: &mut Emitter<'_>,
    insn: &Instruction,
    i: u32,
    ptr_size: u16,
) -> Result<Place, LiftError> {
    if insn.op_kind(i) != OpKind::Memory {
        return Ok(Place { value: read_operand(e, insn, i, ptr_size)?, addr: None });
    }
    let (value, addr) = load_memory(e, insn, i, ptr_size)?;
    Ok(Place { value, addr: Some(addr) })
}

/// Записать `value` туда, откуда `place` был прочитан.
pub fn write_place(
    e: &mut Emitter<'_>,
    insn: &Instruction,
    i: u32,
    place: &Place,
    value: Varnode,
    ptr_size: u16,
    bits: u32,
) -> Result<(), LiftError> {
    match place.addr {
        Some(addr) => {
            e.push(Op::new(OpCode::Store, &[addr, value]));
            Ok(())
        }
        None => write_operand(e, insn, i, value, ptr_size, bits),
    }
}

/// Ширина, в которой надо читать непосредственный операнд: та же, что у
/// операнда, с которым он считается.
fn other_operand_size(insn: &Instruction, i: u32, ptr_size: u16) -> u16 {
    let other = if i == 0 { 1 } else { 0 };
    // У одноместной инструкции с непосредственным операндом второго операнда
    // нет, и спрашивать его вид — это `debug_assert` внутри декодера. Ширина
    // указателя тут верный ответ по умолчанию.
    if other >= insn.op_count() {
        return ptr_size;
    }
    op_size(insn, other).unwrap_or(ptr_size)
}

/// Записать `value` в регистр `reg` по правилам режима.
///
/// `None` — регистр за пределами модели; вызывающий сам решает, какой это
/// отказ, потому что у операнда есть номер, а у неявного регистра `cdq` —
/// нет.
///
/// Отдельно от `write_operand`, потому что не у всякой записи в регистр
/// есть операнд: `cdq`, `cwde`, `cbw` пишут в `edx` и `eax`, не называя их,
/// и правило про обнуление старшей половины им нужно то же самое. Держать
/// его в одном месте — единственный способ не завести две редакции.
pub fn write_register(
    e: &mut Emitter<'_>,
    reg: iced_x86::Register,
    value: Varnode,
    bits: u32,
) -> Option<()> {
    let dst = regfile::varnode_of(reg)?;
    // Про общий регистр, а не про ширину: `EIP` тоже четырёхбайтовый,
    // и обнулять «старшую половину» ему нечего.
    if bits == 64 && dst.size == 4 && regfile::is_general_purpose(reg) {
        let full = Varnode::reg(dst.offset, 8);
        e.unary(OpCode::IntZExt, full, value);
    } else {
        e.unary(OpCode::Copy, dst, value);
    }
    Some(())
}

/// Записать `value` в операнд `i`.
///
/// Для 32-битного регистрового приёмника в 64-битном режиме запись расширяется
/// нулями до полной восьмёрки — правило x86-64, выраженное как расширение, а
/// не как особый случай.
pub fn write_operand(
    e: &mut Emitter<'_>,
    insn: &Instruction,
    i: u32,
    value: Varnode,
    ptr_size: u16,
    bits: u32,
) -> Result<(), LiftError> {
    let refuse = || LiftError::UnsupportedOperand { mnemonic: mnemonic_of(insn), index: i };
    match insn.op_kind(i) {
        OpKind::Register => write_register(e, insn.op_register(i), value, bits).ok_or_else(refuse),
        OpKind::Memory => {
            let addr = effective_address(e, insn, ptr_size)?;
            e.push(Op::new(OpCode::Store, &[addr, value]));
            Ok(())
        }
        _ => Err(refuse()),
    }
}

/// Имя мнемоники для текста отказа (`{:?}` iced) — собирается только тогда,
/// когда отказ действительно случился (LIFT-1).
fn mnemonic_of(insn: &Instruction) -> String {
    format!("{:?}", insn.mnemonic())
}
