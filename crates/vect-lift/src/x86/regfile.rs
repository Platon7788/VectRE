use iced_x86::Register as R;
use vect_ir::{RegisterLayout, Varnode};

/// Размер регистрового файла в байтах.
///
/// Шестнадцать общих регистров по восемь байт, затем флаги, затем `RIP`,
/// затем базы `fs` и `gs`, затем восемь позиций стека x87 (160..224); с 256
/// — шестнадцать xmm по шестнадцать байт.
/// Ниже 256 ничего не сдвигалось с A2: xmm и базы сегментов легли в зазор,
/// который для них и оставляли, и всё написанное про смещения общих
/// регистров и флагов осталось верным.
pub const REG_FILE_BYTES: usize = 512;

/// Начало векторных регистров: `xmm{n}` лежит по `XMM_BASE + n * 16`.
///
/// Шестнадцать байт на регистр, а не тридцать два: ymm эта стадия не
/// моделирует, и резервировать под них место значило бы обещать то, чего
/// нет. Шаг выбран, а не унаследован, и у выбора есть цена: ymm сюда уже
/// не лягут — `ymm0` в тридцать два байта от `XMM_BASE` накрыл бы `xmm1`,
/// так что «xmm как младшая половина ymm, как `EAX` в `RAX`» при этом шаге
/// невозможно. Если ymm понадобятся, им нужна своя база и свой шаг, а xmm
/// придётся либо переехать, либо остаться отдельными от них копиями.
pub const XMM_BASE: u64 = 256;

/// Варнод регистра `xmm{n}` целиком.
///
/// Единственный способ назвать xmm по номеру — оракулу нужно именно это:
/// он заполняет и сравнивает все шестнадцать, не зная имён iced.
pub fn xmm(n: u8) -> Varnode {
    Varnode::reg(XMM_BASE + u64::from(n) * 16, 16)
}

/// The condition code `C0` of the x87 status word: less, or unordered.
pub const C0: Varnode = Varnode { space: vect_ir::Space::Register, offset: 224, size: 1 };
/// `C2`: unordered.
pub const C2: Varnode = Varnode { space: vect_ir::Space::Register, offset: 225, size: 1 };
/// `C3`: equal, or unordered.
pub const C3: Varnode = Varnode { space: vect_ir::Space::Register, offset: 226, size: 1 };

/// Начало стека x87: логическая позиция `ST(k)` лежит по `X87_BASE + k * 8`.
///
/// Восемь байт на позицию — double, который она держит (модель — в
/// `x87.rs`): зазор от баз сегментов до xmm, 160..224.
pub const X87_BASE: u64 = 160;

/// Варнод логической позиции `ST(k)` стека x87.
pub fn st(k: u8) -> Varnode {
    Varnode::reg(X87_BASE + u64::from(k) * 8, 8)
}

/// Смещение, с которого начинаются флаги.
const FLAGS_BASE: u64 = 128;

/// Флаг переноса.
pub const CF: Varnode = Varnode { space: vect_ir::Space::Register, offset: FLAGS_BASE, size: 1 };
/// Флаг чётности.
pub const PF: Varnode =
    Varnode { space: vect_ir::Space::Register, offset: FLAGS_BASE + 1, size: 1 };
/// Флаг вспомогательного переноса.
pub const AF: Varnode =
    Varnode { space: vect_ir::Space::Register, offset: FLAGS_BASE + 2, size: 1 };
/// Флаг нуля.
pub const ZF: Varnode =
    Varnode { space: vect_ir::Space::Register, offset: FLAGS_BASE + 3, size: 1 };
/// Флаг знака.
pub const SF: Varnode =
    Varnode { space: vect_ir::Space::Register, offset: FLAGS_BASE + 4, size: 1 };
/// Флаг переполнения.
pub const OF: Varnode =
    Varnode { space: vect_ir::Space::Register, offset: FLAGS_BASE + 5, size: 1 };
/// Флаг направления: шаг строковых инструкций — вперёд при нуле, назад при
/// единице.
///
/// Единственный флаг этой стадии, который арифметика не трогает: его пишут
/// только `cld` и `std`, а читают только строковые. Он лежит за `OF` и до
/// `RIP`, в шести байтах, оставленных для флагов, которых A2 не моделировала.
pub const DF: Varnode =
    Varnode { space: vect_ir::Space::Register, offset: FLAGS_BASE + 6, size: 1 };

/// Биты RFLAGS, которые модель не хранит и которые `pushf` кладёт
/// константой: бит 1 (зарезервирован, всегда единица) и `IF` (бит 9;
/// пользовательский код видит прерывания включёнными — измерено на хосте:
/// `pushfq` даёт `0x206` при поднятом PF). `TF`, `IOPL`, `NT`, `RF`, `VM`,
/// `AC`, `VIF`, `VIP`, `ID` — нули: их состояние модель не знает, и
/// `popf` их не читает.
pub const EFLAGS_FIXED: u64 = 0x202;

/// Флаги модели с их битами в RFLAGS — в порядке битов. Общий список для
/// `pushf` и `popf`: два списка разошлись бы.
pub const FLAG_BITS: [(Varnode, u32); 7] =
    [(CF, 0), (PF, 2), (AF, 4), (ZF, 6), (SF, 7), (DF, 10), (OF, 11)];

/// Счётчик инструкций.
pub const RIP: Varnode =
    Varnode { space: vect_ir::Space::Register, offset: FLAGS_BASE + 8, size: 8 };

/// База сегмента `fs`: под 32-битным Windows — указатель на TEB.
///
/// Варнод, а не константа лифтера, потому что базу знает не лифтер, а тот,
/// кто исполняет: оракул кладёт её в регистровый файл так же, как `rsp`,
/// и анализ однажды положит туда адрес TEB из дампа. У неё нет имени в
/// iced, которое дала бы `varnode_of`: `Register::FS` — это селектор, а
/// база селектору не принадлежит.
pub const FS_BASE: Varnode =
    Varnode { space: vect_ir::Space::Register, offset: FLAGS_BASE + 16, size: 8 };
/// База сегмента `gs`: под x64 Windows — указатель на TEB.
pub const GS_BASE: Varnode =
    Varnode { space: vect_ir::Space::Register, offset: FLAGS_BASE + 24, size: 8 };

/// Варнод регистра, или `None` для того, что стадия A2 не моделирует.
///
/// Раскладка: общий регистр номер `n` начинается по смещению `n * 8`, в
/// порядке кодирования x86. Поэтому 64-, 32-, 16- и 8-битное имя одного
/// регистра — один и тот же `offset` с разным `size`, а `AH`, `CH`, `DH` и
/// `BH` — смещение на единицу больше.
///
/// `None`, а не варнод-заглушка: регистр, за которым ничего нет, обязан
/// отказать на лифтинге, а не стать адресом, по которому лежит ноль.
pub fn varnode_of(reg: R) -> Option<Varnode> {
    if let Some(n) = gp_index(reg) {
        let size = gp_size(reg)?;
        let offset = n * 8 + if is_high_byte(reg) { 1 } else { 0 };
        return Some(Varnode::reg(offset, size));
    }
    match reg {
        R::RIP => Some(RIP),
        // То же смещение, но своя ширина — как у всякого 32-битного имени.
        // Отдать здесь восьмибайтовый `RIP` значило бы нарушить единственное
        // правило этой таблицы ради одной строки, и заметил бы это только
        // 32-битный лифтер.
        R::EIP => Some(Varnode::reg(RIP.offset, 4)),
        // iced нумерует xmm подряд, и разность имён — это номер. Что это так
        // для обоих краёв, закреплено тестом, а не предположено. `is_xmm`
        // отвечает «да» и на `xmm16..31` из AVX-512 — им варнода нет, как
        // и всему, чего эта стадия не моделирует.
        r if r.is_xmm() => {
            let n = r as u32 - R::XMM0 as u32;
            u8::try_from(n).ok().filter(|n| *n < 16).map(xmm)
        }
        // iced нумерует `ST0..ST7` подряд, как xmm.
        r if (R::ST0 as u32..=R::ST7 as u32).contains(&(r as u32)) => {
            u8::try_from(r as u32 - R::ST0 as u32).ok().map(st)
        }
        _ => None,
    }
}

/// Номер общего регистра в кодировке x86, независимо от ширины имени.
fn gp_index(reg: R) -> Option<u64> {
    let n = match reg {
        R::RAX | R::EAX | R::AX | R::AL | R::AH => 0,
        R::RCX | R::ECX | R::CX | R::CL | R::CH => 1,
        R::RDX | R::EDX | R::DX | R::DL | R::DH => 2,
        R::RBX | R::EBX | R::BX | R::BL | R::BH => 3,
        R::RSP | R::ESP | R::SP | R::SPL => 4,
        R::RBP | R::EBP | R::BP | R::BPL => 5,
        R::RSI | R::ESI | R::SI | R::SIL => 6,
        R::RDI | R::EDI | R::DI | R::DIL => 7,
        R::R8 | R::R8D | R::R8W | R::R8L => 8,
        R::R9 | R::R9D | R::R9W | R::R9L => 9,
        R::R10 | R::R10D | R::R10W | R::R10L => 10,
        R::R11 | R::R11D | R::R11W | R::R11L => 11,
        R::R12 | R::R12D | R::R12W | R::R12L => 12,
        R::R13 | R::R13D | R::R13W | R::R13L => 13,
        R::R14 | R::R14D | R::R14W | R::R14L => 14,
        R::R15 | R::R15D | R::R15W | R::R15L => 15,
        _ => return None,
    };
    Some(n)
}

/// Ширина имени регистра в байтах.
fn gp_size(reg: R) -> Option<u16> {
    let size = reg.size();
    match size {
        1 | 2 | 4 | 8 => Some(size as u16),
        _ => None,
    }
}

/// Обозначает ли имя старший байт младшего слова — `AH`, `CH`, `DH`, `BH`.
fn is_high_byte(reg: R) -> bool {
    matches!(reg, R::AH | R::CH | R::DH | R::BH)
}

/// Общий ли это регистр — любой ширины, включая байтовые формы.
///
/// Нужен там, где правило формулируется про общие регистры, а не про ширину
/// варнода. Эти две вещи легко спутать: `EIP` тоже даёт четырёхбайтовый
/// варнод, и правило «запись 32-битного имени обнуляет старшую половину» к
/// нему не относится.
pub fn is_general_purpose(reg: R) -> bool {
    gp_index(reg).is_some()
}

/// Разбиение регистрового файла на слоты для SSA: шестнадцать общих по 8,
/// семь флагов по 1 (каждый — свой слот и помечен флагом), `RIP`, базы
/// сегментов по 8, восемь позиций стека x87 по 8, шестнадцать xmm по 16. Всё, что `varnode_of` умеет
/// назвать, лежит целиком в одном из них — тест `regfile_test.rs` это
/// проверяет по всем регистрам iced.
pub fn layout() -> RegisterLayout {
    let mut slots: Vec<Varnode> = (0..16).map(|n| Varnode::reg(n * 8, 8)).collect();
    let flags = [CF, PF, AF, ZF, SF, OF, DF, C0, C2, C3];
    slots.extend(&flags[..7]);
    slots.extend([RIP, FS_BASE, GS_BASE]);
    slots.extend((0..8).map(st));
    slots.extend(&flags[7..]);
    slots.extend((0..16).map(xmm));
    RegisterLayout::new(slots, flags.to_vec())
}
