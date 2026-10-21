//! Таблицы указателей, переходов `switch` и RVA, которые обходит
//! [`super`]: чтение слотов и правила конца таблицы.

use vect_disasm::Disassembler;
use vect_ir::ImageHashSet;

use super::{MAX_NON_POINTER_RUN, MAX_TABLE_SLOTS, Owner, is_sentinel_word, looks_like_code};
use crate::CodeSource;

/// Пройти таблицу указателей от `anchor`: слот за слотом шириной `ptr`,
/// исполняемые указатели, похожие на код, — в `out`; маленькие целые
/// слоты (0 или значение вне образа без старшего бита) не обрывают
/// обход, пока их подряд не более [`MAX_NON_POINTER_RUN`] — иначе
/// Rust-vtable отдал бы лишь `drop`, до `size`/`align`. Указатели
/// внутрь данных (RTTI-строка, вложенный vtable) продолжают таблицу и
/// не тратят счётчик. Слот со «часовым» узором ([`is_sentinel_word`])
/// или слот, уже пройденный из другого якоря (`walked`), — жёсткий
/// конец: дальше по этой оси нечего искать.
pub(crate) fn pointer_table(
    code: &dyn CodeSource,
    dis: &Disassembler,
    ptr: usize,
    anchor: u64,
    walked: &mut ImageHashSet<u64>,
    out: &mut Vec<u64>,
) {
    let mut slot = anchor;
    let mut non_pointers = 0usize;
    for _ in 0..MAX_TABLE_SLOTS {
        if !walked.insert(slot) {
            break;
        }
        let Some(value) = read_pointer(code, slot, ptr) else { break };
        if value != 0 && code.is_executable(value) {
            non_pointers = 0;
            if looks_like_code(code, dis, value) {
                out.push(value);
            }
        } else if value != 0 && code.bytes_at(value, 1).is_some() {
            non_pointers = 0;
        } else if is_sentinel_word(value, ptr, anchor) {
            break;
        } else {
            non_pointers += 1;
            if non_pointers > MAX_NON_POINTER_RUN {
                break;
            }
        }
        let Some(next) = slot.checked_add(ptr as u64) else { break };
        slot = next;
    }
}

/// Элементы таблицы переходов `switch` по адресу `table` в коде функции
/// `owner`: слоты ширины `ptr`, пока каждый — блок этой функции
/// ([`Owner::owns_block`]). Первый слот, что не таков, — конец таблицы: за
/// ней идёт байтовая таблица индексов или следующая функция, и ни то ни
/// другое такого числа не образует.
pub(crate) fn jump_table(
    code: &dyn CodeSource,
    dis: &Disassembler,
    ptr: usize,
    table: u64,
    owner: &Owner<'_>,
) -> Vec<u64> {
    table_entries(code, ptr, table, |v| v).take_while(|&v| owner.owns_block(code, dis, v)).collect()
}

/// То же для таблицы RVA на x64: элемент — 32 бита, адрес — `base + RVA`.
pub(crate) fn rva_table(
    code: &dyn CodeSource,
    dis: &Disassembler,
    base: u64,
    table: u64,
    owner: &Owner<'_>,
) -> Vec<u64> {
    table_entries(code, 4, table, move |v| base.saturating_add(v))
        .take_while(|&v| owner.owns_block(code, dis, v))
        .collect()
}

/// Элементы таблицы по `width` байт от `table`, до конца образа или
/// [`MAX_TABLE_SLOTS`], каждый через `to_addr`.
pub(crate) fn table_entries<'a>(
    code: &'a dyn CodeSource,
    width: usize,
    table: u64,
    to_addr: impl Fn(u64) -> u64 + 'a,
) -> impl Iterator<Item = u64> + 'a {
    (0..MAX_TABLE_SLOTS as u64)
        .map_while(move |i| read_pointer(code, table.checked_add(i * width as u64)?, width))
        .map(to_addr)
}

/// Слот ширины `ptr` (4 или 8) как число.
pub(crate) fn read_pointer(code: &dyn CodeSource, slot: u64, ptr: usize) -> Option<u64> {
    match *code.bytes_at(slot, ptr)? {
        [a, b, c, d] => Some(u64::from(u32::from_le_bytes([a, b, c, d]))),
        [a, b, c, d, e, f, g, h] => Some(u64::from_le_bytes([a, b, c, d, e, f, g, h])),
        _ => None,
    }
}
