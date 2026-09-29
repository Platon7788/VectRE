//! `xtask functions-audit <exe>` — сводка полноты для этапа C.
//!
//! Печатает одной строкой:
//! `pdata=N ours=M missing_pdata=K data_pointer_targets_without_function=L (preceded by padding: P)`,
//! а следом — первые 10 адресов `L`.
//!
//! Что означают числа
//!
//! - **pdata** — сколько записей у образа в директории исключений
//!   (`.pdata`). У x86 обычно ноль: там `.pdata` не требует ABI.
//!   Считаются все записи, включая фрагменты `UNW_FLAG_CHAININFO` (C4).
//! - **ours** — сколько функций нашла наша discovery (`vect_db::queries::
//!   functions`): семена из entry, exports, `rdex::pe_seeds` (C3) и
//!   не-фрагментных `.pdata`-стартов (C4), плюс всё, до чего дотянулся
//!   `discover_functions` через `call`/`jmp` и `data_pointer_seeds` (C2).
//! - **missing_pdata** — сколько `.pdata`-стартов **не** попали в `ours`.
//!   Ожидание после C4: 0 или единицы (фрагменты семенами уже не идут,
//!   а настоящие `.pdata`-старты семя получают явно).
//! - **data_pointer_targets_without_function** — сколько выровненных
//!   слотов в `.rdata`/`.data.rel.ro`/`.rodata` указывают в
//!   исполняемый диапазон, но такой функции у нас нет. Кандидаты, что
//!   ещё нужно бы поймать (например, C5 — паддинг перед ними).
//! - **(preceded by padding: P)** — сколько из `L` начинается там, где
//!   предыдущий байт — `int3`/`ret`/`nop`/`ud2`-хвост: это точно
//!   начала функций, которых мы пропустили.
//!
//! Задача C5: пишет числа в журнал ida-parity; сам аудит — не ворота,
//! но помогает следить за регрессиями и полнотой.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use vect_db::queries::functions;

pub fn functions_audit(args: &[String]) -> Result<()> {
    let exe = args.first().map(PathBuf::from).context(
        "usage: cargo xtask functions-audit <exe>\n  (аудит: pdata / ours / missing / dangling)",
    )?;
    ensure!(exe.is_file(), "{}: not a file", exe.display());
    run(&exe)
}

fn run(exe: &Path) -> Result<()> {
    let file = fs::read(exe).with_context(|| format!("read {}", exe.display()))?;
    let (db, img) = vect_db::open(&file).map_err(|e| anyhow::anyhow!("{}: {e}", exe.display()))?;
    let image = img.parsed(&db);
    let bits = image.bits();
    let base = image.base();
    let ptr = (bits / 8) as usize;

    let ours: BTreeSet<u64> = functions(&db, img).iter().copied().collect();
    let bounds = image.function_bounds_slice();
    let pdata: usize = bounds.len();
    // C4 гарантирует: фрагменты (`parent.is_some()`) — не функции, их не
    // должно быть в `ours`; отсутствие таких же «настоящих» стартов — сигнал.
    let missing_pdata: usize =
        bounds.iter().filter(|b| b.parent.is_none() && !ours.contains(&b.start)).count();

    // Проходим все не-исполняемые секции слот за слотом (шаг `ptr`) и
    // ищем указатели в исполняемый диапазон, отсутствующие в `ours`.
    // Используем `data_ranges` образа — тот же фильтр, что у C2
    // (`Image::data_ranges()` возвращает `.rdata`-подобные секции).
    let dangling = dangling_pointer_targets(&file, image.as_ref(), base, ptr, &ours);

    println!(
        "pdata={pdata} ours={} missing_pdata={missing_pdata} data_pointer_targets_without_function={} (preceded by padding: {})",
        ours.len(),
        dangling.total,
        dangling.padded,
    );
    for (i, addr) in dangling.first_10.iter().enumerate() {
        let hex = if bits == 64 { format!("{addr:016X}") } else { format!("{addr:08X}") };
        println!(
            "  #{:<2} 0x{hex}{}",
            i + 1,
            if i == 9 && dangling.total > 10 { " …" } else { "" }
        );
    }
    Ok(())
}

struct Dangling {
    total: usize,
    padded: usize,
    first_10: Vec<u64>,
}

fn dangling_pointer_targets(
    _file: &[u8],
    image: &vect_image::Image,
    _base: u64,
    ptr: usize,
    ours: &BTreeSet<u64>,
) -> Dangling {
    use vect_analysis::CodeSource;
    let mut seen: BTreeSet<u64> = BTreeSet::new();
    let mut padded = 0usize;
    let mut first_10: Vec<u64> = Vec::new();
    for (start, end) in image.data_ranges() {
        let mut slot = start;
        while let Some(next) = slot.checked_add(ptr as u64) {
            if next > end {
                break;
            }
            if let Some(bytes) = image.bytes_at(slot, ptr) {
                let value = if ptr == 8 {
                    u64::from_le_bytes(bytes[..].try_into().unwrap_or([0; 8]))
                } else {
                    u32::from_le_bytes(bytes[..].try_into().unwrap_or([0; 4])) as u64
                };
                if value != 0
                    && image.is_executable(value)
                    && !ours.contains(&value)
                    && seen.insert(value)
                {
                    if let Some(prev_bytes) =
                        value.checked_sub(1).and_then(|p| image.bytes_at(p, 1))
                        && matches!(prev_bytes[0], 0xCC | 0xC3 | 0x90 | 0x0B)
                    {
                        padded += 1;
                    }
                    if first_10.len() < 10 {
                        first_10.push(value);
                    }
                }
            }
            slot = next;
        }
    }
    Dangling { total: seen.len(), padded, first_10 }
}
