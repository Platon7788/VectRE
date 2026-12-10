//! Команды над одной функцией: VIR, SSA, сигнатура, кадр, High,
//! структура, C, деобфускация, типы. Вынесены из `main.rs` (размер файла).

use anyhow::{Context, Result, bail};
use vect_db::queries::{Function, cfg as cfg_of, disassembler, vir_low, vir_ssa, vir_ssa_raw};
use vect_db::{
    PageSource, abi_of, decompile as decompile_of, decompile_with_names, frame as frame_of,
    high as high_of, signature as signature_of, structure as structure_of, types as types_of,
};
use vect_lift::x86::X86Lifter;

use crate::project_cmd::{apply_seeds, load_project};
use crate::{open, perf};

/// Один базовый блок в VIR, инструкция за инструкцией.
///
/// Печать идёт парами «машинный текст — операции, которые он породил»,
/// потому что в этом виде расхождение видно глазом: список операций сам по
/// себе не с чем сравнить.
pub(crate) fn vir(path: &str, addr: u64) -> Result<()> {
    let (db, img) = open(path)?;
    let cfg = cfg_of(&db, img, Function::new(&db, addr));

    let entry = cfg.entry().context("не код")?;
    let block = cfg.block(entry);
    let bits = img.parsed(&db).bits();
    let dis = disassembler(bits);
    let lifter = X86Lifter::new(bits);
    let src = PageSource::new(&db, img);

    // Обход блока — декод, лифт и печать пары «инструкция → операции» — живёт
    // в `vect-print`: он один и тот же у CLI и у сервера.
    print!("{}", vect_print::vir(path, bits, block, &src, &dis, &lifter));
    Ok(())
}

/// SSA одной функции: то, что стадия A3 строит поверх подъёма, — блоки с
/// адресами, φ, операции над версиями слотов.
///
/// Функция с отказом лифтера не печатается вовсе: SSA по функции с дырами
/// лгала бы о том, какая версия куда доходит (`SsaBuildError::Incomplete`),
/// и вместо неё печатаются сами отказы — адрес и причина.
pub(crate) fn ssa(path: &str, addr: u64, raw: bool) -> Result<()> {
    let (db, img) = open(path)?;
    let f = Function::new(&db, addr);
    if cfg_of(&db, img, f).is_empty() {
        bail!("{addr:#x} is not executable code in {path}");
    }
    let lifted = vir_low(&db, img, f);
    if !lifted.is_complete() {
        print!("{}", vect_print::ssa_refusals(&lifted.refused));
        bail!("{addr:#x}: функция поднята не целиком, отказов {}", lifted.refused.len());
    }
    // Ошибка построителя — результат запроса, а не значение: в цепочку
    // `anyhow` идёт её текст, и печатается он так же, как печаталась бы она.
    let built = if raw { vir_ssa_raw(&db, img, f) } else { vir_ssa(&db, img, f) };
    let ssa = built
        .as_ref()
        .map_err(|e| anyhow::Error::msg(e.to_string()))
        .with_context(|| format!("{addr:#x}: SSA не построена"))?;

    print!(
        "{}",
        vect_print::ssa_header(
            path,
            img.parsed(&db).bits(),
            addr,
            lifted.end,
            ssa.blocks.len(),
            raw
        )
    );
    print!("{}", vect_print::ssa_body(lifted, ssa));
    Ok(())
}

/// Сигнатура функции.
///
/// Отказ печатается как ответ, а не как ошибка: запрос отвечает на любую
/// функцию (тотальность, спек §5.1), и то, чего он не смог, названо в
/// диагностиках. Ошибкой остаётся одно — адрес, который не код: там
/// отвечать не о чем.
pub(crate) fn signature(path: &str, addr: u64) -> Result<()> {
    let (db, img) = open(path)?;
    let f = Function::new(&db, addr);
    if cfg_of(&db, img, f).is_empty() {
        bail!("{addr:#x} is not executable code in {path}");
    }
    let bits = img.parsed(&db).bits();
    let abi = abi_of(&db, img);
    print!("{}", vect_print::signature(path, bits, addr, signature_of(&db, img, f), &abi));
    Ok(())
}

/// Кадр стека функции — то же правило тотальности, что у `signature`.
pub(crate) fn frame(path: &str, addr: u64) -> Result<()> {
    let (db, img) = open(path)?;
    let f = Function::new(&db, addr);
    if cfg_of(&db, img, f).is_empty() {
        bail!("{addr:#x} is not executable code in {path}");
    }
    let bits = img.parsed(&db).bits();
    let abi = abi_of(&db, img);
    print!("{}", vect_print::frame(path, bits, addr, frame_of(&db, img, f), &abi));
    Ok(())
}

/// VIR-High функции — то же правило тотальности, что у `signature`.
pub(crate) fn high(path: &str, addr: u64) -> Result<()> {
    let (db, img) = open(path)?;
    let f = Function::new(&db, addr);
    if cfg_of(&db, img, f).is_empty() {
        bail!("{addr:#x} is not executable code in {path}");
    }
    let bits = img.parsed(&db).bits();
    print!("{}", vect_print::high(path, bits, addr, high_of(&db, img, f)));
    Ok(())
}

/// Дерево регионов функции — то же правило тотальности, что у `high`.
pub(crate) fn structure(path: &str, addr: u64) -> Result<()> {
    let (db, img) = open(path)?;
    let f = Function::new(&db, addr);
    if cfg_of(&db, img, f).is_empty() {
        bail!("{addr:#x} is not executable code in {path}");
    }
    let bits = img.parsed(&db).bits();
    let h = high_of(&db, img, f);
    print!("{}", vect_print::structure(path, bits, addr, structure_of(&db, img, f), &h.value));
    Ok(())
}

/// Печать C функции — то же правило тотальности, что у `high`: не-код —
/// ошибка, иначе текст даже при `done == false`.
pub(crate) fn decompile(path: &str, addr: u64, project: Option<&str>) -> Result<()> {
    let view = load_project(project, path)?;
    let (mut db, img) = open(path)?;
    apply_seeds(&mut db, img, view.as_ref());
    let f = Function::new(&db, addr);
    if cfg_of(&db, img, f).is_empty() {
        bail!("{addr:#x} is not executable code in {path}");
    }
    let bits = img.parsed(&db).bits();
    let printed = match view {
        Some(view) => {
            // MEM-2: имена по адресу — печати нужны только вызываемые.
            let found = perf::functions(&db, img, path);
            let names = vect_db::FoldedNames::new(&db, img, found, &view.overlay);
            let p = decompile_with_names(&db, img, f, Some(&names));
            vect_print::decompile_text(path, bits, addr, &p)
        }
        None => vect_print::decompile_text(path, bits, addr, decompile_of(&db, img, f)),
    };
    print!("{printed}");
    Ok(())
}

/// Диагностики recovered и краткий C — то же правило тотальности, что у
/// `decompile`: не-код — ошибка, иначе текст даже при `done == false`.
pub(crate) fn deobf(path: &str, addr: u64) -> Result<()> {
    let (db, img) = open(path)?;
    let f = Function::new(&db, addr);
    if cfg_of(&db, img, f).is_empty() {
        bail!("{addr:#x} is not executable code in {path}");
    }
    let bits = img.parsed(&db).bits();
    print!("{}", vect_print::deobf_text(path, bits, addr, decompile_of(&db, img, f)));
    Ok(())
}

/// Типы функции — то же правило тотальности, что у `high`: не-код —
/// ошибка, иначе текст даже при `done == false`. Нет PDB — не ошибка.
pub(crate) fn types(path: &str, addr: u64) -> Result<()> {
    let (db, img) = open(path)?;
    let f = Function::new(&db, addr);
    if cfg_of(&db, img, f).is_empty() {
        bail!("{addr:#x} is not executable code in {path}");
    }
    let bits = img.parsed(&db).bits();
    print!("{}", vect_print::types(path, bits, addr, types_of(&db, img, f)));
    Ok(())
}
