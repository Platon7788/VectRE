//! HASH-1: сторож правила «ключ из образа — не в `FxHash`».
//!
//! `FxHash` без секрета: образ с подобранными адресами, константами или
//! именами превращает `FxHashMap` в список (квадрат по вставкам). Таблицы с
//! ключом из образа — `vect_ir::ImageHashMap` / `ImageHashSet` (`foldhash`
//! со случайным сидом, `crates/vect-ir/src/hash.rs`), `FxHashMap` — только
//! плотные внутренние id.
//!
//! `clippy::disallowed_types` здесь не помогает: он запрещает тип целиком,
//! без взгляда на параметры, а `FxHashMap<BlockId, _>` законен. Поэтому
//! сторож — текстовый: каждое `FxHashMap<K` / `FxHashSet<K` в исходниках
//! членов воркспейса, чей ключ `K` (или первый элемент кортежа-ключа)
//! начинается с типа, который несёт данные образа, — ошибка. Ключ, который
//! выводится (`FxHashMap::default()` без аннотации), сторож не видит; такие
//! таблицы почти всегда уходят в поле или параметр с явным типом, и там их
//! ловит компилятор (разные строители — разные типы).
//!
//! Исключение — метка `fx-ok: <почему>` в той же строке или в строке
//! комментария прямо над ней: ключ `u64`, который выдаёт наш код (номер
//! временной лифтера, индекс таблицы), а не образ.

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use crate::corpus::repo_root;

    /// Типы ключа, значения которых приходят из образа или от пользователя:
    /// адреса и константы (`u64`/`i64`), слоты (`Varnode`: смещения стека,
    /// константы), имена и строки, отпечатки байтов (`Hash`), пути.
    const IMAGE_KEYS: &[&str] =
        &["u64", "i64", "Varnode", "String", "&str", "Hash", "[u8", "Vec<u8>", "PathBuf", "&Path"];

    /// Файлы `.rs` под `dir`, рекурсивно.
    fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else { return };
        for p in entries.flatten().map(|e| e.path()) {
            if p.is_dir() {
                rust_files(&p, out);
            } else if p.extension().is_some_and(|e| e == "rs") {
                out.push(p);
            }
        }
    }

    /// Ключ после `<` — тип из [`IMAGE_KEYS`] (сам или первым в кортеже).
    fn image_key(after: &str) -> Option<&'static str> {
        let k = after.trim_start();
        let k = k.strip_prefix('(').map_or(k, str::trim_start);
        IMAGE_KEYS.iter().copied().find(|t| {
            k.strip_prefix(t)
                .is_some_and(|rest| !rest.starts_with(|c: char| c.is_alphanumeric() || c == '_'))
        })
    }

    /// Нарушения в тексте одного файла: `(строка, ключ)`.
    fn violations(text: &str) -> Vec<(usize, &'static str)> {
        let mut out = Vec::new();
        let mut prev_marked = false;
        for (i, line) in text.lines().enumerate() {
            let code = line.trim_start();
            let is_comment = code.starts_with("//");
            let marked = line.contains("fx-ok:") || prev_marked;
            prev_marked = is_comment && line.contains("fx-ok:");
            if is_comment || marked {
                continue;
            }
            for pat in ["FxHashMap<", "FxHashSet<"] {
                for (at, _) in line.match_indices(pat) {
                    if let Some(key) = image_key(&line[at + pat.len()..]) {
                        out.push((i + 1, key));
                    }
                }
            }
        }
        out
    }

    #[test]
    fn the_scanner_sees_image_keys_and_skips_dense_ids() {
        let text = "\
            let a: FxHashMap<u64, BlockId> = x;\n\
            let b: FxHashSet<(i64, u32)> = y;\n\
            let c: FxHashMap<BlockId, u64> = z;\n\
            let d: FxHashMap<u64x, u8> = w;\n\
            // FxHashMap<u64, u8> in a comment\n\
            let e: FxHashMap<u64, u8> = v; // fx-ok: lifter temp ids\n\
            // fx-ok: opcode = table index\n\
            let f: FxHashMap<u64, Kind> = u;\n\
            let g: FxHashSet<Varnode> = t;\n";
        assert_eq!(violations(text), vec![(1, "u64"), (2, "i64"), (9, "Varnode")]);
    }

    #[test]
    fn no_fx_table_is_keyed_by_image_data() {
        let root = repo_root();
        let mut files = Vec::new();
        for member in std::fs::read_dir(root.join("crates")).expect("crates/").flatten() {
            rust_files(&member.path().join("src"), &mut files);
            rust_files(&member.path().join("tests"), &mut files);
            rust_files(&member.path().join("benches"), &mut files);
        }
        rust_files(&root.join("xtask").join("src"), &mut files);
        files.sort();
        let this = Path::new(file!()).file_name().expect("file name");
        let mut found = Vec::new();
        for f in files.iter().filter(|f| f.file_name() != Some(this)) {
            let text = std::fs::read_to_string(f).expect("readable source");
            for (line, key) in violations(&text) {
                let rel = f.strip_prefix(&root).unwrap_or(f);
                found.push(format!("{}:{line}: key `{key}`", rel.display()));
            }
        }
        assert!(
            found.is_empty(),
            "Fx tables keyed by image data (use vect_ir::ImageHashMap / ImageHashSet, or mark a \
             dense internal id with `fx-ok: <why>`):\n{}",
            found.join("\n")
        );
    }
}
