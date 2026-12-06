//! Храповик размера структуры `structure_gate` (перенос из него как есть).

#[path = "shape.rs"]
mod shape;

/// Храповик размера структуры на lua (RV-H H2): на каждую сравненную
/// функцию — `goto` (различные регионы `Goto` дерева, как прежний
/// `NAMED_LUA_GOTO`), операторы High в копиях хвостов
/// ([`vect_decomp::copy_stats`]) и байты напечатанного C; по бинарю — суммы.
/// Запись — [`SIZE_RECORD`]: строка на функцию, у которой есть `goto`, не
/// меньше [`COPIED_LISTED`] операторов в копиях или [`BYTES_LISTED`] байт C
/// (печать без типов), и суммы всех сравненных по бинарю.
/// Рост любого числа — провал; спад — тоже провал, пока запись не сузят
/// (`VECTRE_STRUCTURE_RECORD=1` перезаписывает её прогоном ворот; причину
/// сдвига — в сообщение коммита). Прежде храповик был только по `goto`,
/// и копирование хвостов им поощрялось: копия — не `goto`.
pub(crate) const SIZE_RECORD: &str = "tests/structure_size.recorded";

/// Байт C, с которых функция попадает в запись поимённо.
pub(crate) const BYTES_LISTED: u64 = 32 * 1024;

/// Операторов в копиях, с которых функция попадает в запись поимённо
/// (меньшие копии — эпилоги и `return` — видны в суммах бинаря).
pub(crate) const COPIED_LISTED: u64 = 64;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct SizeRow {
    pub(crate) goto: u64,
    pub(crate) copied: u64,
    pub(crate) bytes: u64,
}

impl SizeRow {
    pub(crate) fn listed(&self) -> bool {
        self.goto > 0 || self.copied >= COPIED_LISTED || self.bytes >= BYTES_LISTED
    }

    pub(crate) fn add(&mut self, o: &SizeRow) {
        self.goto += o.goto;
        self.copied += o.copied;
        self.bytes += o.bytes;
    }

    /// Расхождение с записью: `None` — совпало.
    pub(crate) fn diff(&self, want: &SizeRow) -> Option<String> {
        let mut out = Vec::new();
        for (name, a, b) in [
            ("goto", self.goto, want.goto),
            ("copied", self.copied, want.copied),
            ("bytes", self.bytes, want.bytes),
        ] {
            if a > b {
                out.push(format!("{name} {b} -> {a} (рост)"));
            } else if a < b {
                out.push(format!("{name} {b} -> {a} (спад: сузить запись)"));
            }
        }
        (!out.is_empty()).then(|| out.join(", "))
    }
}

/// Строки записи: `(bin, func) → числа`, суммы по бинарю — под `func = *`.
pub(crate) type SizeRecord = std::collections::BTreeMap<(String, String), SizeRow>;

pub(crate) fn size_record_path() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(SIZE_RECORD)
}

pub(crate) fn read_size_record() -> SizeRecord {
    let text = std::fs::read_to_string(size_record_path()).unwrap_or_default();
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            let n = |i: usize| f.get(i).and_then(|x| x.parse::<u64>().ok()).unwrap_or(0);
            ((f[0].to_owned(), f[1].to_owned()), SizeRow { goto: n(2), copied: n(3), bytes: n(4) })
        })
        .collect()
}

pub(crate) fn write_size_record(
    rows: &SizeRecord,
    classes: &std::collections::BTreeMap<(String, String), &str>,
) {
    // Шапка из комментариев (история причин сдвигов) переживает
    // перезапись; нет файла — три строки формата.
    let mut out: Vec<String> = std::fs::read_to_string(size_record_path())
        .unwrap_or_default()
        .lines()
        .take_while(|l| l.starts_with('#'))
        .map(str::to_owned)
        .collect();
    if out.is_empty() {
        out = vec![
            "# structure_gate: храповик размера структуры lua (RV-H H2).".to_owned(),
            "# bin\tfunc\tgoto\tcopied\tbytes\t[класс goto]; func `*` — суммы бинаря по всем сравненным.".to_owned(),
            "# Пишет VECTRE_STRUCTURE_RECORD=1 cargo test -p vect-db --release --test structure_gate.".to_owned(),
        ];
    }
    for ((bin, func), r) in rows {
        let class = classes.get(&(bin.clone(), func.clone())).copied().unwrap_or("");
        out.push(format!("{bin}\t{func}\t{}\t{}\t{}\t{class}", r.goto, r.copied, r.bytes));
    }
    std::fs::write(size_record_path(), out.join("\n") + "\n")
        .expect("write structure_size.recorded");
}
