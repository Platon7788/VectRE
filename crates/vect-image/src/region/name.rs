//! Имя файла региона дампера: `region_<BASE16>_<SIZE8>_<PROT>.bin`.

/// Что сказало имя файла региона.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegionName {
    pub base: u64,
    pub size: u64,
    /// Права, как в имени: `RX`, `RWX`, `RW`, `R`, `WC`, …
    pub protection: String,
}

impl RegionName {
    /// В правах есть исполнение (`X`): регион — код.
    #[must_use]
    pub fn executable(&self) -> bool {
        protection(&self.protection)
            .is_some_and(|p| p.contains(rdex::facts::Permission::EXEC))
    }
}

/// Разобрать имя `region_<BASE16>_<SIZE8>_<PROT>.bin` (регистр букв и
/// расширения не важен): база — 16 шестнадцатеричных цифр, размер — 8,
/// права — буквы. Иное имя — `None`.
#[must_use]
pub fn parse_region_name(file_name: &str) -> Option<RegionName> {
    let lower = file_name.to_ascii_lowercase();
    let stem = lower.strip_suffix(".bin")?;
    let rest = stem.strip_prefix("region_")?;
    let mut parts = rest.splitn(3, '_');
    let base = parts.next()?;
    let size = parts.next()?;
    let prot = parts.next()?;
    let hex = |s: &str, n: usize| {
        (s.len() == n && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| u64::from_str_radix(s, 16).ok())
            .flatten()
    };
    let base = hex(base, 16)?;
    let size = hex(size, 8)?;
    if prot.is_empty() || !prot.bytes().all(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    Some(RegionName { base, size, protection: prot.to_ascii_uppercase() })
}

/// Права по строке дампера: `R`, `RW`, `RX`, `RWX`, `WC` (копия при
/// записи), `WCX`, `X`, `NA`. Неизвестная — `None`.
pub(crate) fn protection(s: &str) -> Option<rdex::facts::Permission> {
    use rdex::facts::Permission;
    let t = s.trim().to_ascii_uppercase();
    let mut p = Permission::NONE;
    match t.as_str() {
        "NA" | "NOACCESS" | "-" => return Some(p),
        "" => return None,
        _ => {}
    }
    let mut rest = t.as_str();
    if let Some(r) = rest.strip_prefix("WC") {
        p |= Permission::READ | Permission::WRITE;
        rest = r;
    }
    for c in rest.chars() {
        p |= match c {
            'R' => Permission::READ,
            'W' => Permission::WRITE | Permission::READ,
            'X' => Permission::EXEC,
            _ => return None,
        };
    }
    Some(p)
}
