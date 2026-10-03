//! Известные вердикты (`xtask/ida/verdicts.txt`): расхождения с IDA, чья
//! правда установлена рукой или свидетелем (компилятором), с обоснованием.
//! Демангл применяется к сверке имён; «указатель или строка» сверяется с
//! доказательством по байтам — отчёт говорит, согласно ли оно.

use std::collections::BTreeMap;

use anyhow::{Context, bail};

use super::names::{Who, family, judge_pair};
use super::proof::Proof;
use super::report::Section;

/// Одна запись файла.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Known {
    pub kind: String,
    /// `*` или префикс sha256 входа.
    pub scope: String,
    pub key: String,
    pub who: Who,
    pub why: String,
}

pub const FILE: &str = include_str!("../../ida/verdicts.txt");

pub fn parse(text: &str) -> anyhow::Result<Vec<Known>> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = line.splitn(5, " | ").map(str::trim).collect();
        let [kind, scope, key, who, why] = cols[..] else {
            bail!("verdicts.txt:{}: want `kind | where | key | who | why`", i + 1)
        };
        let who = match who {
            "ida" => Who::Ida,
            "ours" => Who::Ours,
            "both" => Who::Both,
            w => bail!("verdicts.txt:{}: who `{w}` (ida | ours | both)", i + 1),
        };
        if !matches!(kind, "demangle" | "pointer-vs-string") {
            bail!("verdicts.txt:{}: unknown kind `{kind}`", i + 1);
        }
        out.push(Known {
            kind: kind.into(),
            scope: scope.into(),
            key: key.into(),
            who,
            why: why.into(),
        });
    }
    Ok(out)
}

/// Записи, относящиеся к входу с этим sha256.
pub fn for_input<'a>(all: &'a [Known], sha256: &str) -> Vec<&'a Known> {
    all.iter().filter(|k| k.scope == "*" || sha256.starts_with(&k.scope)).collect()
}

/// Ручные вердикты демангла по сырому имени — для `names::compare`.
pub fn demangle_map(known: &[&Known]) -> BTreeMap<String, Who> {
    known.iter().filter(|k| k.kind == "demangle").map(|k| (k.key.clone(), k.who)).collect()
}

/// Раздел «известные вердикты»: каждая запись, её обоснование и что сказало
/// доказательство (для «указатель или строка»).
pub fn section(known: &[&Known], proof: &Proof<'_>) -> anyhow::Result<Section> {
    let mut s = Section::new("known verdicts (verdicts.txt)");
    for k in known {
        let check = if k.kind == "pointer-vs-string" {
            let to = u64::from_str_radix(k.key.trim_start_matches("0x"), 16)
                .with_context(|| format!("verdicts.txt: address {}", k.key))?;
            let by_proof = judge_pair(proof, to, family("off_"), family("aString"));
            if by_proof == k.who {
                "byte proof agrees".to_owned()
            } else {
                format!("byte proof says {by_proof:?} — CHECK THE ENTRY")
            }
        } else {
            "applied to the name comparison".to_owned()
        };
        s.line(&format!("{} {}", k.kind, k.key), format!("{:?} right; {check}", k.who));
        s.line("  why", k.why.clone());
    }
    Ok(s)
}
