//! Строки JSONL пакета по схемам семейств (`raw/2`, `ghidra-fid/2`,
//! `flirt/2`, `bnsig/2`) → [`Record`]. `deny_unknown_fields`: поле, о котором
//! импорт не знает, — отказ пакета, а не тихая потеря. `demangled`
//! читается и отбрасывается (на деманглированном тексте ничего не хранится).

use base64::Engine as _;
use serde::Deserialize;

use crate::record::{Body, Family, FidLibrary, NamedOff, Record, Reloc};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Named {
    name: String,
    off: u32,
}

impl From<Named> for NamedOff {
    fn from(n: Named) -> Self {
        Self { name: n.name, off: n.off }
    }
}

fn named(v: Vec<Named>) -> Vec<NamedOff> {
    v.into_iter().map(Into::into).collect()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawReloc {
    off: u32,
    size: u32,
    #[serde(rename = "type")]
    kind: String,
    target: Option<String>,
    target_kind: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    name: String,
    #[serde(rename = "demangled")]
    _demangled: Option<String>,
    kind: String,
    aliases: Vec<String>,
    object: Option<String>,
    section: Option<String>,
    size: u32,
    align: Option<u32>,
    bytes: String,
    relocs: Vec<RawReloc>,
    callees: Vec<Named>,
    flags: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FidLib {
    family: Option<String>,
    version: Option<String>,
    variant: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fid {
    name: String,
    #[serde(rename = "demangled")]
    _demangled: Option<String>,
    code_unit_size: u32,
    full_hash: String,
    specific_hash: String,
    specific_hash_additional_size: u32,
    parent_hashes: Vec<String>,
    child_hashes: Vec<String>,
    library: Option<FidLib>,
    domain_path: Option<String>,
    flags: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Tail {
    off: u32,
    byte: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Flirt {
    name: String,
    #[serde(rename = "demangled")]
    _demangled: Option<String>,
    pattern: String,
    pattern_len: u32,
    crc_len: u32,
    crc16: String,
    total_len: u32,
    tail: Vec<Tail>,
    publics: Vec<Named>,
    refs: Vec<Named>,
    flags: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bnsig {
    name: String,
    #[serde(rename = "demangled")]
    _demangled: Option<String>,
    pattern: String,
    mask: String,
    pattern_offset: u32,
    callees: Vec<Named>,
    is_bridge: bool,
    flags: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Relation {
    kind: String,
    key: String,
}

/// `"0x…"` → число (без `0x` — отказ).
pub(super) fn hex_u64(s: &str) -> Result<u64, String> {
    let digits = s.strip_prefix("0x").ok_or_else(|| format!("hash {s:?} without 0x"))?;
    u64::from_str_radix(digits, 16).map_err(|e| format!("hash {s:?}: {e}"))
}

fn hex_byte(pair: &[u8]) -> Option<u8> {
    let d = |c: u8| char::from(c).to_digit(16);
    u8::try_from(d(pair[0])? * 16 + d(pair[1])?).ok()
}

/// Hex-строка без разделителей → байты.
fn hex_bytes(s: &str) -> Result<Vec<u8>, String> {
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) {
        return Err(format!("odd hex length {}", b.len()));
    }
    b.chunks(2).map(|p| hex_byte(p).ok_or_else(|| format!("bad hex in {s:?}"))).collect()
}

fn not_empty(name: String) -> Result<String, String> {
    if name.is_empty() { Err("empty name".into()) } else { Ok(name) }
}

/// Строка записи семейства `family` → запись пакета `pack`.
pub(super) fn parse(family: Family, pack: u32, line: &str) -> Result<Record, String> {
    let e = |e: serde_json::Error| e.to_string();
    Ok(match family {
        Family::Raw => {
            let r: Raw = serde_json::from_str(line).map_err(e)?;
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(&r.bytes)
                .map_err(|e| format!("bytes: {e}"))?;
            if bytes.len() != r.size as usize {
                return Err(format!("size {} but {} bytes", r.size, bytes.len()));
            }
            Record {
                pack,
                name: not_empty(r.name)?,
                aliases: r.aliases,
                flags: r.flags,
                body: Body::Raw {
                    kind: r.kind,
                    object: r.object,
                    section: r.section,
                    size: r.size,
                    align: r.align,
                    bytes,
                    relocs: r
                        .relocs
                        .into_iter()
                        .map(|x| Reloc {
                            off: x.off,
                            size: x.size,
                            kind: x.kind,
                            target: x.target,
                            target_kind: x.target_kind,
                        })
                        .collect(),
                    callees: named(r.callees),
                },
            }
        }
        Family::GhidraFid => {
            let r: Fid = serde_json::from_str(line).map_err(e)?;
            let hashes = |v: Vec<String>| v.iter().map(|h| hex_u64(h)).collect::<Result<_, _>>();
            Record {
                pack,
                name: not_empty(r.name)?,
                aliases: Vec::new(),
                flags: r.flags,
                body: Body::GhidraFid {
                    code_unit_size: r.code_unit_size,
                    full_hash: hex_u64(&r.full_hash)?,
                    specific_hash: hex_u64(&r.specific_hash)?,
                    specific_hash_additional_size: r.specific_hash_additional_size,
                    parent_hashes: hashes(r.parent_hashes)?,
                    child_hashes: hashes(r.child_hashes)?,
                    library: r.library.map(|l| FidLibrary {
                        family: l.family,
                        version: l.version,
                        variant: l.variant,
                    }),
                    domain_path: r.domain_path,
                },
            }
        }
        Family::Flirt => {
            let r: Flirt = serde_json::from_str(line).map_err(e)?;
            let p = r.pattern.as_bytes();
            if p.len() != r.pattern_len as usize * 2 {
                return Err(format!("pattern of {} chars, pattern_len {}", p.len(), r.pattern_len));
            }
            let mut pattern = Vec::with_capacity(p.len() / 2);
            let mut mask = Vec::with_capacity(p.len() / 2);
            for pair in p.chunks(2) {
                if pair == b".." {
                    pattern.push(0);
                    mask.push(false);
                } else {
                    pattern.push(hex_byte(pair).ok_or("bad pattern hex")?);
                    mask.push(true);
                }
            }
            let crc16 = u16::try_from(hex_u64(&r.crc16)?).map_err(|_| "crc16 over 16 bits")?;
            let tail = r
                .tail
                .into_iter()
                .map(|t| {
                    let b = hex_u64(&t.byte)?;
                    Ok((t.off, u8::try_from(b).map_err(|_| "tail byte over 8 bits")?))
                })
                .collect::<Result<_, String>>()?;
            Record {
                pack,
                name: not_empty(r.name)?,
                aliases: Vec::new(),
                flags: r.flags,
                body: Body::Flirt {
                    pattern,
                    mask,
                    crc_len: r.crc_len,
                    crc16,
                    total_len: r.total_len,
                    tail,
                    publics: named(r.publics),
                    refs: named(r.refs),
                },
            }
        }
        Family::Bnsig => {
            let r: Bnsig = serde_json::from_str(line).map_err(e)?;
            let pattern = hex_bytes(&r.pattern)?;
            let mask = hex_bytes(&r.mask)?;
            if pattern.len() != mask.len() {
                return Err(format!("pattern {} bytes, mask {}", pattern.len(), mask.len()));
            }
            Record {
                pack,
                name: not_empty(r.name)?,
                aliases: Vec::new(),
                flags: r.flags,
                body: Body::Bnsig {
                    pattern,
                    mask,
                    pattern_offset: r.pattern_offset,
                    callees: named(r.callees),
                    is_bridge: r.is_bridge,
                },
            }
        }
    })
}

/// Строка `relations.jsonl` → (`superior`?, ключ).
pub(super) fn relation(line: &str) -> Result<(bool, u64), String> {
    let r: Relation = serde_json::from_str(line).map_err(|e| e.to_string())?;
    let sup = match r.kind.as_str() {
        "superior" => true,
        "inferior" => false,
        k => return Err(format!("relation kind {k:?}")),
    };
    Ok((sup, hex_u64(&r.key)?))
}
