//! Q0 distances: join independently measured PE C and reference compiler evidence.
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use super::{ImageRows, Reading, fixtures, ownership, snapshot};

#[path = "shape_ratchet.rs"]
mod ratchet;

const FIELDS: [&str; 8] = ["&&", "||", "?:", "for", "while", "do", "if_depth", "goto"];

#[derive(Default, serde::Serialize)]
struct Totals {
    binaries: usize,
    direct: usize,
    complete: usize,
    partial: usize,
    not_discovered: usize,
    no_cfg: usize,
    unprinted: usize,
    uncountable: usize,
    nonmain_procedures: usize,
    mixed_file_procedures: usize,
    no_lines_procedures: usize,
    no_code_procedures: usize,
    name_not_in_source: usize,
    source_only_site_names: usize,
    source_only_list_names: usize,
    source_only_other_file: usize,
    source_only_unresolved: usize,
    distance: [usize; 8],
    sum: usize,
}

impl Totals {
    fn add(&mut self, o: &Self) {
        self.binaries += o.binaries;
        self.direct += o.direct;
        self.complete += o.complete;
        self.partial += o.partial;
        self.not_discovered += o.not_discovered;
        self.no_cfg += o.no_cfg;
        self.unprinted += o.unprinted;
        self.uncountable += o.uncountable;
        self.nonmain_procedures += o.nonmain_procedures;
        self.mixed_file_procedures += o.mixed_file_procedures;
        self.no_lines_procedures += o.no_lines_procedures;
        self.no_code_procedures += o.no_code_procedures;
        self.name_not_in_source += o.name_not_in_source;
        self.source_only_site_names += o.source_only_site_names;
        self.source_only_list_names += o.source_only_list_names;
        self.source_only_other_file += o.source_only_other_file;
        self.source_only_unresolved += o.source_only_unresolved;
        for (sum, diff) in self.distance.iter_mut().zip(o.distance) {
            *sum += diff;
        }
        self.sum += o.sum;
    }
}

pub(super) fn verify(corpus: &Path, printed: &[ImageRows]) -> Result<(), String> {
    let repo = corpus.parent().ok_or("corpus has no repository parent")?;
    let source = snapshot::Snapshot::read(repo)?;
    let targets: BTreeSet<_> = printed
        .iter()
        .filter_map(|row| {
            (!matches!(row.image.as_str(), "traps-x86-Od" | "traps-x64-Od")).then_some(&row.image)
        })
        .collect();
    if targets.iter().copied().ne(source.targets.keys()) {
        return Err("Q0 source and printed compiler profile inventories disagree".into());
    }
    let mut record = ratchet::Record::new();
    let mut all = Totals::default();
    let mut profiles = BTreeMap::<&str, Totals>::new();
    insert(&mut record, "fields", &[], &FIELDS);
    for row in printed {
        if !targets.contains(&row.image) {
            continue;
        }
        let totals =
            image(corpus, row, &source, &mut record).map_err(|e| format!("{}: {e}", row.image))?;
        all.add(&totals);
        let (_, arch) = row.image.split_once('-').ok_or("invalid Q0 target name")?;
        profiles.entry(arch).or_default().add(&totals);
    }
    let expected = ["x64-O1", "x64-O2", "x64-Od", "x86-O1", "x86-O2", "x86-Od"];
    if profiles.keys().copied().ne(expected) || profiles.values().any(|t| t.complete == 0) {
        return Err("Q0 distance not measured for all six MSVC profiles".into());
    }
    for (profile, totals) in &profiles {
        insert(&mut record, "profile", &[profile], totals);
    }
    insert(&mut record, "total", &[], &all);
    println!("Q0_PAIRED\t{}", serde_json::to_string(&all).expect("serialize Q0 distances"));
    let path = root_record(repo);
    if std::env::var("VECTRE_STRUCTURE_RECORD").as_deref() == Ok("1") {
        fixtures::replace_record(&path, &ratchet::encode(&record))
            .map_err(|e| format!("{}: {e}", path.display()))?;
        return Ok(());
    }
    let expected = fixtures::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let expected =
        std::str::from_utf8(&expected).map_err(|e| format!("{}: {e}", path.display()))?;
    ratchet::compare(expected, &record)
}

fn root_record(repo: &Path) -> std::path::PathBuf {
    repo.join("crates/vect-db/tests/shape.recorded")
}

fn image(
    corpus: &Path,
    printed: &ImageRows,
    source: &snapshot::Snapshot,
    result: &mut ratchet::Record,
) -> Result<Totals, String> {
    let image = &printed.image;
    let known = source.units(image)?;
    // Both names come from the already verified compiler-matrix inventory.
    // The PE is the exact byte input to the unrelated no-PDB product run.
    let pe = fixtures::read(&corpus.join("build").join(format!("{image}.exe")))
        .map_err(|e| e.to_string())?;
    if snapshot::sha256(&pe) != printed.pe_sha256 {
        return Err("PE changed between printing and pairing".into());
    }
    let pdb = fixtures::read(&corpus.join("build").join(format!("{image}.pdb")))
        .map_err(|e| e.to_string())?;
    let units = ownership::observe(&pe, &pdb, image, &known)?;
    let source = &source.targets[image];
    let detected: BTreeMap<_, _> = printed.rows.iter().map(|r| (r.rva, &r.reading)).collect();
    let mut totals = Totals { binaries: 1, ..Totals::default() };
    for unit in units {
        let tu = &source[&unit.source];
        let mut matched = BTreeSet::new();
        let mut other_origin = BTreeSet::new();
        let dbi = unit.module.to_string();
        for proc in unit.procedures {
            let record = proc.record.to_string();
            let identity = [image.as_str(), &unit.source, &dbi, &record, &proc.name];
            match proc.evidence {
                ownership::Evidence::Direct(rva) => {
                    if let Some(counts) = tu.get(&proc.name) {
                        if !matched.insert(proc.name.clone()) {
                            return Err(format!(
                                "more than one exact native record for {}:{}",
                                unit.source, proc.name
                            ));
                        }
                        totals.direct += 1;
                        let score = measure(rva, *counts, detected.get(&rva).copied(), &mut totals);
                        insert(result, "function", &identity, &score);
                    } else {
                        totals.name_not_in_source += 1;
                        insert(result, "procedure", &identity, &("exact_source_file_no_name", rva));
                    }
                }
                reason => {
                    let label = match reason {
                        ownership::Evidence::Direct(_) => unreachable!(),
                        ownership::Evidence::NonMainFile => {
                            totals.nonmain_procedures += 1;
                            other_origin.insert(proc.name.clone());
                            "nonmain_file"
                        }
                        ownership::Evidence::MixedFiles => {
                            totals.mixed_file_procedures += 1;
                            "mixed_files"
                        }
                        ownership::Evidence::NoLines => {
                            totals.no_lines_procedures += 1;
                            "no_lines"
                        }
                        ownership::Evidence::NoFileBackedCode => {
                            totals.no_code_procedures += 1;
                            "no_file_backed_code"
                        }
                    };
                    insert(result, "procedure", &identity, &label);
                }
            }
        }
        for (name, counts) in tu {
            if matched.contains(name) {
                continue;
            }
            let why = if unit.inline_sites.binary_search(name).is_ok() {
                totals.source_only_site_names += 1;
                "inline_site_name_only"
            } else if unit.inline_list.binary_search(name).is_ok() {
                totals.source_only_list_names += 1;
                "inline_list_name_only"
            } else if other_origin.contains(name) {
                totals.source_only_other_file += 1;
                "nonmain_name_collision"
            } else {
                totals.source_only_unresolved += 1;
                "unresolved"
            };
            insert(result, "source_only", &[image, &unit.source, name], &(why, counts));
        }
    }
    insert(result, "binary", &[image], &(&printed.pe_sha256, snapshot::sha256(&pdb), &totals));
    Ok(totals)
}

#[derive(serde::Serialize)]
struct Score {
    rva: u64,
    status: &'static str,
    source: snapshot::SourceCounts,
    #[serde(skip_serializing_if = "Option::is_none")]
    printed: Option<[usize; 12]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    distance: Option<[usize; 8]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sum: Option<usize>,
}

fn measure(
    rva: u64,
    source: snapshot::SourceCounts,
    reading: Option<&Reading>,
    totals: &mut Totals,
) -> Score {
    let mut row = Score { rva, status: "", source, printed: None, distance: None, sum: None };
    row.status = match reading {
        Some(Reading::Complete { counts: c }) => {
            let printed = [
                c.logical_and,
                c.logical_or,
                c.ternary,
                c.for_loops,
                c.while_loops,
                c.do_loops,
                c.if_depth,
                c.gotos,
                c.parentheses,
                c.casts,
                c.locals,
                c.copies,
            ];
            let diff = std::array::from_fn(|i| source[i].abs_diff(printed[i]));
            let sum = diff.iter().sum();
            for (total, diff) in totals.distance.iter_mut().zip(diff) {
                *total += diff;
            }
            totals.complete += 1;
            totals.sum += sum;
            row.printed = Some(printed);
            row.distance = Some(diff);
            row.sum = Some(sum);
            "complete"
        }
        Some(Reading::Partial) => {
            totals.partial += 1;
            "partial"
        }
        Some(Reading::NoCfg) => {
            totals.no_cfg += 1;
            "no_cfg"
        }
        Some(Reading::Unprinted) => {
            totals.unprinted += 1;
            "unprinted"
        }
        Some(Reading::Uncountable { .. }) => {
            totals.uncountable += 1;
            "uncountable"
        }
        None => {
            totals.not_discovered += 1;
            "not_discovered"
        }
    };
    row
}

fn insert(
    record: &mut ratchet::Record,
    kind: &str,
    identity: &[&str],
    value: &impl serde::Serialize,
) {
    let id = serde_json::to_string(identity).expect("serialize Q0 identifiers");
    let value = serde_json::to_string(value).expect("serialize Q0 evidence");
    let key = format!("{kind} {id}");
    assert!(record.insert(key.clone(), value).is_none(), "duplicate Q0 row {key}");
}
