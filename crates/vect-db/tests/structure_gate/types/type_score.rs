//! Q0 type grading, exact denominator identity, and monotonic record policy.
//!
//! No file access and no type inference here. Only the caller binds PDB truth
//! and emits observations on the stripped path: unbound observations stay rows.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) enum Class {
    Int { signed: bool, bits: u16 },
    Ptr,
    Float(u16),
    Aggregate,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) enum Evidence {
    Known(Class),
    Unknown(String),
}

impl Evidence {
    fn valid(&self) -> bool {
        match self {
            Self::Unknown(reason) => !reason.trim().is_empty(),
            Self::Known(Class::Int { bits, .. } | Class::Float(bits)) => *bits != 0,
            Self::Known(Class::Ptr | Class::Aggregate) => true,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Verdict<'a> {
    Correct,
    Wrong,
    Unknown { truth: Option<&'a str>, inferred: Option<&'a str> },
}

impl Verdict<'_> {
    pub(super) fn status(self) -> &'static str {
        match self {
            Self::Correct => "Correct",
            Self::Wrong => "Wrong",
            Self::Unknown { .. } => "Unknown",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) enum Category {
    Param,
    Local,
    Legacy,
}

/// The exact native procedure and reference slot; aliases may share an RVA.
/// `slot` is a caller-provided stable reference identity, never an inferred name.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Id {
    pub profile: String,
    pub image: String,
    pub source: String,
    pub module: usize,
    pub procedure: u32,
    pub rva: u64,
    pub function: String,
    pub category: Category,
    pub variable: String,
    pub slot: String,
}

impl Id {
    fn label(&self) -> String {
        format!(
            "{} {} module {} procedure {} RVA {:#x} {} {:?} {:?} [{}]",
            self.image,
            self.source,
            self.module,
            self.procedure,
            self.rva,
            self.function,
            self.category,
            self.variable,
            self.slot,
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TypeRow {
    pub truth: Evidence,
    /// Immutable raw reference evidence (for example TPI/record/placement
    /// identity), not an inferred binding and not just the normalized class.
    pub truth_id: String,
    pub inferred: Evidence,
    /// Selected structural binding on the observed side only. Never PDB truth.
    pub inferred_id: Option<String>,
}

impl TypeRow {
    pub(super) fn verdict(&self) -> Verdict<'_> {
        match (&self.truth, &self.inferred) {
            (Evidence::Known(truth), Evidence::Known(inferred)) => {
                if truth == inferred {
                    Verdict::Correct
                } else {
                    Verdict::Wrong
                }
            }
            (truth, inferred) => {
                let truth = match truth {
                    Evidence::Known(_) => None,
                    Evidence::Unknown(reason) => Some(reason.as_str()),
                };
                let inferred = match inferred {
                    Evidence::Known(_) => None,
                    Evidence::Unknown(reason) => Some(reason.as_str()),
                };
                Verdict::Unknown { truth, inferred }
            }
        }
    }
}

#[derive(Clone, Debug, Default)]
pub(super) struct Census {
    rows: BTreeMap<Id, TypeRow>,
}

impl Census {
    pub(super) fn insert(&mut self, id: Id, row: TypeRow) -> Result<(), String> {
        if [id.profile.as_str(), &id.image, &id.source, &id.function, &id.slot]
            .iter()
            .any(|value| value.trim().is_empty())
        {
            return Err(format!("empty denominator identity: {}", id.label()));
        }
        if row.truth_id.trim().is_empty()
            || !row.truth.valid()
            || !row.inferred.valid()
            || row.inferred_id.as_ref().is_some_and(|id| id.trim().is_empty())
        {
            return Err(format!("invalid reference or inferred evidence: {}", id.label()));
        }
        match self.rows.entry(id) {
            std::collections::btree_map::Entry::Vacant(slot) => {
                slot.insert(row);
                Ok(())
            }
            std::collections::btree_map::Entry::Occupied(slot) => {
                Err(format!("duplicate denominator row: {}", slot.key().label()))
            }
        }
    }

    pub(super) fn rows(&self) -> &BTreeMap<Id, TypeRow> {
        &self.rows
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Fraction {
    pub numerator: usize,
    pub denominator: usize,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct Counts {
    pub correct: usize,
    pub wrong: usize,
    pub unknown: usize,
}

impl Counts {
    fn add(&mut self, verdict: Verdict<'_>) {
        match verdict {
            Verdict::Correct => self.correct += 1,
            Verdict::Wrong => self.wrong += 1,
            Verdict::Unknown { .. } => self.unknown += 1,
        }
    }

    pub(super) fn total(self) -> usize {
        self.correct + self.wrong + self.unknown
    }

    pub(super) fn precision(self) -> Option<Fraction> {
        let denominator = self.correct + self.wrong;
        (denominator != 0).then_some(Fraction { numerator: self.correct, denominator })
    }

    pub(super) fn recall(self) -> Option<Fraction> {
        let denominator = self.total();
        (denominator != 0).then_some(Fraction { numerator: self.correct, denominator })
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct Categories {
    pub param: Counts,
    pub local: Counts,
    pub legacy: Counts,
}

impl Categories {
    fn add(&mut self, category: Category, verdict: Verdict<'_>) {
        match category {
            Category::Param => self.param.add(verdict),
            Category::Local => self.local.add(verdict),
            Category::Legacy => self.legacy.add(verdict),
        }
    }

    fn get(self, category: Category) -> Counts {
        match category {
            Category::Param => self.param,
            Category::Local => self.local,
            Category::Legacy => self.legacy,
        }
    }
}

#[derive(Debug, Default, Eq, PartialEq)]
pub(super) struct Report<'a> {
    pub overall: Categories,
    pub profiles: BTreeMap<&'a str, Categories>,
}

pub(super) fn summarize(census: &Census) -> Report<'_> {
    let mut report = Report::default();
    for (id, row) in census.rows() {
        let verdict = row.verdict();
        report.overall.add(id.category, verdict);
        report.profiles.entry(id.profile.as_str()).or_default().add(id.category, verdict);
    }
    report
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Mode {
    Strict,
    Refresh,
}

#[derive(Debug, Default, Eq, PartialEq)]
pub(super) struct Assessment {
    pub changes: Vec<String>,
    pub violations: Vec<String>,
}

/// First phase: validate denominator/reference identity and monotonicity.
/// Do not let an improvement elsewhere buy a regression on this variable.
pub(super) fn assess(baseline: &Census, observed: &Census) -> Assessment {
    let mut result = Assessment::default();
    let old = baseline.rows();
    let new = observed.rows();
    if old.is_empty() || new.is_empty() {
        result.violations.push("empty Q0 type denominator".into());
    }
    let ids: BTreeSet<_> = old.keys().chain(new.keys()).collect();
    for id in ids {
        match (old.get(id), new.get(id)) {
            (Some(before), Some(after)) => {
                if before.truth != after.truth || before.truth_id != after.truth_id {
                    result.violations.push(format!(
                        "{}: reference truth changed {:?} [{}] -> {:?} [{}]",
                        id.label(),
                        before.truth,
                        before.truth_id,
                        after.truth,
                        after.truth_id,
                    ));
                }
                if before == after {
                    continue;
                }
                let old_verdict = before.verdict();
                let new_verdict = after.verdict();
                let change = format!(
                    "{}: {} -> {}; inference {:?} -> {:?}; binding {:?} -> {:?}",
                    id.label(),
                    old_verdict.status(),
                    new_verdict.status(),
                    before.inferred,
                    after.inferred,
                    before.inferred_id,
                    after.inferred_id,
                );
                if (old_verdict == Verdict::Correct && new_verdict != Verdict::Correct)
                    || (old_verdict != Verdict::Wrong && new_verdict == Verdict::Wrong)
                {
                    result.violations.push(change.clone());
                }
                result.changes.push(change);
            }
            (Some(_), None) => {
                result.violations.push(format!("missing denominator row: {}", id.label()))
            }
            (None, Some(_)) => {
                result.violations.push(format!("added denominator row: {}", id.label()))
            }
            (None, None) => unreachable!("row identity came from a census"),
        }
    }
    let before = summarize(baseline);
    let after = summarize(observed);
    let profiles: BTreeSet<_> = before.profiles.keys().chain(after.profiles.keys()).collect();
    for profile in profiles {
        let old = before.profiles.get(profile).copied().unwrap_or_default();
        let new = after.profiles.get(profile).copied().unwrap_or_default();
        for category in [Category::Param, Category::Local, Category::Legacy] {
            let (old, new) = (old.get(category), new.get(category));
            if new.correct < old.correct {
                result.violations.push(format!(
                    "{profile} {category:?}: Correct fell {} -> {}",
                    old.correct, new.correct
                ));
            }
            if new.wrong > old.wrong {
                result.violations.push(format!(
                    "{profile} {category:?}: Wrong grew {} -> {}",
                    old.wrong, new.wrong
                ));
            }
        }
    }
    result
}

/// Second phase: strict execution requires exact reproduction; only an
/// explicit refresh can accept a policy-passing delta. The caller owns I/O.
/// Refresh cannot bootstrap an empty record or silently change PDB truth.
pub(super) fn check(
    baseline: &Census,
    observed: &Census,
    mode: Mode,
) -> Result<Assessment, String> {
    let assessment = assess(baseline, observed);
    if !assessment.violations.is_empty() {
        return Err(assessment.violations.join("\n"));
    }
    if mode == Mode::Strict && !assessment.changes.is_empty() {
        return Err(format!(
            "Q0 type record changed; explicit refresh required\n{}",
            assessment.changes.join("\n")
        ));
    }
    Ok(assessment)
}

#[cfg(test)]
mod tests {
    use super::*;

    const I32: Evidence = Evidence::Known(Class::Int { signed: true, bits: 32 });
    const U32: Evidence = Evidence::Known(Class::Int { signed: false, bits: 32 });
    const PTR: Evidence = Evidence::Known(Class::Ptr);
    const F64: Evidence = Evidence::Known(Class::Float(64));
    const AGG: Evidence = Evidence::Known(Class::Aggregate);

    fn id(profile: &str, category: Category, variable: &str) -> Id {
        Id {
            profile: profile.into(),
            image: format!("fixture-{profile}"),
            source: "fixture.c".into(),
            module: 2,
            procedure: 160,
            rva: 0x1030,
            function: "proof".into(),
            category,
            variable: variable.into(),
            slot: format!("pdb-record:{variable}"),
        }
    }

    fn row(truth: Evidence, inferred: Evidence) -> TypeRow {
        TypeRow {
            truth,
            truth_id: "TPI=0x74;fixture=owned-test".into(),
            inferred,
            inferred_id: None,
        }
    }

    fn unknown(reason: &str) -> Evidence {
        Evidence::Unknown(reason.into())
    }

    fn capture(rows: impl IntoIterator<Item = (Id, TypeRow)>) -> Census {
        let mut census = Census::default();
        for (k, row) in rows {
            census.insert(k, row).unwrap();
        }
        census
    }

    #[test]
    fn grade_positive_class_sign_and_width_and_unknown_reasons() {
        const I64: Evidence = Evidence::Known(Class::Int { signed: true, bits: 64 });
        const F32: Evidence = Evidence::Known(Class::Float(32));
        for evidence in [I32, U32, I64, PTR, F32, F64, AGG] {
            assert_eq!(row(evidence.clone(), evidence).verdict(), Verdict::Correct);
        }
        for other in [U32, I64, PTR, F32, F64, AGG] {
            assert_eq!(row(I32, other).verdict(), Verdict::Wrong);
        }
        assert_eq!(row(F64, F32).verdict(), Verdict::Wrong);
        assert_eq!(
            row(unknown("unsupported TPI"), PTR).verdict(),
            Verdict::Unknown { truth: Some("unsupported TPI"), inferred: None }
        );
        assert_eq!(
            row(I32, unknown("carrier only")).verdict(),
            Verdict::Unknown { truth: None, inferred: Some("carrier only") }
        );
        assert_eq!(
            row(unknown("unsupported TPI"), unknown("no binding")).verdict(),
            Verdict::Unknown { truth: Some("unsupported TPI"), inferred: Some("no binding") }
        );
    }

    #[test]
    fn report_keeps_profiles_roles_and_undefined_denominators_separate() {
        let data = capture([
            (id("x64-Od", Category::Param, "a"), row(I32, I32)),
            (id("x64-Od", Category::Param, "b"), row(I32, PTR)),
            (id("x64-Od", Category::Param, "c"), row(I32, unknown("no role"))),
            (id("x64-Od", Category::Local, "tmp"), row(F64, unknown("no range binding"))),
            (id("x86-O2", Category::Local, "tmp"), row(AGG, AGG)),
        ]);
        let stats = summarize(&data);
        assert_eq!(stats.overall.param.total(), 3);
        assert_eq!(
            stats.overall.param.precision(),
            Some(Fraction { numerator: 1, denominator: 2 })
        );
        assert_eq!(stats.overall.param.recall(), Some(Fraction { numerator: 1, denominator: 3 }));
        assert_eq!(stats.overall.local.recall(), Some(Fraction { numerator: 1, denominator: 2 }));
        assert_eq!(stats.profiles["x64-Od"].local.precision(), None);
        assert_eq!(
            stats.profiles["x64-Od"].local.recall(),
            Some(Fraction { numerator: 0, denominator: 1 })
        );
        assert_eq!(stats.profiles["x86-O2"].param.recall(), None);
        assert_eq!(summarize(&Census::default()).overall.param.precision(), None);
    }

    #[test]
    fn correct_decline_is_rejected_even_when_wrong_declines_and_profiles_do_not_offset() {
        let a = id("x64-Od", Category::Param, "a");
        let b = id("x64-Od", Category::Param, "b");
        let c = id("x86-O2", Category::Param, "c");
        let d = id("x64-Od", Category::Local, "d");
        let old = capture([
            (a.clone(), row(I32, I32)),
            (b.clone(), row(I32, PTR)),
            (c.clone(), row(I32, unknown("no binding"))),
            (d.clone(), row(F64, unknown("no binding"))),
        ]);
        let new = capture([
            (a, row(I32, unknown("forced Unknown"))),
            (b, row(I32, unknown("no binding"))),
            (c, row(I32, I32)),
            (d, row(F64, F64)),
        ]);
        let note = check(&old, &new, Mode::Refresh).unwrap_err();
        assert!(
            note.contains("proof") && note.contains("a") && note.contains("Correct -> Unknown"),
            "{note}"
        );
        assert!(note.contains("x64-Od Param: Correct fell 1 -> 0"), "{note}");
    }

    #[test]
    fn new_wrong_is_rejected_even_when_correct_grows_and_equal_total_swaps_are_caught() {
        let a = id("x64-Od", Category::Param, "a");
        let b = id("x64-Od", Category::Param, "b");
        let c = id("x64-Od", Category::Param, "c");
        let old = capture([
            (a.clone(), row(I32, unknown("raw carrier"))),
            (b.clone(), row(I32, unknown("raw carrier"))),
            (c.clone(), row(I32, I32)),
        ]);
        let grown = capture([
            (a.clone(), row(I32, PTR)),
            (b.clone(), row(I32, I32)),
            (c.clone(), row(I32, I32)),
        ]);
        let note = check(&old, &grown, Mode::Refresh).unwrap_err();
        assert!(
            note.contains("x64-Od Param: Wrong grew 0 -> 1") && note.contains("Unknown -> Wrong"),
            "{note}"
        );
        let swapped = capture([
            (a, row(I32, I32)),
            (b, row(I32, unknown("raw carrier"))),
            (c, row(I32, unknown("raw carrier"))),
        ]);
        assert_eq!(summarize(&old), summarize(&swapped));
        let note = check(&old, &swapped, Mode::Refresh).unwrap_err();
        assert!(note.contains("Correct -> Unknown") && note.contains("proof"), "{note}");
    }

    #[test]
    fn lost_shifted_and_rebound_truth_cannot_be_refreshed() {
        let a = id("x64-Od", Category::Param, "a");
        let b = id("x64-Od", Category::Local, "b");
        let old = capture([(a.clone(), row(I32, I32)), (b.clone(), row(AGG, AGG))]);
        let mut shifted = a.clone();
        shifted.rva += 1;
        let mut moved = b.clone();
        moved.slot = "pdb-record:other".into();
        let new = capture([(shifted, row(I32, I32)), (moved, row(AGG, AGG))]);
        assert_eq!(summarize(&old), summarize(&new));
        let note = check(&old, &new, Mode::Refresh).unwrap_err();
        assert!(
            note.contains("missing denominator row") && note.contains("added denominator row"),
            "{note}"
        );
        let mut rebound = row(I32, I32);
        rebound.truth_id = "other TPI at same class".into();
        let changed = capture([(a, rebound), (b, row(AGG, AGG))]);
        assert_eq!(summarize(&old), summarize(&changed));
        let note = check(&old, &changed, Mode::Refresh).unwrap_err();
        assert!(note.contains("reference truth changed"), "{note}");
        assert!(check(&old, &Census::default(), Mode::Refresh).is_err());
    }

    #[test]
    fn improvement_needs_an_explicit_policy_checked_refresh_and_is_reproducible() {
        let a = id("x64-Od", Category::Param, "a");
        let b = id("x64-Od", Category::Local, "b");
        let old = capture([(a.clone(), row(I32, unknown("carrier"))), (b.clone(), row(AGG, PTR))]);
        let new = capture([(b.clone(), row(AGG, AGG)), (a.clone(), row(I32, I32))]);
        assert!(check(&old, &new, Mode::Strict).unwrap_err().contains("explicit refresh"));
        let changes = check(&old, &new, Mode::Refresh).unwrap();
        assert_eq!(changes.changes.len(), 2);
        assert!(changes.violations.is_empty());
        let reordered = capture([(a, row(I32, I32)), (b, row(AGG, AGG))]);
        assert_eq!(new.rows(), reordered.rows());
        assert_eq!(assess(&old, &new), assess(&old, &reordered));
        assert!(check(&new, &reordered, Mode::Strict).unwrap().changes.is_empty());
    }

    #[test]
    fn duplicate_or_invalid_evidence_cannot_enter_the_census() {
        let key = id("x64-Od", Category::Param, "a");
        let mut data = capture([(key.clone(), row(I32, I32))]);
        assert!(data.insert(key.clone(), row(I32, PTR)).unwrap_err().contains("duplicate"));
        assert_eq!(data.rows()[&key].verdict(), Verdict::Correct);
        let other = id("x64-Od", Category::Param, "b");
        assert!(data.insert(other.clone(), row(I32, unknown("  "))).is_err());
        assert!(data.insert(other.clone(), row(I32, Evidence::Known(Class::Float(0)))).is_err());
        let mut missing_truth = row(I32, I32);
        missing_truth.truth_id.clear();
        assert!(data.insert(other, missing_truth).is_err());
    }

    #[test]
    fn explicit_unknown_local_remains_in_the_exact_recall_denominator() {
        let param = id("x86-O2", Category::Param, "arg");
        let mut local = id("x86-O2", Category::Local, "");
        local.slot = "S_LOCAL:284".into();
        let no_class = row(unknown("unsupported TPI"), unknown("no unique live slot"));
        let baseline = capture([(param.clone(), row(I32, I32)), (local.clone(), no_class.clone())]);
        let dropped = capture([(param.clone(), row(I32, I32))]);
        let before = summarize(&baseline);
        let after = summarize(&dropped);
        assert_eq!(before.overall.param, after.overall.param);
        assert_eq!(before.overall.local.unknown, 1);
        assert_eq!(before.overall.local.precision(), None);
        assert_eq!(before.overall.local.recall(), Some(Fraction { numerator: 0, denominator: 1 }));
        assert_eq!(after.overall.local.recall(), None);
        let loss = check(&baseline, &dropped, Mode::Refresh).unwrap_err();
        assert!(loss.contains("missing denominator row") && loss.contains("S_LOCAL:284"), "{loss}");
        local.category = Category::Param;
        let relabeled = capture([(param, row(I32, I32)), (local, no_class)]);
        let shift = check(&baseline, &relabeled, Mode::Refresh).unwrap_err();
        assert!(
            shift.contains("missing denominator row") && shift.contains("added denominator row"),
            "{shift}"
        );
    }

    #[test]
    fn compensated_wrong_swap_still_fails_for_the_exact_variable() {
        let a = id("x64-Od", Category::Local, "a");
        let b = id("x64-Od", Category::Local, "b");
        let baseline = capture([(a.clone(), row(I32, PTR)), (b.clone(), row(I32, I32))]);
        let swapped = capture([(a, row(I32, I32)), (b, row(I32, PTR))]);
        assert_eq!(summarize(&baseline), summarize(&swapped));
        let note = check(&baseline, &swapped, Mode::Refresh).unwrap_err();
        assert!(note.contains("proof Local \"b\"") && note.contains("Correct -> Wrong"), "{note}");
    }
}
