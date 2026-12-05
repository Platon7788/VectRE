//! The x87 programs (`corpus/x87`, `cargo xtask corpus --x87`): 32-bit code
//! that keeps its floating-point values on the x87 stack.

mod common;
use common::corpus::corpus_pairs;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use iced_x86::{Decoder, Instruction, Mnemonic};
use vect_db::queries::{Function, cfg, functions};
use vect_db::{Database, ImageInput, decompile};
use vect_decomp::DiagnosticKind;

const BUILDS: [&str; 4] = ["x87-precise-Od", "x87-precise-O2", "x87-fast-Od", "x87-fast-O2"];

struct Program {
    db: Database,
    img: ImageInput,
    /// The program's own functions by name.
    by_name: BTreeMap<String, u64>,
}

impl Program {
    fn open(build: &str) -> Self {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/x87");
        let source = std::fs::read_to_string(dir.join("src/x87.c")).unwrap();
        // `NOINLINE double average(const double *a, int n) {`
        let own: BTreeSet<&str> = source
            .lines()
            .filter_map(|l| l.strip_prefix("NOINLINE ")?.split_once('(')?.0.rsplit(' ').next())
            .collect();
        let exe = dir.join("build").join(format!("{build}.exe"));
        let (db, img) = vect_db::open_path_with_sidecar(&exe, &vect_image::Cancel::none()).unwrap();
        let pdb = std::fs::read(exe.with_extension("pdb")).unwrap();
        let by_name = vect_symbols::pdb_functions(&pdb, img.parsed(&db).base())
            .unwrap()
            .into_iter()
            .map(|f| (f.name.trim_start_matches('_').to_owned(), f.addr))
            .filter(|(name, _)| own.contains(name.as_str()))
            .collect();
        Self { db, img, by_name }
    }

    /// The printed C of `name` and whether it is complete.
    fn c(&self, name: &str) -> (&str, bool) {
        let p = decompile(&self.db, self.img, Function::new(&self.db, self.by_name[name]));
        (&p.value.text, p.done)
    }
}

#[test]
fn every_function_has_c() {
    for build in BUILDS {
        let program = Program::open(build);
        assert!(program.by_name.len() > 20, "{build}: {:?}", program.by_name);
        let names = program.by_name.keys().map(String::as_str);
        let without: Vec<&str> = names.filter(|n| program.c(n).0.is_empty()).collect();
        assert!(without.is_empty(), "{build}: {without:?}");
    }
}

/// `fcomp; fnstsw ax; test ah, 5` is a comparison of two doubles, and `fild`
/// the conversion of an integer.
#[test]
fn comparisons_and_integers_are_exact() {
    for build in BUILDS {
        let program = Program::open(build);
        for name in ["compare", "compare_le", "below", "from_int", "from_short"] {
            // The linker folds equal functions. One compare is tested by
            // `test ah, cl`, which leaves the status word in the text.
            if !program.by_name.contains_key(name) || (build, name) == ("x87-fast-O2", "compare_le")
            {
                continue;
            }
            let (text, done) = program.c(name);
            assert!(
                done,
                "{build} {name}:
{text}"
            );
        }
    }
}

/// The compiler's `_ftol2` takes its argument from the x87 stack, which no
/// declaration in C says: a call of it is the conversion it computes.
#[test]
fn a_conversion_by_a_helper_is_a_conversion() {
    for build in BUILDS {
        let program = Program::open(build);
        let helped = [("to_int", "(int32_t)"), ("to_i64", "(int64_t)")];
        // The linker folds equal functions.
        for (name, conversion) in
            helped.into_iter().filter(|(n, _)| program.by_name.contains_key(*n))
        {
            let (text, done) = program.c(name);
            assert!(
                done && text.contains(conversion),
                "{build} {name}:
{text}"
            );
        }
    }
}

/// Arithmetic reads as arithmetic, and the last digits are all that is uncertain.
#[test]
fn arithmetic_reads_as_arithmetic() {
    for build in BUILDS {
        let program = Program::open(build);
        for (name, sums) in [("hypot2", " * "), ("average", " / (double)")] {
            let f = Function::new(&program.db, program.by_name[name]);
            let p = decompile(&program.db, program.img, f);
            let text = &p.value.text;
            let kinds: Vec<_> = p.diagnostics.iter().map(|d| &d.kind).collect();
            assert_eq!(
                kinds,
                [&DiagnosticKind::Precision],
                "{build} {name}:
{text}"
            );
            assert!(
                text.contains("double sub_") && text.contains(" + ") && text.contains(sums),
                "{build} {name}:
{text}"
            );
            // No node by its number and no bits of a number.
            for noise in ["__vect_", "Intrinsic", "uint64_t"] {
                assert!(
                    !text.contains(noise),
                    "{build} {name}: {noise}
{text}"
                );
            }
        }
    }
}

/// x87 instructions whose result the control word rounds.
fn rounds(i: &Instruction) -> bool {
    use Mnemonic::*;
    matches!(
        i.mnemonic(),
        Fadd | Faddp
            | Fiadd
            | Fsub
            | Fsubp
            | Fisub
            | Fsubr
            | Fsubrp
            | Fisubr
            | Fmul
            | Fmulp
            | Fimul
            | Fdiv
            | Fdivp
            | Fidiv
            | Fdivr
            | Fdivrp
            | Fidivr
            | Fsqrt
    )
}

/// A function with x87 arithmetic says that its last digits may differ. The
/// machine code decides, the runtime's functions included.
#[test]
fn no_x87_arithmetic_is_without_its_mark() {
    let corpus = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus");
    let mut programs = BUILDS.map(|b| corpus.join(format!("x87/build/{b}.exe"))).to_vec();
    programs.extend(corpus_pairs().into_iter().map(|(exe, _)| exe));
    let mut marked = 0;
    for program in programs {
        let name = program.display();
        let (db, img) =
            vect_db::open_path_with_sidecar(&program, &vect_image::Cancel::none()).unwrap();
        if img.parsed(&db).bits() != 32 {
            continue;
        }
        let mut silent = Vec::new();
        for &entry in functions(&db, img) {
            let f = Function::new(&db, entry);
            let arithmetic = cfg(&db, img, f).blocks().any(|(_, b)| {
                let code = img.parsed(&db).bytes_at(b.start, (b.end - b.start) as usize);
                let code = code.unwrap_or_default();
                Decoder::with_ip(32, &code, b.start, 0).iter().any(|i| rounds(&i))
            });
            if !arithmetic {
                continue;
            }
            let p = decompile(&db, img, f);
            if p.diagnostics.iter().any(|d| d.kind == DiagnosticKind::Precision) {
                marked += 1;
            } else {
                silent.push(format!("{entry:#x}"));
            }
        }
        assert!(silent.is_empty(), "{name}: {silent:?}");
    }
    assert!(marked > 40, "{marked}");
}
