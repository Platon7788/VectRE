use std::collections::BTreeSet;
use std::path::Path;

use super::export::OpKind;
use super::listing::{canon, var_shift};
use super::names::family;
use super::ours::{frame_words, shape};
use super::report::{Classes, Example, Side};
use super::run::{find_ida, is_database};
use super::truth::{FuncTruth, Level, Verdict};
use super::*;

const MINI: &str = r#"{"t":"header","schema":1,"ida":"9.2","input":"a.exe","sha256":"ab","md5":null,"base":4194304,"bits":32,"proc":"metapc"}
{"t":"seg","start":4198400,"end":4202496,"name":".text","class":"CODE","perm":5,"bits":32}
{"t":"func","start":4198400,"end":4198410,"chunks":[[4198400,4198410]],"name":"?f@@YAXXZ","short":"f(void)","long":"void __cdecl f(void)","user":false,"flags":["bp"],"refs":{"call":1,"jump":0,"code_data":0,"data":2}}
{"t":"insn","ea":4198400,"len":5,"mnem":"call","func":4198400,"ops":[{"k":"near","text":"sub_401010","to":4198416,"name":"sub_401010"}],"xrefs":[[4198416,"p"]]}
{"t":"insn","ea":4198405,"len":1,"mnem":"retn","func":4198400,"ops":[]}
{"t":"data","ea":4202496,"size":8,"kind":"dword","name":"off_402000","xrefs":[[4198400,"o"]]}
{"t":"end","functions":1,"insns":2,"data":1}
"#;

#[test]
fn the_export_reads_and_answers_by_address() {
    let e = Export::read_str(MINI).unwrap();
    assert_eq!((e.header.base, e.header.bits, e.header.ida.as_str()), (0x400000, 32, "9.2"));
    assert_eq!(e.segs[0].name, ".text");
    let f = e.func_at(0x401000).unwrap();
    assert_eq!((f.short.as_deref(), f.refs.total()), (Some("f(void)"), 3));
    assert!(f.has("bp") && !f.has("thunk") && f.covers(0x401009) && !f.covers(0x40100A));
    assert_eq!(e.insn_at(0x401005).unwrap().mnem, "retn");
    assert_eq!(e.insn_covering(0x401003).unwrap().ea, 0x401000);
    assert!(e.insn_covering(0x401006).is_none());
    assert_eq!(e.insn_before(0x401005).unwrap().ea, 0x401000);
    assert_eq!(e.data_covering(0x402007).unwrap().name.as_deref(), Some("off_402000"));
    assert_eq!(e.insns[0].ops[0].kind(), OpKind::Branch);
    assert_eq!(e.code_refs_to()[&0x401010], vec![(0x401000, 'p')]);
}

#[test]
fn a_cut_short_or_foreign_export_is_refused() {
    let cut: String =
        MINI.lines().filter(|l| !l.contains(r#""t":"end""#)).collect::<Vec<_>>().join("\n");
    assert!(Export::read_str(&cut).unwrap_err().to_string().contains("cut short"));
    let wrong = MINI.replace(r#""insns":2"#, r#""insns":3"#);
    assert!(Export::read_str(&wrong).is_err());
    let schema = MINI.replace(r#""schema":1"#, r#""schema":2"#);
    assert!(format!("{:#}", Export::read_str(&schema).unwrap_err()).contains("schema 2"));
    assert!(Export::read_str("").is_err());
}

#[test]
fn ida_and_nasm_mnemonics_meet_in_one_spelling() {
    for (ida, nasm) in [
        ("retn", "ret"),
        ("jz", "je"),
        ("jnz", "jne"),
        ("jnb", "jae"),
        ("setnz", "setne"),
        ("cmovz", "cmove"),
        ("xlat", "xlatb"),
    ] {
        assert_eq!(canon(ida), canon(nasm), "{ida} / {nasm}");
    }
    assert_eq!(canon("jmp"), "jmp");
    assert_eq!(canon("jecxz"), "jecxz");
    assert_eq!(canon("set"), "set");
    assert_ne!(canon("ja"), canon("jae"));
}

#[test]
fn operand_kinds_come_from_the_nasm_tokens() {
    let dis = vect_disasm::Disassembler::new(32).unwrap();
    let kinds = |bytes: &[u8]| shape(&dis.decode_at(bytes, 0x401000).tokens);
    use OpKind::{Branch, Imm, Mem, Reg};
    assert_eq!(kinds(&[0x8B, 0x43, 0x04]), ("mov".into(), vec![Reg, Mem]));
    assert_eq!(kinds(&[0x68, 0x00, 0x10, 0x40, 0x00]), ("push".into(), vec![Imm]));
    assert_eq!(kinds(&[0xE8, 0x00, 0x00, 0x00, 0x00]), ("call".into(), vec![Branch]));
    assert_eq!(kinds(&[0xF3, 0xA4]), ("movsb".into(), vec![]));
    assert_eq!(kinds(&[0xC2, 0x08, 0x00]), ("ret".into(), vec![Imm]));
}

#[test]
fn frame_words_are_whole_words() {
    assert_eq!(frame_words("[ebp+arg_4]"), ["arg_4"]);
    assert_eq!(frame_words("[esp+10h+var_C], arg_0"), ["var_C", "arg_0"]);
    assert!(frame_words("garg_4 arg_ var_X [ebp+8]").is_empty());
    assert!(frame_words("[ebp+ms_exc.old_esp]").is_empty());
}

#[test]
fn names_fall_into_families() {
    assert_eq!(family("off_401000"), "off_");
    assert_eq!(family("dword_401000"), "dword_");
    assert_eq!(family("aIndexCountArra"), "a<string>");
    assert_eq!(family("a1234"), "a<string>");
    assert_eq!(family("appInit"), "named");
    assert_eq!(family("?f@@YAXXZ"), "c++ mangled");
    assert_eq!(family("??0FStats@@QAE@ABV0@@Z_SEH"), "<function>_SEH (IDA EH label)");
    assert_eq!(super::names::interior_offset("aGBCalcLuminanc+1Ah"), 0x1A);
    assert_eq!(super::names::interior_offset("aGBCalcLuminanc"), 0);
    assert_eq!(super::names::interior_offset("operator+"), 0);
}

#[test]
fn the_verdicts_file_parses_and_bad_lines_are_refused() {
    let all = verdicts::parse(verdicts::FILE).unwrap();
    assert!(all.iter().any(|k| k.kind == "demangle" && k.key.starts_with("?m_pLastAttrName")));
    assert_eq!(verdicts::for_input(&all, "0000").len(), 1, "only the `*` entry");
    assert_eq!(verdicts::for_input(&all, "a3134f16f4f831fa6dd2").len(), 2);
    assert_eq!(verdicts::demangle_map(&verdicts::for_input(&all, "")).len(), 1);
    assert!(verdicts::parse("demangle | * | x | nobody | why").is_err());
    assert!(verdicts::parse("guess | * | x | ida | why").is_err());
    assert!(verdicts::parse("demangle | * | x").is_err());
}

#[test]
fn truth_says_true_false_or_unknown_by_its_level() {
    let mut t = FuncTruth {
        level: Level::Partial,
        source: String::new(),
        starts: BTreeSet::from([0x1000, 0x2000]),
        extents: vec![(0x1000, 0x1100), (0x2000, 0x2040)],
        chunks: BTreeSet::from([0x1080]),
        names: Default::default(),
    };
    assert_eq!(t.start(0x1000), Verdict::True);
    assert_eq!(t.start(0x1010), Verdict::False, "inside a known body");
    assert_eq!(t.start(0x1080), Verdict::Unknown, "a chained fragment");
    assert_eq!(t.start(0x3000), Verdict::Unknown);
    assert_eq!(t.end_of(0x2000), Some(0x2040));
    assert!(t.covers(0x1000) && !t.covers(0x1100));
    t.level = Level::Full;
    assert_eq!(t.start(0x3000), Verdict::False);
}

#[test]
fn classes_count_cap_examples_and_sort() {
    let mut c = Classes::new(1);
    let ex =
        |a| move || Example { addr: a, ida: "i".into(), ours: "o".into(), note: String::new() };
    c.add("rare", Side::Ida, ex(1));
    c.add("common", Side::Ours, ex(2));
    c.add("common", Side::Undecided, ex(3));
    let v = c.into_sorted();
    assert_eq!(v[0].name, "common");
    assert_eq!((v[0].count, v[0].examples.len()), (2, 1));
    assert_eq!((v[0].verdicts.ours_right, v[0].verdicts.undecided), (1, 1));
    assert_eq!(v[1].verdicts.ida_right, 1);
}

#[test]
fn ida_is_found_by_flag_env_or_probe_and_databases_are_known() {
    let tmp = std::env::temp_dir().join(format!("vectre-ida-probe-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let mk = |name: &str| {
        let p = tmp.join(name).join("idalib").join("python").join("idapro");
        std::fs::create_dir_all(&p).unwrap();
        std::fs::write(p.join("__init__.py"), "").unwrap();
        std::fs::write(tmp.join(name).join("idat.exe"), "").unwrap();
        tmp.join(name)
    };
    let old = mk("IDA-PRO-8");
    let new = mk("IDA-PRO-9");
    std::fs::create_dir_all(tmp.join("IDA-junk")).unwrap();
    let roots = vec![tmp.clone()];
    assert_eq!(find_ida(None, None, &roots), Some(new.clone()));
    assert_eq!(find_ida(Some(&old.join("idat.exe")), None, &roots), Some(old.clone()));
    assert_eq!(find_ida(Some(&tmp.join("IDA-junk")), None, &roots), None);
    assert_eq!(find_ida(None, Some(old.to_str().unwrap()), &roots), Some(old));
    assert_eq!(find_ida(None, None, &[tmp.join("nowhere")]), None);
    assert!(is_database(Path::new("Engine.dll.i64")) && is_database(Path::new("a.IDB")));
    assert!(!is_database(Path::new("Engine.dll")));
    std::fs::remove_dir_all(&tmp).unwrap();
}

#[test]
fn flags_parse_and_the_binary_is_required() {
    let s = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let a = parse_args(&s(&[
        "a.exe",
        "--ida-export",
        "e.jsonl",
        "--limit",
        "7",
        "--json",
        "--no-names",
    ]))
    .unwrap();
    assert_eq!(a.binary, PathBuf::from("a.exe"));
    assert_eq!(a.ida_export.as_deref(), Some(Path::new("e.jsonl")));
    assert_eq!((a.limit, a.examples, a.json, a.no_names), (7, 5, true, true));
    assert!(parse_args(&s(&[])).is_err());
    assert!(parse_args(&s(&["a.exe", "--bogus"])).is_err());
    assert!(parse_args(&s(&["a.exe", "b.exe"])).is_err());
    assert!(parse_args(&s(&["a.exe", "--limit"])).is_err());
    assert!(parse_args(&s(&["a.exe", "--listing", "l", "--no-names"])).is_err());
}

/// LST-4: сдвиг `var_N` у операнда — один на все пары; `arg_N` и разное
/// число имён — не сдвиг.
#[test]
fn var_shift_is_one_offset_for_all_pairs() {
    let v = |w: &[&str]| w.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    assert_eq!(var_shift(&v(&["var_10"]), &v(&["var_38"])), Some(0x28));
    assert_eq!(var_shift(&v(&["var_10", "var_40"]), &v(&["var_38", "var_68"])), Some(0x28));
    assert_eq!(var_shift(&v(&["var_10", "var_40"]), &v(&["var_38", "var_60"])), None);
    assert_eq!(var_shift(&v(&["arg_8"]), &v(&["arg_10"])), None);
    assert_eq!(var_shift(&v(&["var_10"]), &v(&[])), None);
}
