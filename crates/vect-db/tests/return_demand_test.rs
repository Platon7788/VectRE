//! The integer return over the callers' graph (`ret_demand`) on x64 as on
//! x86, and a tail exit mirroring its target, on the lua corpus with its
//! PDB as the truth (`lua-5.4.7/src`); on synthetic images, what is no
//! evidence of a `void` result.

mod common;
#[path = "helpers/pe_fixture.rs"]
mod pe_fixture;
use common::corpus::corpus_dir;
use iced_x86::code_asm::*;

use vect_db::queries::{Function, functions};
use vect_db::{Database, ImageInput, decompile, plain_function_name, signature};
use vect_decomp::{Confidence, HighHalf, Partial, Return, Signature, ValueKind};

/// The lua build `stem` with its PDB, and a name → address lookup.
fn lua(stem: &str) -> Option<(Database, ImageInput, impl Fn(&str) -> u64)> {
    let exe = corpus_dir().join("build").join(format!("{stem}.exe"));
    if !exe.is_file() {
        vect_image::test_input::missing(format_args!("{}: not built", exe.display()));
        return None;
    }
    let (db, img) = vect_db::open_path_with_sidecar(&exe, &vect_image::Cancel::none()).unwrap();
    let names: Vec<(String, u64)> =
        functions(&db, img).iter().map(|&a| (plain_function_name(&db, img, a), a)).collect();
    let addr = move |name: &str| {
        names
            .iter()
            .find(|(n, _)| n == name)
            .map(|&(_, a)| a)
            .unwrap_or_else(|| panic!("no {name} in {stem}"))
    };
    Some((db, img, addr))
}

fn ret(db: &Database, img: ImageInput, addr: u64) -> Option<Return> {
    signature(db, img, Function::new(db, addr)).value.ret
}

fn kind_size(r: Option<Return>) -> Option<(ValueKind, u16)> {
    r.map(|r| (r.kind, r.size))
}

#[test]
fn x64_a_result_only_handed_on_is_not_read() {
    let Some((db, img, addr)) = lua("lua-x64-O2") else { return };
    // `void lua_pushinteger` / `lua_setfield`: callers merging two calls'
    // `rax` in a φ, or handing it to their own `Return`, read nothing
    // (were `Int:8 Confirmed`).
    for f in ["lua_pushinteger", "lua_setfield", "luaT_trybinTM"] {
        assert_eq!(ret(&db, img, addr(f)), None, "{f}");
    }
    // `void luaD_call`: `lua_callk` hands its `rax` on beside a scratch
    // load — no confirmation (was `Int:8 Confirmed`).
    let r = ret(&db, img, addr("luaD_call"));
    assert!(r.is_none_or(|r| r.confidence != Confidence::Confirmed), "{r:?}");
}

#[test]
fn x64_a_function_that_never_returns_has_no_result() {
    let Some((db, img, addr)) = lua("lua-x64-O2") else { return };
    // `return luaL_error(..)` in `int` readers made the never-returning
    // `luaL_error` / `luaL_argerror` `Int:8 Confirmed`.
    for f in ["luaL_error", "luaL_argerror"] {
        let s = &signature(&db, img, Function::new(&db, addr(f))).value;
        assert!(s.noreturn, "{f}");
        assert_eq!(s.ret, None, "{f}");
    }
}

#[test]
fn x64_a_tail_exit_mirrors_its_target() {
    let Some((db, img, addr)) = lua("lua-x64-O2") else { return };
    // `return auxgetstr(..)`, `return arith(L, LUA_OPADD, "__add")`: `int`,
    // the targets' own `Int:4` (were `Int:8` from the leftover `rax` and
    // `void` while the targets' signatures were hypotheses).
    for f in ["lua_getfield", "lua_getglobal", "arith_add", "iter_auxlax", "f_flush"] {
        assert_eq!(kind_size(ret(&db, img, addr(f))), Some((ValueKind::Int, 4)), "{f}");
    }
}

#[test]
fn x64_gs_functions_nobody_is_known_to_read_keep_their_int() {
    let Some((db, img, addr)) = lua("lua-x64-O2") else { return };
    // `lua_CFunction`s in `luaL_Reg` tables (address taken: `Unknown`
    // demand) with the /GS epilogue: the cookie check is the `rax` leaf at
    // the exit, and only its keeping `rax` (proven, or at least not proven
    // otherwise) lets the value before it through — not a `void` clobber.
    for f in ["db_getinfo", "db_getlocal", "os_time"] {
        let r = ret(&db, img, addr(f)).unwrap_or_else(|| panic!("{f} void"));
        assert_eq!(r.kind, ValueKind::Int, "{f}");
    }
}

#[test]
fn x64_od_a_convert_into_xmm0_reads_no_double() {
    let Some((db, img, addr)) = lua("lua-x64-Od") else { return };
    // `cvtsi2sd xmm0, ..` in `luaV_execute` once "read" the `xmm0` of every
    // earlier call: `void luaD_call`, `luaC_step` came out `double`.
    for f in ["luaD_call", "luaC_step", "luaT_trybinTM"] {
        let r = ret(&db, img, addr(f));
        assert!(r.is_none_or(|r| r.kind != ValueKind::Float), "{f}: {r:?}");
    }
    assert_eq!(ret(&db, img, addr("luaC_step")), None);
}

#[test]
fn od_wrappers_of_declared_imports_return_the_declared_result() {
    // `-Od` keeps the CRT's inline wrappers (`struct tm *gmtime(const time_t
    // *t) { return _gmtime64(t); }`): the result of `call [__imp__gmtime64]`
    // is the declaration's — a pointer, a `time_t` — not a register of a
    // width nobody knows (they were `Hypothesis`).
    let cases: [(&str, [(&str, u16); 4]); 2] = [
        ("lua-x64-Od", [("gmtime", 8), ("localtime", 8), ("time", 8), ("mktime", 8)]),
        ("lua-x86-Od", [("gmtime", 4), ("localtime", 4), ("time", 8), ("mktime", 8)]),
    ];
    for (stem, wrappers) in cases {
        let Some((db, img, addr)) = lua(stem) else { continue };
        for (f, size) in wrappers {
            let r = ret(&db, img, addr(f)).map(|r| (r.kind, r.size, r.confidence));
            assert_eq!(r, Some((ValueKind::Int, size, Confidence::Confirmed)), "{stem} {f}");
        }
    }
}

/// `__scrt_dllmain_uninitialize_c` ends in `jmp _cexit`, a `jmp [slot]` of an
/// import declared `void`: what the other exits leave in `eax` is no result.
#[test]
fn x64_a_tail_into_a_void_import_returns_nothing() {
    let Some((db, img, _)) = lua("traps-x64-Od") else { return };
    let entry = 0x1_4000_2060;
    assert_eq!(ret(&db, img, entry), None);
    let c = decompile(&db, img, Function::new(&db, entry));
    assert!(
        c.done,
        "{:?}
{}",
        c.diagnostics, c.value.text
    );
}

#[test]
fn x86_a_result_handed_on_beside_scratch_is_not_confirmed() {
    let Some((db, img, addr)) = lua("lua-x86-O2") else { return };
    // `void luaD_call` was `Int:4 Confirmed` through `lua_callk` handing its
    // `eax` on beside an own operation; `void lua_setfield` likewise.
    let r = ret(&db, img, addr("luaD_call"));
    assert!(r.is_none_or(|r| r.confidence != Confidence::Confirmed), "{r:?}");
    assert_eq!(ret(&db, img, addr("lua_setfield")), None);
    // `return __scrt_common_main_seh();` mirrors its `int`.
    assert_eq!(kind_size(ret(&db, img, addr("mainCRTStartup"))), Some((ValueKind::Int, 4)));
}

#[test]
fn an_integer_computed_for_the_exit_survives_nobody_reading_it() {
    let hyp = |r: Option<Return>| r.map(|r| (r.kind, r.size, r.confidence));
    let int4 = Some((ValueKind::Int, 4, Confidence::Hypothesis));
    // x86-O2: `luaK_code` is inlined into every reader but `constructor`,
    // which drops its result; `exp2RK`'s only call left drops it too. Their
    // own `return fs->pc - 1` / `return 1` is read by nothing in them:
    // `int` at `Hypothesis` (were `void` by the callers' graph alone).
    let Some((db, img, addr)) = lua("lua-x86-O2") else { return };
    for f in ["luaK_code", "codeAsBx", "exp2RK", "luaK_codek"] {
        assert_eq!(hyp(ret(&db, img, addr(f))), int4, "{f}");
    }
    // A leftover the function reads, a tail into a `void` target beside a
    // merged integer body, a `switch` decrement there for its flags, the
    // `xchg` leftover beside a tested call: still `void`.
    for f in ["lua_pushboolean", "luaK_exp2val", "check_readonly", "__scrt_release_startup_lock"] {
        assert_eq!(ret(&db, img, addr(f)), None, "{f}");
    }
    let Some((db, img, addr)) = lua("lua-x64-O2") else { return };
    assert_eq!(
        hyp(ret(&db, img, addr("lua_atpanic"))),
        Some((ValueKind::Int, 8, Confidence::Hypothesis))
    );
    assert_eq!(hyp(ret(&db, img, addr("lua_gettable"))), int4);
    // `lua_createtable` (nobody reads its result): a load it reads beside
    // `luaC_step`'s clobber — no strong own integer.
    for f in ["lua_pushnil", "lua_createtable", "luaH_newkey", "reinsert"] {
        assert_eq!(ret(&db, img, addr(f)), None, "{f}");
    }
    // x64-Od: one `Return` merging `return luaK_codeABx(..)` with the
    // reload of `p` — `int`, as wide as its leaves; the NaN-checked key and
    // the reloaded argument moved through `xmm0` are no `double`.
    let Some((db, img, addr)) = lua("lua-x64-Od") else { return };
    assert_eq!(hyp(ret(&db, img, addr("luaK_codek"))), int4);
    for f in ["luaH_newkey", "lua_pushnumber", "reinsert", "lua_createtable"] {
        assert_eq!(ret(&db, img, addr(f)), None, "{f}");
    }
}

#[test]
fn lstop_hands_its_typed_state_to_lual_error_without_a_cast() {
    let Some((db, img, addr)) = lua("lua-x86-O2") else { return };
    let c = decompile(&db, img, Function::new(&db, addr("lstop")));
    let text = &c.value.text;
    assert!(c.done, "{:?}\n{text}", c.diagnostics);
    assert!(text.contains("struct lua_State * a0"), "{text}");
    let line =
        text.lines().find(|l| l.contains("aInterrupted)")).unwrap_or_else(|| panic!("{text}"));
    assert!(line.contains("(a0, aInterrupted)"), "{text}");
}

// ── Synthetic images: what is no evidence of `void` ─────────────────────

const ENTRY: u64 = pe_fixture::PREFERRED_BASE_64 + pe_fixture::TEXT_RVA as u64;

type Body = fn(&mut CodeAssembler, &Funcs) -> Result<(), IcedError>;

/// Function addresses of a synthetic image, by offset into `.text`.
struct Funcs(Vec<u64>);

impl Funcs {
    fn at(&self, i: usize) -> u64 {
        self.0[i]
    }
}

/// An x64 image: function `i` at `ENTRY + offsets[i]` (the first is the
/// entry point) with its `.pdata` entry, the rest of `.text` `int3`;
/// `exported` — export these.
fn image(offsets: &[u32], bodies: &[Body], exported: &[usize]) -> Vec<u8> {
    let funcs = Funcs(offsets.iter().map(|&o| ENTRY + u64::from(o)).collect());
    let mut text: Vec<u8> = Vec::new();
    let mut pdata = Vec::new();
    for (i, body) in bodies.iter().enumerate() {
        let mut a = CodeAssembler::new(64).unwrap();
        body(&mut a, &funcs).unwrap();
        let code = a.assemble(funcs.at(i)).unwrap();
        let off = offsets[i] as usize;
        assert!(text.len() <= off, "function {i} overlaps the previous one");
        text.resize(off, 0xCC);
        text.extend(code);
        let begin_rva = pe_fixture::TEXT_RVA + offsets[i];
        let end_rva = pe_fixture::TEXT_RVA + text.len() as u32;
        pdata.push(pe_fixture::RuntimeFunction { begin_rva, end_rva });
    }
    const NAMES: [&str; 4] = ["f0", "f1", "f2", "f3"];
    let exports = exported
        .iter()
        .map(|&i| pe_fixture::Export { name: NAMES[i], rva: pe_fixture::TEXT_RVA + offsets[i] })
        .collect();
    pe_fixture::x64().with_text(text).with_pdata(pdata).with_exports(exports).build()
}

fn synthetic_ret(pe: &[u8], addr: u64) -> Option<Return> {
    let (db, img) = vect_db::open(pe).unwrap();
    assert!(functions(&db, img).contains(&addr), "{addr:#x} not found");
    ret(&db, img, addr)
}

/// `int find(node *n) { return n ? find(n->next) : 0; }` — the recursive
/// call's result handed to the exit, an own `0` on the other path.
fn find(a: &mut CodeAssembler, f: &Funcs) -> Result<(), IcedError> {
    let mut base = a.create_label();
    a.sub(rsp, 0x28)?;
    a.test(rcx, rcx)?;
    a.je(base)?;
    a.mov(rcx, qword_ptr(rcx))?;
    a.call(f.at(1))?;
    a.add(rsp, 0x28)?;
    a.ret()?;
    a.set_label(&mut base)?;
    a.xor(eax, eax)?;
    a.add(rsp, 0x28)?;
    a.ret()
}

#[test]
fn a_recursive_int_nobody_is_known_to_read_stays_int() {
    // Exported (`Unknown` demand). The Salsa cycle head starts at
    // `Signature::bottom`: counted as a `void` callee, the own call erased
    // the integer, and the next iteration saw its own `void` — `void` was
    // the fixed point.
    let pe = image(&[0, 0x40], &[|a, _| a.ret(), find], &[1]);
    let r = synthetic_ret(&pe, ENTRY + 0x40).expect("int find");
    assert_eq!(r.kind, ValueKind::Int);
}

#[test]
fn the_entry_point_calling_itself_is_called_from_outside() {
    // Its one known caller is itself, handing the result on: without the
    // entry point counted as called past the graph, `Unused` → `void`.
    let pe = image(&[0], &[find_self], &[]);
    let r = synthetic_ret(&pe, ENTRY).expect("int entry");
    assert_eq!(r.kind, ValueKind::Int);
}

fn find_self(a: &mut CodeAssembler, f: &Funcs) -> Result<(), IcedError> {
    find(a, &Funcs(vec![f.at(0), f.at(0)]))
}

/// `return c ? g() : 5;` with `g` at function 2.
fn either(a: &mut CodeAssembler, f: &Funcs) -> Result<(), IcedError> {
    let (mut other, mut exit) = (a.create_label(), a.create_label());
    a.sub(rsp, 0x28)?;
    a.test(ecx, ecx)?;
    a.je(other)?;
    a.call(f.at(2))?;
    a.jmp(exit)?;
    a.set_label(&mut other)?;
    a.mov(eax, 5)?;
    a.set_label(&mut exit)?;
    a.add(rsp, 0x28)?;
    a.ret()
}

#[test]
fn a_callee_with_a_refused_ssa_is_no_void_evidence() {
    // `g` = `enter 0, 0; ret`: its lift is refused, its signature
    // `Signature::bottom` — not a `void`.
    let refused: Body = |a, _| {
        a.db(&[0xC8, 0x00, 0x00, 0x00])?;
        a.ret()
    };
    let pe = image(&[0, 0x40, 0x80], &[|a, _| a.ret(), either, refused], &[1]);
    let (db, img) = vect_db::open(&pe).unwrap();
    let g = &signature(&db, img, Function::new(&db, ENTRY + 0x80)).value;
    assert_eq!(g.confidence, Confidence::Unknown, "{g:?}");
    let r = ret(&db, img, ENTRY + 0x40).expect("not void");
    assert_eq!(r.kind, ValueKind::Int);
    // A `g` that returns nothing by its own evidence beside the `5` that
    // nothing reads: the own integer computed for the exit stands — `g`'s
    // `void` is not grounded (its one caller hands the result on and is
    // exported), and only a grounded one outweighs a leftover.
    let pe = image(&[0, 0x40, 0x80], &[|a, _| a.ret(), either, |a, _| a.ret()], &[1]);
    let r = synthetic_ret(&pe, ENTRY + 0x40).expect("strong own integer");
    assert_eq!((r.kind, r.size), (ValueKind::Int, 4));
}

#[test]
fn a_double_passed_straight_into_the_next_call_is_still_returned() {
    // `use(half(x))`: `half`'s only caller reads neither `rax` nor (as an
    // SSA input) `xmm0` — the call takes it as its first float argument.
    // `rax` is `Unused`; the `double` is not.
    let main: Body = |a, f| {
        a.sub(rsp, 0x28)?;
        a.movsd_2(xmm0, qword_ptr(rcx))?;
        a.call(f.at(1))?;
        a.call(f.at(2))?;
        a.add(rsp, 0x28)?;
        a.ret()
    };
    let half: Body = |a, _| {
        a.mulsd(xmm0, xmm0)?;
        a.ret()
    };
    // `use` reads its `double` and writes `rax`: `half`'s `rax` dies there
    // (a `use` keeping it would hand it on to `main`'s exit).
    let use_: Body = |a, _| {
        a.cvttsd2si(eax, xmm0)?;
        a.ret()
    };
    let pe = image(&[0, 0x40, 0x80], &[main, half, use_], &[]);
    let (db, img) = vect_db::open(&pe).unwrap();
    let sites = vect_db::caller_sites(&db, img, Function::new(&db, ENTRY));
    let half_site = sites.iter().find(|(t, _)| *t == ENTRY + 0x40).expect("half's site");
    assert_eq!((half_site.1.ret_lo, half_site.1.ret_used), (HighHalf::Unused, None), "{sites:?}");
    let r = synthetic_ret(&pe, ENTRY + 0x40).expect("double half");
    assert_eq!((r.kind, r.size), (ValueKind::Float, 8));
}

/// `mulsd xmm0, xmm0; ret` — an own `double`.
fn half(a: &mut CodeAssembler, _: &Funcs) -> Result<(), IcedError> {
    a.mulsd(xmm0, xmm0)?;
    a.ret()
}

#[test]
fn a_double_forwarded_to_a_reader_is_still_returned() {
    // `main` reads `wrap`'s `xmm0` and writes `rax` before its exit, so
    // nobody needs `rax` of `wrap` or `half` (`Unused`); `wrap` hands
    // `half`'s `xmm0` on — `call half; ret`, or `jmp half`.
    let main: Body = |a, f| {
        a.sub(rsp, 0x28)?;
        a.call(f.at(1))?;
        a.movsd_2(qword_ptr(rbx), xmm0)?;
        a.xor(eax, eax)?;
        a.add(rsp, 0x28)?;
        a.ret()
    };
    let call: Body = |a, f| {
        a.sub(rsp, 0x28)?;
        a.call(f.at(2))?;
        a.add(rsp, 0x28)?;
        a.ret()
    };
    let jump: Body = |a, f| a.jmp(f.at(2));
    for (name, wrap) in [("call", call), ("jump", jump)] {
        let pe = image(&[0, 0x40, 0x80], &[main, wrap, half], &[]);
        for (who, at) in [("half", ENTRY + 0x80), ("wrap", ENTRY + 0x40)] {
            let r = synthetic_ret(&pe, at).unwrap_or_else(|| panic!("{name}: {who} void"));
            assert_eq!((r.kind, r.size), (ValueKind::Float, 8), "{name}: {who}");
        }
    }
}

#[test]
fn an_indirect_call_clobber_nobody_needs_is_no_double() {
    // `luaM_free_`: `(*g->frealloc)(..)` last — its `rax` and `xmm0` reach
    // the exit; the one caller reads neither and passes neither on (the next
    // call's first argument is an `rcx` it writes).
    let main: Body = |a, f| {
        a.sub(rsp, 0x28)?;
        a.call(f.at(1))?;
        a.mov(rcx, rbx)?;
        a.call(f.at(2))?;
        a.xor(eax, eax)?;
        a.xorps(xmm0, xmm0)?;
        a.add(rsp, 0x28)?;
        a.ret()
    };
    let free: Body = |a, _| {
        a.sub(rsp, 0x28)?;
        a.call(qword_ptr(rcx))?;
        a.add(rsp, 0x28)?;
        a.ret()
    };
    let pe = image(&[0, 0x40, 0x80], &[main, free, |a, _| a.ret()], &[]);
    assert_eq!(synthetic_ret(&pe, ENTRY + 0x40), None);
}

#[test]
fn xmm0_left_for_a_callee_that_never_reads_it_is_no_argument() {
    // `mainCRTStartup`: `call __security_init_cookie; jmp
    // __scrt_common_main_seh` — `rcx` unwritten before the tail, so the
    // cookie setup's `xmm0` (an indirect call's clobber) looked passed on as
    // a first float argument, and the setup came out `double`. A target
    // whose full summary never reads `xmm0` takes none.
    let main: Body = |a, f| {
        a.sub(rsp, 0x28)?;
        a.call(f.at(1))?;
        a.add(rsp, 0x28)?;
        a.jmp(f.at(2))
    };
    let cookie: Body = |a, _| {
        a.sub(rsp, 0x28)?;
        a.call(qword_ptr(rcx))?;
        a.add(rsp, 0x28)?;
        a.ret()
    };
    let common: Body = |a, _| {
        a.xor(eax, eax)?;
        a.ret()
    };
    let pe = image(&[0, 0x40, 0x80], &[main, cookie, common], &[]);
    assert_eq!(synthetic_ret(&pe, ENTRY + 0x40), None);
    // A target reading `xmm0` may take it: a demand that keeps the `double`.
    let reads: Body = |a, _| {
        a.cvttsd2si(eax, xmm0)?;
        a.ret()
    };
    let pe = image(&[0, 0x40, 0x80], &[main, cookie, reads], &[]);
    let r = synthetic_ret(&pe, ENTRY + 0x40).expect("double kept for a reader");
    assert_eq!(r.kind, ValueKind::Float);
}

// ── Synthetic images: callers reading only the low byte ─────────────────

/// `if (f1()) *p = 1; return 0;` — `f1`'s result tested by `test al, al`.
fn tests_al(a: &mut CodeAssembler, f: &Funcs) -> Result<(), IcedError> {
    let mut skip = a.create_label();
    a.sub(rsp, 0x28)?;
    a.call(f.at(1))?;
    a.test(al, al)?;
    a.je(skip)?;
    a.mov(dword_ptr(rbx), 1)?;
    a.set_label(&mut skip)?;
    a.xor(eax, eax)?;
    a.add(rsp, 0x28)?;
    a.ret()
}

/// MSVC's `bool f1(int a, int b) { return a != b; }`.
fn not_equal(a: &mut CodeAssembler, _: &Funcs) -> Result<(), IcedError> {
    a.xor(eax, eax)?;
    a.cmp(ecx, edx)?;
    a.setne(al)?;
    a.ret()
}

#[test]
fn only_every_call_known_reading_al_makes_a_byte_return() {
    let f1 = ENTRY + 0x40;
    let size = |pe: &[u8]| synthetic_ret(pe, f1).map(|r| (r.size, r.confidence));
    // Its one caller is every call: a `bool`.
    let pe = image(&[0, 0x40], &[tests_al, not_equal], &[]);
    assert_eq!(size(&pe), Some((1, Confidence::Confirmed)));
    // Exported (its address taken, as a vtable slot's): a caller nobody
    // sees may read `eax` whole — the register.
    let pe = image(&[0, 0x40], &[tests_al, not_equal], &[1]);
    assert_eq!(size(&pe).map(|(s, _)| s), Some(4));
    // `f2` jumps onto it (`return f1(..)` as a tail): `f2`'s callers are no
    // sites of `f1`. `f3` reads `f2`'s result as a dword: four bytes.
    let jumps: Body = |a, f| a.jmp(f.at(1));
    let pe = image(&[0, 0x40, 0x80, 0xC0], &[tests_al, not_equal, jumps, stores_eax_of_f2], &[]);
    assert_eq!(size(&pe), Some((4, Confidence::Confirmed)));
    // Nobody calls `f2`: its readers are past the graph, they may take all
    // of `rax` (review b936bcd4 #3; was `Confirmed`).
    let pe = image(&[0, 0x40, 0x80], &[tests_al, not_equal, jumps], &[]);
    assert_eq!(size(&pe), Some((4, Confidence::Hypothesis)));
    // `f2` calls it too, but its lift is refused: a caller without a site
    // is a read nobody saw — no byte, and no width proven either (review
    // b936bcd4 #3; was `Confirmed`).
    let refused: Body = |a, f| {
        a.db(&[0xC8, 0x00, 0x00, 0x00])?;
        a.call(f.at(1))?;
        a.ret()
    };
    let pe = image(&[0, 0x40, 0x80], &[tests_al, not_equal, refused], &[]);
    assert_eq!(size(&pe), Some((4, Confidence::Hypothesis)));
}

/// `o->cnt = f2(); return 0;` — `f2`'s result stored as a dword.
fn stores_eax_of_f2(a: &mut CodeAssembler, f: &Funcs) -> Result<(), IcedError> {
    a.sub(rsp, 0x28)?;
    a.call(f.at(2))?;
    a.mov(dword_ptr(rbx), eax)?;
    a.xor(eax, eax)?;
    a.add(rsp, 0x28)?;
    a.ret()
}

/// `int f1(node *n) { return n ? f1(n->next) : a != b; }` — the recursive
/// call's result handed to the exit, MSVC's `bool` on the other path.
fn find_bool(a: &mut CodeAssembler, f: &Funcs) -> Result<(), IcedError> {
    let mut base = a.create_label();
    a.sub(rsp, 0x28)?;
    a.test(rcx, rcx)?;
    a.je(base)?;
    a.mov(rcx, qword_ptr(rcx))?;
    a.call(f.at(1))?;
    a.add(rsp, 0x28)?;
    a.ret()?;
    a.set_label(&mut base)?;
    a.xor(eax, eax)?;
    a.cmp(edx, r8d)?;
    a.setne(al)?;
    a.add(rsp, 0x28)?;
    a.ret()
}

#[test]
fn a_recursive_function_forwarding_its_own_byte_fits_a_byte() {
    // `f1`'s callers: `f0` testing `al` and `f1` itself handing the result
    // on. The self call at the cycle head's bottom is no evidence against a
    // byte: the fixed point keeps `f1`'s own value fitting one.
    let pe = image(&[0, 0x40], &[tests_al, find_bool], &[]);
    let (db, img) = vect_db::open(&pe).unwrap();
    let s = &signature(&db, img, Function::new(&db, ENTRY + 0x40)).value;
    // Its four bytes, as on x86: the self call at the bottom is no evidence
    // of a full register (was `Int:8 Confirmed`).
    let r = s.ret.map(|r| (r.kind, r.size, r.confidence));
    assert_eq!(r, Some((ValueKind::Int, 4, Confidence::Confirmed)), "{s:?}");
    assert!(s.ret_byte_fit, "{s:?}");
    // A full `int` at the base case (`mov eax, [rcx+8]` in place of the
    // `bool`): no byte.
    let wide: Body = |a, f| {
        let mut base = a.create_label();
        a.sub(rsp, 0x28)?;
        a.test(rcx, rcx)?;
        a.je(base)?;
        a.mov(rcx, qword_ptr(rcx))?;
        a.call(f.at(1))?;
        a.add(rsp, 0x28)?;
        a.ret()?;
        a.set_label(&mut base)?;
        a.mov(eax, dword_ptr(rdx + 8))?;
        a.add(rsp, 0x28)?;
        a.ret()
    };
    let pe = image(&[0, 0x40], &[tests_al, wide], &[]);
    let (db, img) = vect_db::open(&pe).unwrap();
    let s = &signature(&db, img, Function::new(&db, ENTRY + 0x40)).value;
    assert!(!s.ret_byte_fit, "{s:?}");
}

/// `f1(node *n) { return n ? g(n->next) : <base>; }` with `g` at `target`:
/// the base MSVC's `bool` (`a != b`) or, `wide`, a full `int` (`mov eax,
/// [rdx+8]`).
fn find_into(a: &mut CodeAssembler, target: u64, wide: bool) -> Result<(), IcedError> {
    find_into_with(a, target, wide, false)
}

/// A store through the stack pointer masked by an unknown value (`mov rax,
/// rsp; and rax, r9; mov byte [rax], 0`): a frame diagnostic (the offset
/// from SP is lost) that leaves the rest of the frame, and the signature,
/// computed — an incomplete answer, `done` false, at every iteration.
fn lost_store(a: &mut CodeAssembler) -> Result<(), IcedError> {
    a.mov(rax, rsp)?;
    a.and(rax, r9)?;
    a.mov(byte_ptr(rax), 0)
}

/// [`find_into`], after the store of [`lost_store`] if `lost`.
fn find_into_with(
    a: &mut CodeAssembler,
    target: u64,
    wide: bool,
    lost: bool,
) -> Result<(), IcedError> {
    let mut base = a.create_label();
    a.sub(rsp, 0x28)?;
    if lost {
        lost_store(a)?;
    }
    a.test(rcx, rcx)?;
    a.je(base)?;
    a.mov(rcx, qword_ptr(rcx))?;
    a.call(target)?;
    a.add(rsp, 0x28)?;
    a.ret()?;
    a.set_label(&mut base)?;
    if wide {
        a.mov(eax, dword_ptr(rdx + 8))?;
    } else {
        a.xor(eax, eax)?;
        a.cmp(edx, r8d)?;
        a.setne(al)?;
    }
    a.add(rsp, 0x28)?;
    a.ret()
}

#[test]
fn mutual_recursion_through_a_forwarder_does_not_depend_on_the_query_order() {
    // `f1` calls `f2`, `f2` is `return f1(n);` — one component, `f0` testing
    // `f1`'s `al`. Whichever is asked first is Salsa's cycle head: asked
    // first, `f1` saw `f2` computed against its bottom alone and read that
    // as `f2`'s own "no byte" — `ret_byte_fit` (and so `Sig`, `Local`,
    // `Decompile` and the persisted products) depended on the GUI's, MCP's
    // or prewarm's query order. Fresh databases, each order once.
    let forwards: Body = |a, f| {
        a.sub(rsp, 0x28)?;
        a.call(f.at(1))?;
        a.add(rsp, 0x28)?;
        a.ret()
    };
    let (f1, f2) = (ENTRY + 0x40, ENTRY + 0x80);
    let by_order = |pe: &[u8], first: u64| {
        let (db, img) = vect_db::open(pe).unwrap();
        let second = if first == f1 { f2 } else { f1 };
        let a = signature(&db, img, Function::new(&db, first)).value.clone();
        let b = signature(&db, img, Function::new(&db, second)).value.clone();
        if first == f1 { (a, b) } else { (b, a) }
    };
    let bodies: [(Body, bool); 2] =
        [(|a, f| find_into(a, f.at(2), false), true), (|a, f| find_into(a, f.at(2), true), false)];
    for (find, byte) in bodies {
        let pe = image(&[0, 0x40, 0x80], &[tests_al, find, forwards], &[]);
        let (f_first, g_first) = (by_order(&pe, f1), by_order(&pe, f2));
        assert_eq!(f_first, g_first, "byte {byte}");
        let (s1, s2) = f_first;
        assert_eq!((s1.ret_byte_fit, s2.ret_byte_fit), (byte, byte), "{s1:?} {s2:?}");
        assert!(!s1.ret_pending && !s2.ret_pending, "{s1:?} {s2:?}");
        // The base's four bytes, on x64 too: the call at the bottom is no
        // evidence of a register's width.
        let r = s1.ret.expect("int");
        assert_eq!((r.kind, r.size), (ValueKind::Int, 4), "byte {byte}");
    }
}

/// `f1`'s and `f2`'s answers on a fresh database of `pe`, `first` asked
/// first.
fn by_order(
    pe: &[u8],
    (f1, f2): (u64, u64),
    first: u64,
) -> (Partial<Signature>, Partial<Signature>) {
    let (db, img) = vect_db::open(pe).unwrap();
    let second = if first == f1 { f2 } else { f1 };
    let a = signature(&db, img, Function::new(&db, first)).clone();
    let b = signature(&db, img, Function::new(&db, second)).clone();
    if first == f1 { (a, b) } else { (b, a) }
}

#[test]
fn a_member_with_a_frame_diagnostic_does_not_make_the_query_order_matter() {
    // As above, one member's answer incomplete at every iteration (a store
    // through SP at a lost offset: a frame diagnostic, `done` false), the
    // other's not. Listed in `ReturnHints::recursive` only while `done`, it
    // counted as recursive only while it sat at the head's bottom: asked
    // first, `f1` read the pending `f2` as a sure `Int:8` (`Int:8 Confirmed`
    // for an `int`) or as no byte.
    let forwards: Body = |a, f| {
        a.sub(rsp, 0x28)?;
        a.call(f.at(1))?;
        a.add(rsp, 0x28)?;
        a.ret()
    };
    let forwards_lost: Body = |a, f| {
        a.sub(rsp, 0x28)?;
        lost_store(a)?;
        a.call(f.at(1))?;
        a.add(rsp, 0x28)?;
        a.ret()
    };
    let members = (ENTRY + 0x40, ENTRY + 0x80);
    let cases: [(Body, Body, bool); 4] = [
        (|a, f| find_into(a, f.at(2), false), forwards_lost, true),
        (|a, f| find_into(a, f.at(2), true), forwards_lost, false),
        (|a, f| find_into_with(a, f.at(2), false, true), forwards, true),
        (|a, f| find_into_with(a, f.at(2), true, true), forwards, false),
    ];
    for (i, (find, fwd, byte)) in cases.into_iter().enumerate() {
        let pe = image(&[0, 0x40, 0x80], &[tests_al, find, fwd], &[]);
        let f_first = by_order(&pe, members, members.0);
        let g_first = by_order(&pe, members, members.1);
        assert_eq!(f_first, g_first, "case {i}");
        let (p1, p2) = f_first;
        assert!(p1.done != p2.done, "case {i}: one member incomplete: {p1:?} {p2:?}");
        let (s1, s2) = (p1.value, p2.value);
        assert_eq!((s1.ret_byte_fit, s2.ret_byte_fit), (byte, byte), "case {i}: {s1:?} {s2:?}");
        assert!(!s1.ret_pending && !s2.ret_pending, "case {i}: {s1:?} {s2:?}");
        let r = s1.ret.expect("int");
        assert_eq!((r.kind, r.size), (ValueKind::Int, 4), "case {i}: {s1:?}");
    }
}

// ── Synthetic x86 images: `edx:eax` and callers ignoring `edx` ───────────

const ENTRY32: u64 = pe_fixture::PREFERRED_BASE_32 + pe_fixture::TEXT_RVA as u64;

/// An x86 image: the entry point calls `ENTRY32 + 0x40` and tests its
/// `eax` whole, ignoring `edx` (zeroed before its own `ret`); at `+0x40` `return (uint64_t)a * b;`
/// (`mul`: `edx:eax`), exported if `exported`.
fn wide_image(exported: bool) -> Vec<u8> {
    let f1 = ENTRY32 + 0x40;
    let mut caller = CodeAssembler::new(32).unwrap();
    let mut skip = caller.create_label();
    caller.call(f1).unwrap();
    caller.test(eax, eax).unwrap();
    caller.je(skip).unwrap();
    caller.mov(dword_ptr(ebx), 1).unwrap();
    caller.set_label(&mut skip).unwrap();
    caller.xor(eax, eax).unwrap();
    // `edx` zeroed: left as it came, it would be handed on.
    caller.xor(edx, edx).unwrap();
    caller.ret().unwrap();
    let mut text = caller.assemble(ENTRY32).unwrap();
    let mut wide = CodeAssembler::new(32).unwrap();
    wide.mov(eax, dword_ptr(esp + 4)).unwrap();
    wide.mul(dword_ptr(esp + 8)).unwrap();
    wide.ret().unwrap();
    text.resize(0x40, 0xCC);
    text.extend(wide.assemble(f1).unwrap());
    let exports = if exported {
        vec![pe_fixture::Export { name: "f1", rva: pe_fixture::TEXT_RVA + 0x40 }]
    } else {
        Vec::new()
    };
    pe_fixture::x86().with_text(text).with_exports(exports).build()
}

#[test]
fn x86_callers_ignoring_edx_narrow_a_wide_result_only_when_every_call_is_seen() {
    let f1 = ENTRY32 + 0x40;
    // Every call seen, none reading `edx`: a word — a guess against the own
    // high half: the callers prove only that the image needs the low word
    // (X86R: `_aullrem` was `Int:4 Confirmed`).
    let r = synthetic_ret(&wide_image(false), f1).expect("int");
    assert_eq!((r.kind, r.size, r.confidence), (ValueKind::Int, 4, Confidence::Hypothesis));
    // Exported (its address taken, as a vtable slot's or a callback's): an
    // unseen caller may read `edx` — the eight bytes stay.
    let r = synthetic_ret(&wide_image(true), f1).expect("int");
    assert_eq!((r.kind, r.size), (ValueKind::Int, 8));
}
