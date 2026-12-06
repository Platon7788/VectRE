//! MSVC x86 uses push ecx to reserve an addressable local in these Lua
//! callees. That does not make ECX an argument at their real call sites.

use std::path::Path;

use vect_db::queries::{Function, cfg};
use vect_db::{CacheState, PdbStatus, cache_status, high, open_with_pdb, pdb_status, signature};
use vect_decomp::high::{CallTarget, Stmt};
use vect_decomp::{Convention, DiagnosticKind, ParamLoc};
use vect_types::{CallConv, TypeStore};

const AUXRESUME: u64 = 0x9510;
const INFIX: u64 = 0x7940;
const CALLEES: [(&str, u64); 2] = [("auxresume", AUXRESUME), ("luaK_infix", INFIX)];

struct Site {
    caller: (&'static str, u64),
    at: u64,
    target: u64,
    /// Three native pushes immediately followed by this direct call.
    bytes: &'static [u8],
}

const SITES: [Site; 3] = [
    Site {
        caller: ("luaB_coresume", 0x9280),
        at: 0x92b2,
        target: AUXRESUME,
        bytes: &[0x50, 0x57, 0x56, 0xe8, 0x59, 0x02, 0x00, 0x00],
    },
    Site {
        caller: ("luaB_auxwrap", 0x9690),
        at: 0x96ac,
        target: AUXRESUME,
        bytes: &[0x50, 0x53, 0x56, 0xe8, 0x5f, 0xfe, 0xff, 0xff],
    },
    Site {
        caller: ("subexpr", 0x1a9a0),
        at: 0x1ac8c,
        target: INFIX,
        bytes: &[0x53, 0x55, 0xff, 0x76, 0x30, 0xe8, 0xaf, 0xcc, 0xfe, 0xff],
    },
];

#[derive(Debug, PartialEq, Eq)]
struct CallFacts {
    rva: u64,
    arity: usize,
    ecx_edx: u8,
    eax: bool,
    vector: bool,
    purge: u32,
    undefined_argument: bool,
}

#[test]
fn lua_x86_o2_reservations_do_not_create_ecx_arguments() {
    // Only the tracked, immutable PE/PDB are read. Each run creates fresh
    // in-memory Salsa storage; do not enable CAS or open a project journal.
    let exe = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/lua-x86-O2.exe");
    let file = std::fs::read(&exe).expect("tracked Lua x86/O2 PE");
    let pdb = vect_db::sidecar_pdb(&exe).expect("tracked Lua x86/O2 PDB");
    let (db, img) = open_with_pdb(&file, Some(&pdb)).expect("open fixture in fresh Salsa storage");
    assert!(matches!(cache_status(&db).state, CacheState::Off));
    assert!(matches!(pdb_status(&db, img), PdbStatus::Accepted));
    let pe = img.parsed(&db);
    let base = pe.base();
    assert_eq!((base, pe.bits()), (0x40_0000, 32));
    let infix_cfg = cfg(&db, img, Function::new(&db, base + INFIX));
    for jump_rva in [0x796a, 0x798c] {
        assert!(
            infix_cfg.indirect_targets_complete(base + jump_rva),
            "native luaK_infix switch at {jump_rva:#x} must have an exhaustive target set"
        );
    }

    let symbols = vect_symbols::pdb_functions(&pdb, 0).expect("read matched PDB symbols");
    for (name, rva) in CALLEES.into_iter().chain(SITES.iter().map(|s| s.caller)) {
        assert!(
            symbols.iter().any(|f| f.addr == rva && f.name.trim_start_matches('_') == name),
            "expected {name} at RVA {rva:#x}"
        );
    }

    let types = TypeStore::from_pdb(&pdb).expect("read matched PDB prototypes");
    for (name, rva) in CALLEES {
        let proto = types.prototype_at(u32::try_from(rva).unwrap()).expect("PDB prototype");
        assert_eq!(
            (proto.convention, proto.params.len(), proto.variadic),
            (CallConv::NearC, 3, false),
            "{name}: {proto:?}"
        );
    }

    let actual_signatures = CALLEES.map(|(name, rva)| {
        let sig = &signature(&db, img, Function::new(&db, base + rva)).value;
        let params: Vec<_> = sig.params.iter().map(|p| (p.index, p.loc, p.size)).collect();
        (name, sig.convention, sig.purge, params)
    });
    let resume_error = signature(&db, img, Function::new(&db, base + 0xd0e0));
    assert_eq!(resume_error.value.fixed_x86_status, Some(2));
    let lua_resume = signature(&db, img, Function::new(&db, base + 0xcb50));
    assert_eq!(lua_resume.value.fixed_x86_status, None);
    assert!(
        lua_resume
            .value
            .reservation_access
            .iter()
            .any(|o| { o.index == 3 && o.incomplete_statuses.as_deref() == Some(&[2]) })
    );
    assert!(!lua_resume.value.out_params.iter().any(|o| o.index == 3));
    let number = signature(&db, img, Function::new(&db, base + 0x6b70));
    assert!(number.value.reservation_access.iter().any(|o| o.index == 1));
    assert!(!number.value.out_params.iter().any(|o| o.index == 1));
    let expected_signatures = CALLEES.map(|(name, _)| {
        let params = [4, 8, 12]
            .into_iter()
            .enumerate()
            .map(|(i, offset)| (i, ParamLoc::Stack { offset }, 4_u16))
            .collect::<Vec<_>>();
        (name, Convention::Cdecl, 0, params)
    });

    let actual_calls = SITES.each_ref().map(|site| {
        let at = base + site.at;
        let start = at - (site.bytes.len() as u64 - 5);
        let native = pe.bytes_at(start, site.bytes.len()).expect("native call and setup");
        assert_eq!(native.as_ref(), site.bytes, "fixture bytes at RVA {:#x}", site.at);

        let body = high(&db, img, Function::new(&db, base + site.caller.1));
        let target = base + site.target;
        let mut calls =
            body.value.blocks.iter().flat_map(|b| &b.stmts).filter_map(|stmt| match stmt {
                Stmt::Call { target: CallTarget::Direct(to), addr, args, .. }
                    if *addr == at && *to == target =>
                {
                    Some(args)
                }
                _ => None,
            });
        let args = calls.next().unwrap_or_else(|| panic!("missing exact High call at {at:#x}"));
        assert!(calls.next().is_none(), "duplicated exact High call at {at:#x}");
        let ty = body.value.call_types.iter().find(|ty| ty.addr == at).expect("typed High call");
        let pass = ty.passing;
        CallFacts {
            rva: site.at,
            arity: args.len(),
            ecx_edx: pass.ecx_edx,
            eax: pass.eax,
            vector: pass.vector,
            purge: pass.purge,
            undefined_argument: body
                .diagnostics
                .iter()
                .any(|d| d.addr == at && d.kind == DiagnosticKind::UndefinedRead),
        }
    });
    let expected_calls = SITES.each_ref().map(|site| CallFacts {
        rva: site.at,
        arity: 3,
        ecx_edx: 0,
        eax: false,
        vector: false,
        purge: 0,
        undefined_argument: false,
    });
    assert!(matches!(cache_status(&db).state, CacheState::Off));
    assert_eq!(
        (actual_signatures, actual_calls),
        (expected_signatures, expected_calls),
        "a pushed reservation or conditional out-parameter is not an ECX argument"
    );
}
