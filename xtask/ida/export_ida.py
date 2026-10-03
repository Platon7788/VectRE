"""IDA export for `cargo xtask compare-ida` (LST-3).

Writes what IDA knows about one binary as JSON Lines, one record per line,
deterministic (records by address, fixed key order). Schema 1 is documented
in docs/ida.md; the Rust reader is xtask/src/ida/export.rs.

Two ways to run it:

* idalib (what xtask does): a plain Python process loads IDA as a library.
  `python export_ida.py <input> <out.jsonl> [--new-db <path>] [--no-insns]`
  - <input> is a binary (a fresh database is made at --new-db, analysed and
    thrown away) or a COPY of an .i64/.idb (opened, never saved).
  - VECTRE_IDA_DIR names the IDA install dir (its idalib/python is put on
    sys.path); IDAUSR must point at a dir whose ida-config.json carries
    Paths/ida-install-dir (xtask makes a private one per run).
* idat with IDAPython configured:
  `idat -A -S"export_ida.py <out.jsonl> [--no-insns]" <binary or db copy>`.

Nothing is ever saved: the database is closed without saving (idalib) or IDA
exits without packing (idat, `qexit`) - always run it on a copy.
"""

import json
import os
import sys

SCHEMA = 1

IN_IDA = "ida_idaapi" in sys.modules
if not IN_IDA:
    _dir = os.environ.get("VECTRE_IDA_DIR")
    if _dir:
        sys.path.insert(0, os.path.join(_dir, "idalib", "python"))
    import idapro  # noqa: E402,F401  (must be the first IDA import)

import ida_auto  # noqa: E402
import ida_bytes  # noqa: E402
import ida_funcs  # noqa: E402
import ida_ida  # noqa: E402
import ida_idaapi  # noqa: E402
import ida_kernwin  # noqa: E402
import ida_lines  # noqa: E402
import ida_nalt  # noqa: E402
import ida_offset  # noqa: E402
import ida_name  # noqa: E402
import ida_segment  # noqa: E402
import ida_ua  # noqa: E402
import ida_xref  # noqa: E402
import idautils  # noqa: E402
import idc  # noqa: E402

BADADDR = ida_idaapi.BADADDR

# IDA operand types -> schema kinds.
OP_KIND = {
    ida_ua.o_reg: "reg",
    ida_ua.o_mem: "mem",
    ida_ua.o_phrase: "phrase",
    ida_ua.o_displ: "displ",
    ida_ua.o_imm: "imm",
    ida_ua.o_far: "far",
    ida_ua.o_near: "near",
}

# Xref types -> one letter, as IDA prints them in `CODE XREF: f+52↑j`.
XREF_KIND = {
    ida_xref.fl_CF: "p",
    ida_xref.fl_CN: "p",
    ida_xref.fl_JF: "j",
    ida_xref.fl_JN: "j",
    ida_xref.dr_O: "o",
    ida_xref.dr_W: "w",
    ida_xref.dr_R: "r",
    ida_xref.dr_T: "t",
    ida_xref.dr_I: "i",
}

FUNC_FLAGS = [
    (ida_funcs.FUNC_LIB, "lib"),
    (ida_funcs.FUNC_THUNK, "thunk"),
    (ida_funcs.FUNC_NORET, "noret"),
    (ida_funcs.FUNC_FRAME, "bp"),
    (ida_funcs.FUNC_LUMINA, "lumina"),
    (ida_funcs.FUNC_OUTLINE, "outline"),
    (getattr(ida_funcs, "FUNC_UNWIND", 0), "unwind"),
    (getattr(ida_funcs, "FUNC_CATCH", 0), "catch"),
]


def emit(out, rec):
    out.write(json.dumps(rec, separators=(",", ":"), ensure_ascii=False))
    out.write("\n")


def names_of(ea):
    """Raw name, the short demangled form and the long one - each only when it
    differs from the previous one (raw -> short -> long)."""
    raw = ida_name.get_name(ea) or None
    if raw is None:
        return None, None, None
    short = ida_name.get_short_name(ea) or None
    long = ida_name.get_long_name(ea) or None
    shown = short or raw
    return raw, (short if short != raw else None), (long if long != shown else None)


def ref_counts(ea):
    """How IDA reaches `ea`: calls, jumps, data refs from code / from data."""
    c = {"call": 0, "jump": 0, "code_data": 0, "data": 0}
    for x in idautils.XrefsTo(ea, ida_xref.XREF_NOFLOW):
        if x.iscode:
            c["call" if x.type in (ida_xref.fl_CF, ida_xref.fl_CN) else "jump"] += 1
        elif ida_bytes.is_code(ida_bytes.get_flags(x.frm)):
            c["code_data"] += 1
        else:
            c["data"] += 1
    return c


def header(out):
    sha = ida_nalt.retrieve_input_file_sha256()
    md5 = ida_nalt.retrieve_input_file_md5()
    emit(out, {
        "t": "header",
        "schema": SCHEMA,
        "ida": ida_kernwin.get_kernel_version(),
        "input": ida_nalt.get_root_filename(),
        "sha256": sha.hex() if sha else None,
        "md5": md5.hex() if md5 else None,
        "base": ida_nalt.get_imagebase(),
        "bits": 64 if ida_ida.inf_is_64bit() else 32,
        "proc": ida_ida.inf_get_procname(),
    })


def segments(out):
    for start in idautils.Segments():
        s = ida_segment.getseg(start)
        emit(out, {
            "t": "seg",
            "start": s.start_ea,
            "end": s.end_ea,
            "name": ida_segment.get_segm_name(s),
            "class": ida_segment.get_segm_class(s),
            "perm": s.perm,
            "bits": {0: 16, 1: 32, 2: 64}.get(s.bitness, 0),
        })


def functions(out):
    n = 0
    for ea in idautils.Functions():
        f = ida_funcs.get_func(ea)
        raw, short, long = names_of(ea)
        chunks = sorted([s, e] for s, e in idautils.Chunks(ea))
        rec = {
            "t": "func",
            "start": f.start_ea,
            "end": f.end_ea,
            "chunks": chunks,
            "name": raw,
            "short": short,
            "long": long,
            "user": bool(ida_bytes.has_user_name(ida_bytes.get_flags(ea))),
            "flags": [name for bit, name in FUNC_FLAGS if bit and f.flags & bit],
            "refs": ref_counts(ea),
        }
        emit(out, rec)
        n += 1
    return n


def operand(ea, flags, insn, i):
    op = insn.ops[i]
    rec = {"k": OP_KIND.get(op.type, "other:%d" % op.type)}
    text = ida_lines.tag_remove(idc.print_operand(ea, i) or "")
    rec["text"] = text
    target = None
    if op.type in (ida_ua.o_mem, ida_ua.o_near, ida_ua.o_far):
        target = op.addr
    elif op.type in (ida_ua.o_imm, ida_ua.o_displ) and ida_bytes.is_off(flags, i):
        # Offset with its base and target as IDA resolved them (`offset
        # aFoo`, `off_X[eax*4]`, `offset a - offset b`).
        value = op.value if op.type == ida_ua.o_imm else op.addr
        target = ida_offset.calc_target(ea, ea, i, value)
    if target is not None and target != BADADDR:
        rec["to"] = target
        raw, short, long = names_of(target)
        if raw is not None:
            rec["name"] = raw
            if short is not None:
                rec["short"] = short
            if long is not None:
                rec["long"] = long
    if ida_bytes.is_stkvar(flags, i):
        rec["stkvar"] = True
    return rec


def instructions(out):
    n = 0
    insn = ida_ua.insn_t()
    for seg_start in idautils.Segments():
        seg = ida_segment.getseg(seg_start)
        ea = seg.start_ea
        if not ida_bytes.is_code(ida_bytes.get_flags(ea)):
            ea = ida_bytes.next_head(ea, seg.end_ea)
        while ea != BADADDR and ea < seg.end_ea:
            flags = ida_bytes.get_flags(ea)
            if ida_bytes.is_code(flags) and ida_ua.decode_insn(insn, ea) > 0:
                f = ida_funcs.get_func(ea)
                ops = []
                for i in range(len(insn.ops)):
                    if insn.ops[i].type == ida_ua.o_void:
                        break
                    # Explicit operands only, as IDA prints them: implicit
                    # ones (`st` of `fld`, `eax` of `div`/`cdq`) are hidden.
                    if insn.ops[i].shown():
                        ops.append(operand(ea, flags, insn, i))
                xrefs = sorted(
                    [x.to, XREF_KIND.get(x.type, "?")]
                    for x in idautils.XrefsFrom(ea, ida_xref.XREF_NOFLOW)
                )
                rec = {
                    "t": "insn",
                    "ea": ea,
                    "len": insn.size,
                    "mnem": insn.get_canon_mnem(),
                    "func": f.start_ea if f is not None else None,
                    "ops": ops,
                }
                if xrefs:
                    rec["xrefs"] = xrefs
                emit(out, rec)
                n += 1
            ea = ida_bytes.next_head(ea, seg.end_ea)
    return n


def data_kind(flags):
    for test, name in (
        (ida_bytes.is_strlit, "strlit"),
        (ida_bytes.is_struct, "struct"),
        (ida_bytes.is_align, "align"),
        (ida_bytes.is_byte, "byte"),
        (ida_bytes.is_word, "word"),
        (ida_bytes.is_dword, "dword"),
        (ida_bytes.is_qword, "qword"),
        (ida_bytes.is_oword, "oword"),
        (ida_bytes.is_float, "float"),
        (ida_bytes.is_double, "double"),
        (ida_bytes.is_tbyte, "tbyte"),
    ):
        if test(flags):
            return name
    return "other"


def data_items(out):
    n = 0
    for seg_start in idautils.Segments():
        seg = ida_segment.getseg(seg_start)
        for ea in idautils.Heads(seg.start_ea, seg.end_ea):
            flags = ida_bytes.get_flags(ea)
            if not ida_bytes.is_data(flags):
                continue
            raw, short, _ = names_of(ea)
            rec = {
                "t": "data",
                "ea": ea,
                "size": ida_bytes.get_item_size(ea),
                "kind": data_kind(flags),
                "name": raw,
            }
            if short is not None:
                rec["short"] = short
            refs = sorted(
                [x.to, XREF_KIND.get(x.type, "?")]
                for x in idautils.XrefsFrom(ea, ida_xref.XREF_NOFLOW)
            )
            if refs:
                rec["xrefs"] = refs
            emit(out, rec)
            n += 1
    return n


def export(path, with_insns):
    ida_auto.auto_wait()
    with open(path, "w", encoding="utf-8", newline="\n") as out:
        header(out)
        segments(out)
        nf = functions(out)
        ni = instructions(out) if with_insns else 0
        nd = data_items(out)
        emit(out, {"t": "end", "functions": nf, "insns": ni, "data": nd})
    print("export_ida: %d functions, %d instructions, %d data items -> %s" % (nf, ni, nd, path))


def main_idalib(argv):
    args = [a for a in argv if not a.startswith("--")]
    new_db = None
    if "--new-db" in argv:
        new_db = argv[argv.index("--new-db") + 1]
        args.remove(new_db)
    if len(args) != 2:
        sys.exit("usage: export_ida.py <input> <out.jsonl> [--new-db <path>] [--no-insns]")
    source, path = args
    opts = None if new_db is None else "-o" + new_db
    rc = idapro.open_database(source, True, opts)
    if rc != 0:
        sys.exit("idalib could not open %s (code %d)" % (source, rc))
    try:
        export(path, "--no-insns" not in argv)
    finally:
        idapro.close_database(False)


def main_idat():
    argv = idc.ARGV[1:]
    args = [a for a in argv if not a.startswith("--")]
    export(args[0], "--no-insns" not in argv)
    import ida_pro

    ida_pro.qexit(0)


if IN_IDA:
    main_idat()
elif __name__ == "__main__":
    main_idalib(sys.argv[1:])
