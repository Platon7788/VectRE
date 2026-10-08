"""All recorded direct CFG/XREFS checked against raw PE and Capstone."""
import collections
import copy
import gzip
import json
import capstone
import pefile
from common import ROOT, SAMPLES, load, save


class Oracle:
    def __init__(self, mode):
        self.pe = pefile.PE(str(SAMPLES[mode]))
        self.base = self.pe.OPTIONAL_HEADER.ImageBase
        self.bits = 32 if mode == "x86" else 64
        self.mask = (1 << self.bits) - 1
        self.decoder = capstone.Cs(capstone.CS_ARCH_X86,
                                   capstone.CS_MODE_32 if self.bits == 32 else capstone.CS_MODE_64)
        self.decoder.detail = True
        self.addresses = {row["addr"] for row in load(f"{mode}/functions.json")["items"]}
        self.stats = collections.Counter()
        self.edges, self.incoming, self.blocks, self.insns = set(), set(), set(), set()
        self.first_block_insns = 0
        self.first_block_starts = set()

    def inspect(self, row, accumulate=True):
        results = row["results"]
        cfg, dis, xr = (results[name]["data"] for name in ("cfg", "disasm", "xrefs"))
        cb = {block["start"]: block for block in cfg["blocks"]}
        db = {block["start"]: block for block in dis["blocks"]}
        metrics = collections.Counter()
        errors, unresolved, calls = [], [], set()
        if len(cb) != len(cfg["blocks"]):
            errors.append({"what": "duplicate_cfg_start"})
        if cb.keys() != db.keys():
            errors.append({"what": "cfg_disasm_nodes"})
        inverse = collections.defaultdict(set)
        for block in cb.values():
            for target in block["succs"]:
                inverse[target].add(block["start"])
                if target not in cb:
                    errors.append({"what": "dangling_cfg_edge", "target": target})
        for start, block in cb.items():
            metrics["scoped_blocks"] += 1
            if sorted(inverse[start]) != block["preds"]:
                errors.append({"what": "pred_inverse", "block": start})
            if start not in db:
                continue
            listing = db[start]
            if (block["end"], block["succs"]) != (listing["end"], listing["succs"]):
                errors.append({"what": "cfg_disasm_edges", "block": start})
            cursor = start
            decoded = []
            for insn in listing["insns"]:
                metrics["scoped_insns"] += 1
                raw = bytes.fromhex(insn["bytes"])
                if insn["addr"] != cursor:
                    errors.append({"what": "instruction_gap", "at": insn["addr"], "expected": cursor})
                cursor = insn["addr"] + len(raw)
                if self.pe.get_data(insn["addr"] - self.base, len(raw)) != raw:
                    errors.append({"what": "instruction_bytes", "at": insn["addr"]})
                independent = next(self.decoder.disasm(raw, insn["addr"]), None)
                if independent is None or independent.size != len(raw):
                    errors.append({"what": "independent_decode", "at": insn["addr"], "bytes": insn["bytes"]})
                    continue
                decoded.append(independent)
                if independent.id == capstone.x86.X86_INS_CALL and independent.operands and independent.operands[0].type == capstone.x86.X86_OP_IMM:
                    target = independent.operands[0].imm & self.mask
                    if target != independent.address + independent.size:
                        calls.add((independent.address, target))
                if accumulate:
                    self.insns.add((insn["addr"], insn["bytes"]))
            if cursor != block["end"]:
                errors.append({"what": "listing_end", "block": start})
            if accumulate:
                self.blocks.add((start, block["end"]))
                if start not in self.first_block_starts:
                    self.first_block_starts.add(start)
                    self.first_block_insns += len(listing["insns"])
            if not decoded:
                continue
            last = decoded[-1]
            fall = last.address + last.size
            successors = set(block["succs"])
            jump = last.group(capstone.CS_GRP_JUMP) or last.mnemonic in ("loop", "loope", "loopne", "jrcxz", "jecxz", "jcxz")
            if jump and last.operands:
                if last.operands[0].type == capstone.x86.X86_OP_IMM:
                    target = last.operands[0].imm & self.mask
                    potential = {target} if last.mnemonic == "jmp" else {target, fall}
                    expected = potential & cb.keys()
                    metrics["direct_terminators"] += 1
                    if successors != expected:
                        errors.append({"what": "direct_edges", "at": last.address, "instruction": last.mnemonic + " " + last.op_str,
                                       "expected": sorted(expected), "got": sorted(successors), "outside": sorted(potential - cb.keys())})
                else:
                    metrics["indirect_jumps"] += 1
                    unresolved.append({"at": last.address, "instruction": last.mnemonic + " " + last.op_str, "succs": block["succs"]})
            elif last.group(capstone.CS_GRP_RET) or last.mnemonic in ("int3", "ud2"):
                metrics["stop_terminators"] += 1
                if successors:
                    errors.append({"what": "stop_edges", "at": last.address})
            elif last.mnemonic.startswith(("rep ", "repe ", "repne ")) and last.mnemonic.split()[-1] in (
                "movsb", "movsw", "movsd", "movsq", "stosb", "stosw", "stosd", "stosq",
                "lodsb", "lodsw", "lodsd", "lodsq", "cmpsb", "cmpsw", "cmpsd", "cmpsq",
                "scasb", "scasw", "scasd", "scasq"):
                expected = {last.address, fall} & cb.keys()
                metrics["rep_terminators"] += 1
                if successors != expected:
                    errors.append({"what": "rep_edges", "at": last.address, "expected": sorted(expected), "got": sorted(successors)})
            elif successors - {fall}:
                errors.append({"what": "unexpected_fallthrough", "at": last.address, "got": sorted(successors)})
        reached, pending = set(), [cfg["entry"]]
        while pending:
            node = pending.pop()
            if node in reached:
                continue
            reached.add(node)
            if node in cb:
                pending.extend(cb[node]["succs"])
        if cb.keys() - reached or cfg["entry"] not in cb:
            errors.append({"what": "entry_reachability", "missing": sorted(cb.keys() - reached)})
        expected_targets = {target for _, target in calls if target in self.addresses}
        got = [target["addr"] for target in xr["to"]]
        if set(got) != expected_targets or len(got) != len(set(got)):
            errors.append({"what": "direct_call_xrefs", "expected": sorted(expected_targets), "got": got})
        card = results["function"]["data"]
        if set(card["callees"]) != set(got) or set(card["callers"]) != {source["addr"] for source in xr["from"]}:
            errors.append({"what": "function_xrefs_disagreement"})
        if card["blocks"] != len(cb):
            errors.append({"what": "function_cfg_count"})
        metrics["scoped_direct_call_sites"] += len(calls)
        metrics["call_edges"] += len(got)
        if accumulate:
            self.stats.update(metrics)
            self.edges.update((row["addr"], target) for target in got)
            self.incoming.update((source["addr"], row["addr"]) for source in xr["from"])
        return {"addr": row["addr"], "name": row["name"], "errors": errors, "indirect_jumps": unresolved}


if __name__ == "__main__":
    oracles = {mode: Oracle(mode) for mode in SAMPLES}
    issues = {mode: [] for mode in SAMPLES}
    indirect = {mode: [] for mode in SAMPLES}
    counts = collections.Counter()
    control = None
    for path in sorted((ROOT / "stages").glob("chunk-*.jsonl.gz")):
        with gzip.open(path, "rt", encoding="utf-8") as stream:
            for line in stream:
                row = json.loads(line)
                mode = row["mode"]
                result = oracles[mode].inspect(row)
                counts[mode] += 1
                if result["errors"]:
                    issues[mode].append(result)
                if result["indirect_jumps"]:
                    indirect[mode].append(result)
                if control is None and not result["errors"] and row["results"]["disasm"]["data"]["blocks"]:
                    control = row
    controls = []
    for kind in ("bytes", "pred", "xref"):
        bad = copy.deepcopy(control)
        if kind == "bytes":
            insn = bad["results"]["disasm"]["data"]["blocks"][0]["insns"][0]
            raw = bytearray.fromhex(insn["bytes"])
            raw[0] ^= 1
            insn["bytes"] = raw.hex()
        elif kind == "pred":
            bad["results"]["cfg"]["data"]["blocks"][0]["preds"].append(123)
        else:
            bad["results"]["xrefs"]["data"]["to"].append({"addr": 123, "name": "control"})
        errors = oracles[bad["mode"]].inspect(bad, accumulate=False)["errors"]
        assert errors, kind
        controls.append({"kind": kind, "detected": True, "errors": errors})
    for mode, oracle in oracles.items():
        result = {"functions": counts[mode], "metrics": dict(oracle.stats), "issues": issues[mode],
                  "inverse_missing": sorted(oracle.edges - oracle.incoming), "inverse_extra": sorted(oracle.incoming - oracle.edges),
                  "unique_physical_spans": len(oracle.blocks), "unique_physical_insns": len(oracle.insns),
                  "first_unique_block_starts": len(oracle.first_block_starts), "first_unique_block_insns": oracle.first_block_insns,
                  "indirect_jumps": indirect[mode], "negative_controls": controls,
                  "scope": "Raw bytes/Capstone/direct terminators and discovered-function direct calls; indirect/data/EH targets and renderer not proved"}
        save(f"{mode}/graph-review.json", result)
        print("GRAPHS", mode, counts[mode], "issue scopes", len(issues[mode]),
              "inverse", len(result["inverse_missing"]), len(result["inverse_extra"]),
              "scoped", dict(oracle.stats), flush=True)
