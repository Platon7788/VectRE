"""LLVM PDB/source checksum witness, independent of VectRE symbol queries."""
import collections
import gzip
import hashlib
import re
import subprocess
import time
import uuid
import pefile
from common import ROOT, SAMPLES, digest, load, save


def collect(mode, path):
    started = time.monotonic()
    pdb = path.with_suffix(".pdb")
    pe = pefile.PE(str(path))
    base = pe.OPTIONAL_HEADER.ImageBase
    rsds = []
    for entry in getattr(pe, "DIRECTORY_ENTRY_DEBUG", []):
        raw = pe.__data__[entry.struct.PointerToRawData:entry.struct.PointerToRawData + entry.struct.SizeOfData]
        if raw[:4] == b"RSDS" and len(raw) >= 24:
            rsds.append({"guid": str(uuid.UUID(bytes_le=raw[4:20])),
                         "age": int.from_bytes(raw[20:24], "little"),
                         "path": raw[24:].split(b"\0")[0].decode("utf-8", errors="replace")})
    summary = subprocess.run(["llvm-pdbutil", "dump", "--summary", str(pdb)],
                             capture_output=True, text=True, encoding="utf-8", errors="replace", check=True).stdout
    (ROOT / mode / "pdb-summary.txt").write_text(summary, encoding="utf-8")
    guid = re.search(r"GUID:\s*\{?([0-9A-Fa-f-]{36})", summary)
    age = re.search(r"Age:\s*(\d+)", summary)
    procedures, publics, files, types = [], [], [], {}
    tags = collections.Counter()
    pending = None
    module = None
    type_id = None
    process = subprocess.Popen(["llvm-pdbutil", "dump", "--symbols", "--publics", "--files", "--types", str(pdb)],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace")
    expanded = hashlib.sha256()
    line_count = 0
    with gzip.open(ROOT / mode / "pdb-llvm.txt.gz", "wt", encoding="utf-8") as archive:
        for line in process.stdout:
            archive.write(line)
            expanded.update(line.encode("utf-8"))
            line_count += 1
            match = re.search(r"Mod\s+(\d+)\s*\|\s*`(.*)`", line)
            if match:
                module = {"index": int(match[1]), "name": match[2]}
            type_header = re.search(r"(0x[0-9A-Fa-f]+)\s*\|\s*(LF_[A-Z0-9_]+)", line)
            if type_header:
                type_id = type_header[1].lower()
                types[type_id] = {"tag": type_header[2], "lines": []}
            if type_id:
                types[type_id]["lines"].append(line.rstrip())
            record = re.search(r"\b(S_[A-Z0-9_]+)\s*\[size", line)
            if record:
                if pending and "section" in pending:
                    if "size" in pending:
                        procedures.append(pending)
                    elif pending["tag"] == "S_PUB32":
                        publics.append(pending)
                type_id = None
                tag = record[1]
                tags[tag] += 1
                pending = None
                if tag in ("S_GPROC32", "S_LPROC32", "S_GPROC32_ID", "S_LPROC32_ID",
                           "S_LPROC32_DPC", "S_LPROC32_DPC_ID", "S_PUB32"):
                    name = re.search(r"`(.*)`", line)
                    pending = {"tag": tag, "name": name[1] if name else "", "module": module}
            if pending:
                location = re.search(r"addr = (\d+):(\d+)", line)
                if location:
                    pending.update(section=int(location[1]), offset=int(location[2]))
                code_size = re.search(r"code size = (\d+)", line)
                if code_size:
                    pending["size"] = int(code_size[1])
                function_type = re.search(r"(?:type|func type) = `?(0x[0-9A-Fa-f]+)", line)
                if function_type:
                    pending["type"] = function_type[1].lower()
                if pending["tag"] == "S_PUB32" and "flags =" in line:
                    pending["flags"] = line.strip()
            checksum = re.search(r"\((MD5|SHA1|SHA-256): ([A-Fa-f0-9]+)\)\s+(.+)", line)
            if checksum:
                files.append({"kind": checksum[1], "expected": checksum[2].lower(),
                              "path": checksum[3].strip(), "module": module})
    if pending and "section" in pending:
        (procedures if "size" in pending else publics).append(pending)
    stderr = process.stderr.read()
    code = process.wait()
    assert code == 0, stderr
    for records in (procedures, publics):
        for row in records:
            section = pe.sections[row["section"] - 1] if 1 <= row["section"] <= len(pe.sections) else None
            row["addr"] = base + section.VirtualAddress + row["offset"] if section else None
            row["executable"] = bool(section and section.Characteristics & 0x20000000
                 and row["offset"] < max(section.Misc_VirtualSize, section.SizeOfRawData))
    seen_files = set()
    source_counts = collections.Counter()
    checked_files = []
    for row in files:
        key = (row["path"], row["kind"], row["expected"])
        if key in seen_files:
            continue
        seen_files.add(key)
        from pathlib import Path
        source = Path(row["path"])
        state = "missing"
        actual = None
        if source.is_file():
            algorithm = {"MD5": "md5", "SHA1": "sha1", "SHA-256": "sha256"}[row["kind"]]
            actual = hashlib.new(algorithm, source.read_bytes()).hexdigest()
            state = "match" if actual == row["expected"] else "mismatch"
        source_counts[state] += 1
        checked_files.append({**row, "state": state, "actual": actual})
    indexed = {row["addr"] for row in load(f"{mode}/functions.json")["items"]}
    expected_proc = {row["addr"] for row in procedures if row["executable"]}
    expected_public = {row["addr"] for row in publics if row["executable"] and "function" in row["flags"].lower()}
    all_expected = expected_proc | expected_public
    missing_proc = sorted(expected_proc - indexed)
    missing_public = sorted(expected_public - indexed)
    oracle_removed_start = min(expected_proc) if expected_proc else None
    controlled_index = indexed - {oracle_removed_start}
    result = {"reader": "llvm-pdbutil dump --summary/--symbols/--publics/--files/--types", "returncode": code,
              "pdb_sha256": digest(pdb), "image_sha256": digest(path), "rsds": rsds,
              "pdb_guid": guid[1].lower() if guid else None, "pdb_info_age": int(age[1]) if age else None,
              "guid_matches": bool(guid and rsds and all(row["guid"] == guid[1].lower() for row in rsds)),
              "info_age_not_older": bool(age and rsds and all(int(age[1]) >= row["age"] for row in rsds)),
              "procedures": procedures, "publics": publics, "types": types, "tags": tags,
              "source_files": checked_files, "source_counts": source_counts, "indexed_functions": len(indexed),
              "distinct_executable_procedures": len(expected_proc), "distinct_function_publics": len(expected_public),
              "missing_procedure_starts": missing_proc, "missing_function_public_starts": missing_public,
              "non_pdb_index_starts": sorted(indexed - all_expected),
              "negative_membership_control": {"removed_start": oracle_removed_start,
                  "detected": oracle_removed_start in expected_proc - controlled_index},
              "expanded_sha256": expanded.hexdigest(), "lines": line_count, "elapsed_s": time.monotonic() - started}
    save(f"{mode}/pdb-truth.json", result)
    print("PDB", mode, "procs", len(expected_proc), "publics", len(expected_public),
          "missing", len(missing_proc), len(missing_public), "source", dict(source_counts), flush=True)


if __name__ == "__main__":
    for mode, path in SAMPLES.items():
        collect(mode, path)
