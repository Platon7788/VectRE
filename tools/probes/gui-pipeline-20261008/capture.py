"""Capture all stages of every indexed scope, with resumable raw receipts."""
import collections
import concurrent.futures
import datetime
import gzip
import json
import subprocess
import time
from common import ROOT, REPO, SAMPLES, client, close_clients, digest, failed, load, save

STAGES = ["function", "cfg", "disasm", "xrefs", "vir", "ssa_raw", "ssa", "frame",
          "signature", "high", "types", "structure", "decompile", "deobf"]


def capture(item):
    mode, function = item
    image = SAMPLES[mode].name
    results = {}
    for stage in STAGES:
        name = "ssa" if stage == "ssa_raw" else stage
        args = {"image": image, "addr": function["addr"]}
        if stage == "ssa_raw":
            args["raw"] = True
        try:
            results[stage] = client().call(name, args)
        except Exception as error:
            results[stage] = {"client_error": repr(error)}
    return {"mode": mode, "addr": function["addr"], "name": function.get("name"), "results": results}


if __name__ == "__main__":
    started = time.monotonic()
    try:
        c = client()
        info = c.call("server_info")
        save("server-before.json", info)
        actual_paths = {str(__import__('pathlib').Path(row['path']).resolve()).lower()
                        for row in info['data']['images']}
        if any(str(path.resolve()).lower() not in actual_paths for path in SAMPLES.values()):
            raise ValueError('configured inputs are not both open in this GUI; refuse mixed-input capture')
        save("context-before.json", c.call("gui_context"))
        schema, _, _ = c.rpc("tools/list")
        save("tools-list.json", schema["result"])
        repo = REPO
        paths = subprocess.check_output(["git", "ls-files", "--cached", "--others", "--exclude-standard"],
                                        cwd=repo, text=True, encoding="utf-8").splitlines()
        source_files = sorted({path for path in paths if (path.endswith((".rs", ".toml"))
                              or path in ("Cargo.lock", "xtask/size_allow.txt", "docs/mcp.md"))
                              and not path.startswith(("openspec/", "target/"))})
        baseline = {"recorded_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                    "head": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip(),
                    "source_hashes": {path: digest(repo / path) for path in source_files},
                    "release_hashes": {name: digest(repo / "target/release" / name)
                                       for name in ("vect-ui.exe", "vectre.exe", "vectre-mcp.exe")},
                    "inputs": {mode: {"path": str(path), "sha256": digest(path),
                               "pdb_sha256": digest(path.with_suffix(".pdb"))} for mode, path in SAMPLES.items()},
                    "native_sample_execution": False, "workers": 2}
        if (ROOT/'baseline.json').exists():
            old = load('baseline.json')
            for key in ('inputs','release_hashes','source_hashes','head'):
                if old[key] != baseline[key]:
                    raise ValueError(f'capture resume identity changed: {key}; use a fresh output directory')
        else:
            save("baseline.json", baseline)
        found = {}
        for mode, path in SAMPLES.items():
            found[mode] = c.pages("functions", path.name)
            save(f"{mode}/functions.json", found[mode])
            surface = {name: c.call(name, {"image": path.name})
                       for name in ("sections", "entry", "imports", "exports", "diagnostics")}
            save(f"{mode}/surface.json", surface)
            save(f"{mode}/strings.json", c.pages("strings", path.name))
            print("SURFACE", mode, "functions", len(found[mode]["items"]), flush=True)
        directory = ROOT / "stages"
        directory.mkdir(exist_ok=True)
        completed = set()
        stats = {mode: collections.Counter() for mode in SAMPLES}
        sizes = {mode: [] for mode in SAMPLES}
        errors = []

        def record(row):
            completed.add((row["mode"], row["addr"]))
            for stage, result in row["results"].items():
                stats[row["mode"]][stage + ":request_error"] += failed(result)
                if failed(result):
                    errors.append({"mode": row["mode"], "addr": row["addr"], "stage": stage, "result": result})
                data = result.get("data") or {}
                if "done" in data:
                    stats[row["mode"]][stage + (":done" if data["done"] else ":partial")] += 1
                for diagnostic in data.get("diagnostics", []):
                    stats[row["mode"]][stage + ":diag:" + diagnostic["kind"]] += 1
                if "text" in data and data["text"] != result.get("text"):
                    stats[row["mode"]][stage + ":text_channel_mismatch"] += 1
            cdata = row["results"]["decompile"].get("data") or {}
            sizes[row["mode"]].append({"addr": row["addr"], "name": row["name"],
                                       "bytes": len(cdata.get("text", "").encode("utf-8")), "done": cdata.get("done")})

        for path in sorted(directory.glob("chunk-*.jsonl.gz")):
            with gzip.open(path, "rt", encoding="utf-8") as stream:
                for line in stream:
                    record(json.loads(line))
        todo = [(mode, function) for mode in SAMPLES for function in found[mode]["items"]
                if (mode, function["addr"]) not in completed]
        chunk = []
        index = len(list(directory.glob("chunk-*.jsonl.gz")))

        def flush():
            global chunk, index
            if not chunk:
                return
            with gzip.open(directory / f"chunk-{index:05}.jsonl.gz", "wt", encoding="utf-8") as stream:
                for row in chunk:
                    stream.write(json.dumps(row, ensure_ascii=False) + "\n")
            chunk = []
            index += 1

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            for row in pool.map(capture, todo, buffersize=4):
                record(row)
                chunk.append(row)
                if len(chunk) == 40:
                    flush()
                    progress = {"scopes": len(completed), "total": sum(len(x["items"]) for x in found.values()),
                                "elapsed_s": time.monotonic() - started, "metrics": stats, "errors": len(errors)}
                    save("capture-progress.json", progress)
                    print("STAGES", len(completed), "/", progress["total"], "errors", len(errors),
                          "elapsed", round(progress["elapsed_s"], 1), flush=True)
        flush()
        save("capture-summary.json", {"scopes": len(completed), "metrics": stats, "errors": errors,
             "largest": {mode: sorted(values, key=lambda x: x["bytes"], reverse=True)[:25] for mode, values in sizes.items()},
             "elapsed_s": time.monotonic() - started, "stage_names": STAGES})
        save("server-after-stages.json", c.call("server_info"))
        print("STAGES COMPLETE", len(completed), "errors", len(errors), flush=True)
    finally:
        close_clients()
