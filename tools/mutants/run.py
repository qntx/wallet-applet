#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 QuantX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Apply repository hand mutants in temporary copies and run their killing tests."""
import argparse
import csv
import os
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

REMOVE = "<REMOVE>"


def decode(text: str) -> str:
    return text.replace("\\n", "\n").replace("\\t", "\t")


def rows(path: Path):
    with path.open(newline="") as f:
        for row in csv.DictReader(f, delimiter="\t"):
            if row["id"].startswith("#"):
                continue
            yield row


def copy_repo(root: Path, dst: Path):
    # build outputs and VCS metadata are not inputs to a mutant; everything else, including
    # uncommitted source and the sdks submodule checkout, is copied exactly.
    shutil.copytree(
        root,
        dst,
        ignore=shutil.ignore_patterns(
            ".git", ".gradle", "build", "*/build", ".idea", "*.iml", "out", "sdks"
        ),
    )


def gradle_cmd(mode: str, killers: str, filter_script):
    if mode == "full":
        return ["./gradlew", ":tests:test", ":tests:testReadKey", ":tests:faultGates", "--fail-fast"]
    # faultGates is filtered to the same killer classes in fast mode. Several checks are only
    # visible under its numbered-site weave; omitting the task made those mutants survivable even
    # though their focused woven tests failed correctly.
    cmd = ["./gradlew", ":tests:test", ":tests:testReadKey", ":tests:faultGates"]
    if filter_script is not None:
        cmd += ["-I", str(filter_script)]
    return cmd


def run_one(root: Path, row, mode: str, outdir: Path, keep: bool):
    mid = row["id"]
    started = time.time()
    tmpbase = Path(tempfile.mkdtemp(prefix=f"qntx-mut-{mid}-"))
    tmp = tmpbase / "repo"
    status = "error"
    detail = ""
    try:
        copy_repo(root, tmp)
        rel = row["file"]
        source = tmp / rel
        original = decode(row["original"])
        os.symlink(root / "sdks", tmp / "sdks")
        replacement = "" if row["replacement"] == REMOVE else decode(row["replacement"])
        text = source.read_text()
        occurrence = int(row.get("occurrence") or "1")
        positions = []
        at = 0
        while True:
            at = text.find(original, at)
            if at < 0:
                break
            positions.append(at)
            at += max(1, len(original))
        if len(positions) < occurrence:
            status = "unmatched"
            detail = f"original occurs {len(positions)} times, wanted occurrence {occurrence}"
        else:
            pos = positions[occurrence - 1]
            mutated = text[:pos] + replacement + text[pos + len(original) :]
            if mutated.count(replacement) < 1 and replacement:
                raise AssertionError("internal replacement failure")
            source.write_text(mutated)
            log = outdir / f"{mid}.log"
            env = os.environ.copy()
            env.setdefault("JAVA_HOME", os.path.expanduser("~/.jdks/temurin-25/Contents/Home"))
            filter_script = None
            killers = [x.strip() for x in row.get("killing test classes", "").split(",") if x.strip()]
            if mode == "fast" and killers:
                includes = "\n".join(
                    f'    includeTestsMatching("{k}")' for k in killers
                )
                with (tmp / "tests/build.gradle.kts").open("a") as bf:
                    bf.write(
                        "\n// mutant-runner test selection; appended only in the temporary copy\n"
                        "// faultGates has built-in includes; clear them before the killer filter.\n"
                        "tasks.withType<Test>().configureEach {\n"
                        "    if (name == \"faultGates\") { filter.setIncludePatterns() }\n"
                        "    filter {\n"
                        "        isFailOnNoMatchingTests = false\n"
                        + includes
                        + "\n    }\n}\n"
                    )
            if mode == "full":
                with (tmp / "tests/build.gradle.kts").open("a") as bf:
                    bf.write(
                        "\n// one failing test already kills the mutant; appended only in the temporary copy\n"
                        "tasks.withType<Test>().configureEach { failFast = true }\n"
                    )
            cmd = gradle_cmd(mode, row.get("killing test classes", ""), filter_script)
            # a repository that answers "not found" or fails transiently is infrastructure, not a
            # mutant outcome (review5 R5-07): retry with refreshed dependencies, then report it
            # as an error so the shard fails closed without calling it a compile error
            for attempt in range(3):
                start = log.stat().st_size if attempt else 0
                run_cmd = cmd + (["--refresh-dependencies"] if attempt else [])
                with log.open("a" if attempt else "w") as lf:
                    lf.write("$ " + " ".join(run_cmd) + "\n")
                    lf.flush()
                    proc = subprocess.run(
                        run_cmd,
                        cwd=tmp,
                        stdout=lf,
                        stderr=subprocess.STDOUT,
                        env=env,
                        timeout=1800,
                    )
                body = log.read_text(errors="replace")[start:]
                infra = proc.returncode != 0 and (
                    "Could not resolve all files for configuration" in body
                    or "Could not resolve all artifacts for configuration" in body
                    or "Could not resolve all dependencies for configuration" in body
                )
                if not infra:
                    break
                time.sleep(30 * (attempt + 1))
            compile_bad = "Compilation failed" in body or "compileJava FAILED" in body or "error:" in body.split("FAILURE:")[-1]
            if infra:
                status = "error"
                detail = "dependency resolution failed after retries (infrastructure)"
            elif proc.returncode == 0:
                status = "survived"
                detail = "tests passed"
            elif "No tests found for given includes" in body:
                status = "error"
                detail = "killer filter matched no tests"
            elif "Script compilation error" in body or "What went wrong:\nCould not compile build file" in body:
                status = "error"
                detail = "mutant-runner test filter did not compile"
            elif compile_bad:
                status = "compile-error"
                detail = "mutant did not compile"
            else:
                status = "killed"
                detail = "tests failed"
    except subprocess.TimeoutExpired:
        status = "timeout"
        detail = "mutant run exceeded 1800 s"
    except Exception as e:
        status = "error"
        detail = repr(e)
    finally:
        if not keep:
            shutil.rmtree(tmpbase, ignore_errors=True)
    return {
        "id": mid,
        "status": status,
        "seconds": f"{time.time() - started:.1f}",
        "detail": detail,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("tsv", type=Path)
    ap.add_argument("--mode", choices=["fast", "full"], default="fast")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--jobs", type=int, default=1)
    ap.add_argument("--ids", default="")
    ap.add_argument("--shard", default="1/1")
    ap.add_argument("--keep", action="store_true")
    args = ap.parse_args()
    root = Path(__file__).resolve().parents[2]
    args.out.mkdir(parents=True, exist_ok=True)
    shard_s, shard_n = [int(x) for x in args.shard.split("/")]
    selected = []
    wanted = {x.strip() for x in args.ids.split(",") if x.strip()}
    for row in rows(args.tsv):
        if wanted and row["id"] not in wanted:
            continue
        if row.get("killing test classes", "").strip().upper() == "RETIRED":
            if not wanted:
                continue
        selected.append(row)
    selected = [r for i, r in enumerate(selected) if i % shard_n == shard_s - 1]
    if not selected:
        print("no mutants selected", file=sys.stderr)
        return 2
    results = []
    with ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
        futures = [pool.submit(run_one, root, row, args.mode, args.out, args.keep) for row in selected]
        for fut in as_completed(futures):
            res = fut.result()
            results.append(res)
            print(f"{res['id']}\t{res['status']}\t{res['seconds']}s\t{res['detail']}", flush=True)
    results.sort(key=lambda r: r["id"])
    summary = args.out / "summary.tsv"
    with summary.open("w") as f:
        f.write("id\tstatus\tseconds\tdetail\n")
        for r in results:
            f.write(f"{r['id']}\t{r['status']}\t{r['seconds']}\t{r['detail']}\n")
    bad = [r for r in results if r["status"] != "killed"]
    print(f"mutants: {len(results) - len(bad)}/{len(results)} killed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
