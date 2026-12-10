#!/usr/bin/env python3
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import xml.etree.ElementTree as ET

SOURCE = Path("tests/Pinhole.Tests/BlobRecoveryDeadlineTests.cs")
BLOB = "ad6244db9119f005e0d1dee49a87c4361721ebc9"
METHOD = "DirectionalTailBlackoutWithSpentAllowance_StillFinishes"
FILTER = f"FullyQualifiedName=Pinhole.Tests.BlobRecoveryDeadlineTests.{METHOD}"
TIMEOUT_MARKER = "await tailCut.Task.WaitAsync(TimeSpan.FromSeconds(25));"
NOTE = re.compile(r"tail-observation (?P<fields>(?:[a-zA-Z0-9]+=[A-Za-z0-9_-]+ ?)+)")


def once(text, before, after):
    if text.count(before) != 1:
        raise ValueError(f"expected one anchor: {before!r}")
    return text.replace(before, after, 1)


def blob_id(data):
    return hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()


def prepare(original):
    text = original.decode("utf-8")
    method_start = text.index(f"    public async Task {METHOD}()")
    method_end = text.index("\n    [Fact]", method_start)
    method = text[method_start:method_end]
    method = once(method, "            int stage = 0;", """            int stage = 0;
            long lastVerified = -1;
            long stage2Tick = 0;
            long beforeSignalTick = 0;
            long afterSignalTick = 0;""")
    method = once(method, "            var progress = new InlineProgress(p =>\n            {",
                  "            var progress = new InlineProgress(p =>\n            {\n                Volatile.Write(ref lastVerified, p.VerifiedBytes);")
    method = once(method, """                    providerToClient.Enable();
                    tailCut.TrySetResult();""", """                    Volatile.Write(ref stage2Tick, Stopwatch.GetTimestamp());
                    providerToClient.Enable();
                    Volatile.Write(ref beforeSignalTick, Stopwatch.GetTimestamp());
                    bool signaled = tailCut.TrySetResult();
                    if (signaled) Volatile.Write(ref afterSignalTick, Stopwatch.GetTimestamp());""")
    method = once(method, f"            {TIMEOUT_MARKER}", """            long waitStartTick = Stopwatch.GetTimestamp();
            void ObserveTail(string outcome)
            {
                bool tailCompleted = tailCut.Task.IsCompleted;
                long sampleTick = Stopwatch.GetTimestamp();
                output.WriteLine($"tail-observation outcome={outcome} stage={Volatile.Read(ref stage)}"
                    + $" lastVerified={Volatile.Read(ref lastVerified)} total={total} tailCompleted={tailCompleted}"
                    + $" waitStartTick={waitStartTick} stage2Tick={Volatile.Read(ref stage2Tick)}"
                    + $" beforeSignalTick={Volatile.Read(ref beforeSignalTick)} afterSignalTick={Volatile.Read(ref afterSignalTick)}"
                    + $" sampleTick={sampleTick} frequency={Stopwatch.Frequency} downloadStatus={download.Status}");
            }
            try
            {
                await tailCut.Task.WaitAsync(TimeSpan.FromSeconds(25));
            }
            catch (TimeoutException)
            {
                ObserveTail("timeout");
                throw;
            }
            ObserveTail("signaled");""")
    instrumented = text[:method_start] + method + text[method_end:]
    planted = once(instrumented, "                    bool signaled = tailCut.TrySetResult();", "                    bool signaled = false;")
    wait_line = next(i for i, line in enumerate(instrumented.splitlines(), 1) if TIMEOUT_MARKER in line)
    return instrumented.encode(), planted.encode(), wait_line


def run_phase(source_root, artifacts, phase):
    directory = artifacts / phase
    directory.mkdir()
    log_path = directory / "dotnet.log"
    command = [
        "dotnet", "test", "tests/Pinhole.Tests", "-f", "net10.0", "-c", "Release",
        "--no-restore", "-m:1", "-nodeReuse:false", "-p:UseSharedCompilation=false",
        "--filter", FILTER, "--logger", "trx;LogFileName=result.trx",
        "--logger", "console;verbosity=detailed", "--results-directory", str(directory),
        "--blame-hang", "--blame-hang-timeout", "2m", "--blame-hang-dump-type", "none",
    ]
    print(f"=== {phase} ===", flush=True)
    with log_path.open("w") as log:
        process = subprocess.Popen(command, cwd=source_root, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        assert process.stdout is not None
        for line in process.stdout:
            print(line, end="", flush=True)
            log.write(line)
        code = process.wait()
    document = ET.parse(directory / "result.trx")
    results = document.findall(".//{*}UnitTestResult")
    if len(results) != 1 or not results[0].get("testName", "").endswith(METHOD):
        raise ValueError(f"{phase}: expected one result for {METHOD}")
    result = results[0]
    observed = [m.group("fields") for m in NOTE.finditer(result.findtext(".//{*}StdOut", ""))]
    fields = None
    if observed:
        if len(observed) != 1:
            raise ValueError(f"{phase}: expected one tail observation")
        fields = dict(item.split("=", 1) for item in observed[0].split())
    return {
        "exit": code, "outcome": result.get("outcome"),
        "error": result.findtext(".//{*}ErrorInfo/{*}Message", ""),
        "stack": result.findtext(".//{*}ErrorInfo/{*}StackTrace", ""),
        "tail": fields,
    }


def check(receipt, wait_line, exact_runtime):
    errors = []
    for phase, result in receipt.items():
        if "error_reading_result" in result:
            errors.append(f"{phase}: {result['error_reading_result']}")
            continue
        code, outcome, t = result["exit"], result["outcome"], result["tail"]
        if phase == "plant":
            if not (code == 1 and outcome == "Failed" and "System.TimeoutException" in result["error"]
                    and re.search(rf"BlobRecoveryDeadlineTests\.cs:line {wait_line}\b", result["stack"])
                    and t and t["outcome"] == "timeout" and t["stage"] == "2"
                    and int(t["lastVerified"]) >= int(t["total"]) * 3 // 4
                    and t["tailCompleted"] == "False" and t["afterSignalTick"] == "0"
                    and 0 < int(t["stage2Tick"]) <= int(t["beforeSignalTick"]) <= int(t["sampleTick"])):
                errors.append("plant: did not fail the exact wait with a reached, unsignaled tail")
        elif code != 0 or outcome != "Passed":
            errors.append(f"{phase}: natural failure (not a successful control)")
        elif phase == "trace" and not (t and t["outcome"] == "signaled" and t["tailCompleted"] == "True" and t["stage"] == "2"):
            errors.append("trace: clean run did not yield a completed stage-2 observation")
        if exact_runtime and not result.get("runtime_exact", False):
            errors.append(f"{phase}: expected .NET {exact_runtime} in actual testhost")
    return errors


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--runtime")
    args = parser.parse_args()
    source = args.source.resolve()
    artifacts = args.artifacts.resolve()
    artifacts.mkdir(parents=True, exist_ok=True)
    path = source / SOURCE
    original = path.read_bytes()
    if blob_id(original) != BLOB:
        raise ValueError("unrecognized original recovery fixture")
    instrumented, planted, wait_line = prepare(original)
    receipt = {}
    try:
        for phase, content in (("original", original), ("trace", instrumented), ("plant", planted), ("restored", original)):
            path.write_bytes(content)
            try:
                result = run_phase(source, artifacts, phase)
                if args.runtime:
                    log = (artifacts / phase / "dotnet.log").read_text()
                    result["runtime_exact"] = f".NET {args.runtime})" in log
                receipt[phase] = result
            except (ValueError, OSError, ET.ParseError) as e:
                receipt[phase] = {"error_reading_result": str(e)}
    finally:
        path.write_bytes(original)
    errors = check(receipt, wait_line, args.runtime)
    if blob_id(path.read_bytes()) != BLOB:
        errors.append("fixture did not restore byte-exactly")
    (artifacts / "receipt.json").write_text(json.dumps({
        "original_blob": BLOB, "restored_blob": blob_id(path.read_bytes()), "wait_line": wait_line,
        "platform": os.uname().sysname, "architecture": os.uname().machine,
        "image": os.environ.get("ImageVersion"), "phases": receipt, "errors": errors,
    }, indent=2) + "\n")
    for e in errors:
        print(e, file=sys.stderr)
    return bool(errors)


if __name__ == "__main__":
    sys.exit(main())
