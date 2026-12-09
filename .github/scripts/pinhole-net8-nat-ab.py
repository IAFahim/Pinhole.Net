import datetime as dt
import hashlib
import json
import os
import platform
import re
import signal
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

SDK, RUNTIME = "10.0.405", "8.0.34"
ARMS = {
    "baseline": "c4b1cc5d684eebe9a473960aed34554b5d23a25c",
    "merged": "73e50fb48c8f09f1fbb98d412a7bd8cf78fe9fd0",
}
CLASS = "Pinhole.Tests.NatDetectorTests"
METHOD = "Detect_EveryServerSeesSameMapping_Cone"
TEST = f"{CLASS}.{METHOD}"
PROJECT = "tests/Pinhole.Tests/Pinhole.Tests.csproj"
BLOBS = {
    "tests/Pinhole.Tests/NatAndStatsTests.cs": "0c96b816423763840935521636403031d9ed0d8b",
    "tests/Pinhole.Tests/StunTests.cs": "0e70ca0584d41dbcacd3e60d2dcb53d441df511d",
    "src/Pinhole/NatDetector.cs": "2bbbecc230eb50ec54ea4452b07170a12ec21a70",
    "src/Pinhole/PeerSocket.cs": "983bb60c8e90e2aeceb2fd51cff8ecb3eac6bec1",
}
RUNTIME_LINE = re.compile(r"^.*xUnit.net VSTest Adapter[^\n]*\(64-bit \.NET (8\.0\.\d+)\)", re.M)


def utc():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds")


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args], text=True).strip()


def load_test(trx):
    root = ET.parse(trx).getroot()
    defs = root.findall("./{*}TestDefinitions/{*}UnitTest")
    hits = [
        d.attrib["id"] for d in defs
        if (method := d.find("./{*}TestMethod")) is not None
        and method.get("className") == CLASS and method.get("name") == METHOD
    ]
    results = root.findall("./{*}Results/{*}UnitTestResult")
    require(len(hits) == len(results) == 1 and results[0].get("testId") == hits[0],
            "Expected exactly the one unchanged cone assertion in the TRX.")
    result = results[0]
    message = result.findtext("./{*}Output/{*}ErrorInfo/{*}Message")
    return {
        "outcome": result.get("outcome"), "duration": result.get("duration"),
        "testStarted": result.get("startTime"), "testEnded": result.get("endTime"),
        "assertion": message,
    }


def main():
    left, right, destination = map(lambda name: Path(name).resolve(), sys.argv[1:])
    destination.mkdir(parents=True, exist_ok=True)
    roots = dict(zip(ARMS, (left, right), strict=True))
    receipt = {
        "status": "incomplete", "phase": "preflight", "sdk": SDK, "runtime": RUNTIME,
        "test": TEST, "framework": "net8.0", "roundsPerArm": 4,
        "originalFailure": "https://github.com/IAFahim/Pinhole.Net/actions/runs/48272732874/job/148194487350",
        "scope": "Focused unchanged IPv4 fake-loopback xUnit test only; not the full-suite context.",
        "runner": {key: os.getenv(key) for key in (
            "RUNNER_NAME", "RUNNER_OS", "RUNNER_ARCH", "ImageOS", "ImageVersion",
            "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT",
        )},
        "sources": {}, "builds": [], "measurements": [], "started": utc(),
    }

    def save():
        temp = destination / "receipt.tmp"
        temp.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
        temp.replace(destination / "receipt.json")

    def run(command, cwd, logfile, timeout):
        with (destination / logfile).open("w", encoding="utf-8") as log:
            with subprocess.Popen(command, cwd=cwd, stdout=log, stderr=subprocess.STDOUT,
                                  start_new_session=True) as child:
                try:
                    return child.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(child.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    child.wait()
                    return None

    save()
    try:
        require(platform.system() == "Darwin" and platform.machine() == "arm64",
                "Expected the hosted macOS Arm64 test lane.")
        receipt["platform"] = platform.platform()
        receipt["harness"] = git(Path(__file__).resolve().parents[2], "rev-parse", "HEAD")
        for arm, root in roots.items():
            rev = git(root, "rev-parse", "HEAD")
            require(rev == ARMS[arm] and not git(root, "status", "--porcelain", "--untracked-files=all"),
                    f"Unexpected or dirty checkout for {arm}.")
            for path, blob in BLOBS.items():
                data = (root / path).read_bytes()
                actual = hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()
                require(actual == blob and git(root, "rev-parse", f"HEAD:{path}") == blob,
                        f"Unexpected {arm} source: {path}.")
            receipt["sources"][arm] = {"revision": rev, "tree": git(root, "rev-parse", "HEAD^{tree}")}
        with tempfile.TemporaryDirectory(prefix="pinhole-nat-ab-") as work:
            cwd = Path(work)
            (cwd / "global.json").write_text(json.dumps({"sdk": {"version": SDK, "rollForward": "disable"}}))
            require(subprocess.check_output(["dotnet", "--version"], cwd=cwd, text=True).strip() == SDK,
                    "Unexpected dotnet SDK.")
            require(run(["dotnet", "--info"], cwd, "dotnet-info.txt", 30) == 0, "dotnet --info failed.")
            settings = ["-f", "net8.0", "-c", "Release", f"-p:RuntimeFrameworkVersion={RUNTIME}",
                        "-p:RollForward=Disable"]
            receipt["phase"] = "build"
            for arm, root in roots.items():
                logfile = f"build-{arm}.log"
                build = {"arm": arm, "started": utc(), "log": logfile}
                receipt["builds"].append(build)
                save()
                build["exitCode"] = run(
                    ["dotnet", "build", str(root / PROJECT), *settings,
                     "--disable-build-servers", "-p:UseSharedCompilation=false"], cwd, logfile, 300,
                )
                build["ended"] = utc()
                save()
                require(build["exitCode"] == 0, f"{arm} build failed; see {logfile}.")
            receipt["phase"] = "focused-tests"
            for pair in range(1, 5):
                arms = tuple(ARMS) if pair % 2 else tuple(reversed(ARMS))
                for arm in arms:
                    prefix = f"round-{pair}-{arm}"
                    r = {"pair": pair, "arm": arm, "started": utc(), "phase": "test-running",
                         "log": f"{prefix}.log", "trx": f"{prefix}.trx"}
                    receipt["measurements"].append(r)
                    save()
                    r["exitCode"] = run(
                        ["dotnet", "test", str(roots[arm] / PROJECT), *settings, "--no-build", "--no-restore",
                         "--filter", f"FullyQualifiedName={TEST}", "--results-directory", str(destination),
                         "--logger", f"trx;LogFileName={r['trx']}", "--logger", "console;verbosity=detailed",
                         "--blame-hang", "--blame-hang-timeout", "30s", "--blame-hang-dump-type", "none"],
                        cwd, r["log"], 90,
                    )
                    r["ended"] = utc()
                    try:
                        observed = RUNTIME_LINE.findall((destination / r["log"]).read_text(errors="replace"))
                        require(observed == [RUNTIME], "Expected one matching .NET 8 testhost banner.")
                        r["runtime"] = observed[0]
                        r.update(load_test(destination / r["trx"]))
                        if r["outcome"] == "Passed" and r["exitCode"] == 0:
                            r["phase"] = "passed"
                        elif r["outcome"] == "Failed" and r["exitCode"] == 1:
                            r["phase"] = "test-failed"
                        else:
                            raise RuntimeError("Test exit and TRX outcome do not agree.")
                    except (RuntimeError, OSError, ET.ParseError, KeyError) as e:
                        r["phase"] = "timed-out" if r["exitCode"] is None else "invalid-evidence"
                        r["reason"] = str(e)
                    save()
                    print(f"{prefix}: {r['phase']}", flush=True)
            phases = [r["phase"] for r in receipt["measurements"]]
            require(len(phases) == 8 and all(p in ("passed", "test-failed") for p in phases),
                    "At least one focused run lacked a conclusive test result.")
            receipt["phase"] = "complete"
            receipt["status"] = "test-failure" if "test-failed" in phases else "all-focused-runs-passed"
            return int("test-failed" in phases)
    except (RuntimeError, OSError, subprocess.CalledProcessError) as e:
        receipt["error"] = str(e)
        print(str(e), file=sys.stderr)
        return 1
    finally:
        receipt["ended"] = utc()
        save()


if __name__ == "__main__":
    sys.exit(main())
