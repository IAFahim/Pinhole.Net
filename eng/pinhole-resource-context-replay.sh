#!/usr/bin/env bash
set -euo pipefail
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
export PINHOLE_CONTEXT_MEMORY=group
unset DOTNET_ROLL_FORWARD_ON_NO_CANDIDATE_FX DOTNET_ROLL_FORWARD || true
receipt="$1"
mkdir -p "$receipt"
expected=664cddaf42d9b05e347a4ade4fd4ccb1440a5c74
fixture=tests/Pinhole.Tests/BoundedResourceTests.cs
project=tests/Pinhole.Tests/Pinhole.Tests.csproj
group='FullyQualifiedName~BoundedResourceTests'
direct='FullyQualifiedName~PinholeContextMemoryProof'
test "$(git rev-parse HEAD)" = "$expected"
git diff --quiet HEAD --
test -z "$(git status --porcelain --untracked-files=no)"
original=$(git rev-parse HEAD:"$fixture")
[[ "$(uname -m)" = arm64 && "$(uname -s)" = Darwin ]]
sdk=$(dotnet --version)
[[ "$sdk" = 10.0.405 ]]
runtime=$(dotnet --list-runtimes | awk '$1=="Microsoft.NETCore.App" && $2=="8.0.34" {print $2; exit}')
[[ "$runtime" = 8.0.34 ]]
info=$(dotnet --info)
commit=$(printf '%s\n' "$info" | awk '/^[[:space:]]+Commit:/ {print $2; exit}')
sdkbase=$(printf '%s\n' "$info" | sed -nE 's/^[[:space:]]+Base Path:[[:space:]]+//p')
hash=$(shasum -a 256 "$sdkbase/dotnet.dll" | awk '{print $1}')
python3 - "$receipt/receipt.jsonl" "$expected" "$original" "$sdk" "$commit" "$hash" "$runtime" <<'IDENTITY'
import json, os, platform, re, sys
dest, head, fixture, sdk, commit, sha, runtime = sys.argv[1:]
def label(key):
    v = os.environ.get(key, "")
    return v if re.fullmatch(r"[A-Za-z0-9._-]{1,80}", v) else "not-reported"
assert re.fullmatch("[a-f0-9]{64}", sha)
assert re.fullmatch("[a-f0-9]{7,40}", commit)
data=dict(kind="identity", head=head, fixture=fixture, sdk=sdk, sdk_commit=commit,
          sdk_cli_sha256=sha, runtime=runtime, runner_label="macos-latest",
          os=platform.system(), arch=platform.machine(), runner_os=label("RUNNER_OS"),
          runner_arch=label("RUNNER_ARCH"), image_os=label("ImageOS"), image_version=label("ImageVersion"))
with open(dest,"w") as f:
    f.write(json.dumps(data, sort_keys=True)+"\n")
print("SDK",sdk,"commit",commit,"runtime",runtime,"runner",data["runner_label"],data["image_os"],data["image_version"])
IDENTITY
stage() {
  local key="$1"
  shift
  local ec=0
  "$@" > "$receipt/$key.log" 2>&1 || ec=$?
  printf '{"kind":"stage","name":"%s","exit":%d}\n' "$key" "$ec" >> "$receipt/receipt.jsonl"
  if [[ "$ec" -ne 0 ]]; then printf '%s failed (exit %d)\n' "$key" "$ec"; fi
  return "$ec"
}

run_case() {
  local label="$1" mode="$2" filter="$3"
  shift 3
  local ec=0
  PINHOLE_CONTEXT_MEMORY="$mode" dotnet test "$project" -c Release -f net8.0 \
    --filter "$filter" --logger "console;verbosity=detailed" \
    --results-directory "$receipt/$label-results" --logger "trx;LogFileName=$label.trx" \
    --blame-hang --blame-hang-timeout 2m --blame-hang-dump-type mini \
    "$@" > "$receipt/$label.log" 2>&1 || ec=$?
  printf '%s\n' "$ec" > "$receipt/$label.exit"
  printf '%s exit=%s\n' "$label" "$ec"
}
stage restore dotnet restore "$project"
stage build-stock dotnet build "$project" -c Release -f net8.0 --no-restore
for i in 1 2; do run_case "stock-$i" group "$group" --no-build --no-restore; done

save_fixture() { git show "HEAD:$fixture" > "$receipt/original.cs"; }
save_fixture
trap 'cp "$receipt/original.cs" "$fixture"' EXIT
python3 - "$fixture" <<'PY'
from pathlib import Path
import sys

p = Path(sys.argv[1])
s = p.read_bytes()
nl = b"\r\n" if b"\r\n" in s else b"\n"

def add_once(old, new):
    global s
    a = old.encode().replace(b"\n", nl)
    b = new.encode().replace(b"\n", nl)
    assert s.count(a) == 1, old
    s = s.replace(a, b, 1)

add_once(
    """    private static readonly TimeSpan Budget = TimeSpan.FromSeconds(120);""",
    """    private static readonly TimeSpan Budget = TimeSpan.FromSeconds(120);
    private static int _completedCancelResume;
    internal static readonly string ContextMode = Environment.GetEnvironmentVariable("PINHOLE_CONTEXT_MEMORY") ?? "group";"""
)
add_once(
    """        var tree = new Blake3.Tree(retainOutboard: false);""",
    """        int previous = Volatile.Read(ref _completedCancelResume);
        var tree = new Blake3.Tree(retainOutboard: ContextMode == "plant");"""
)
add_once(
    """        long growth = GC.GetTotalMemory(false) - before;
        Assert.True(growth <= 512 * 1024, $"streaming root retained {growth / 1024} KiB for 32 MiB of data");""",
    """        long after = GC.GetTotalMemory(false);
        long growth = after - before;
        var field = typeof(Blake3.Tree).GetField("_chunkCvs", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
        var cvs = (List<byte[]>)(field?.GetValue(tree) ?? throw new InvalidOperationException("outboard store not found"));
        output.WriteLine($"ContextProof memory mode={ContextMode} previous={previous} runtime={Environment.Version} before={before} after={after} growth={growth} count={cvs.Count} capacity={cvs.Capacity} bytes={tree.TotalBytes} chunks={tree.ChunkCount}");
        Assert.True(growth <= 512 * 1024, $"streaming root retained {growth / 1024} KiB for 32 MiB of data");"""
)
add_once(
    """            Assert.Equal(data, await File.ReadAllBytesAsync(done.Path));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }""",
    """            Assert.Equal(data, await File.ReadAllBytesAsync(done.Path));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
        int completed = Interlocked.Increment(ref _completedCancelResume);
        output.WriteLine($"ContextProof cancel-resume completed={completed}");
    }"""
)
s += nl + b"""
[Collection(nameof(ProcessResourceCollection))]
public sealed class PinholeContextMemoryProof(ITestOutputHelper output)
{
    [Fact]
    public async Task MeasureInControlledOrder()
    {
        var tests = new BoundedResourceTests(output);
        if (BoundedResourceTests.ContextMode is "after" or "plant")
        {
            await tests.RepeatedCancelResume_ReturnsEveryReservation();
        }
        tests.DownloadHasherDoesNotRetainAnOutboardForEveryChunk();
    }
}
""".replace(b"\n", nl)
p.write_bytes(s)
PY
git diff --check
git diff -- "$fixture" > "$receipt/instrumentation.diff"
stage build-instrumented dotnet build "$project" -c Release -f net8.0 --no-restore
for mode in group only after after only plant after group; do
  filter="$direct"; [[ "$mode" != group ]] || filter="$group"
  counter=1; while [[ -e "$receipt/$mode-$counter.exit" ]]; do counter=$((counter+1)); done
  run_case "$mode-$counter" "$mode" "$filter" --no-build --no-restore
done

python3 - "$receipt" <<'PY'
from pathlib import Path
import json, os, re, sys

d = Path(sys.argv[1])
record = d / "receipt.jsonl"
summary = ["### Pinhole resource witness (not required CI)", "", "| Case | Prior cancel/resume | Managed delta | Outboard count/capacity | Exit |", "| --- | ---: | ---: | ---: | ---: |"]
def emit(kind, **values):
    with record.open("a") as f:
        f.write(json.dumps(dict(kind=kind, **values), sort_keys=True) + "\n")
fields = re.compile(r"ContextProof memory mode=(\w+) previous=(\d+) runtime=([\d.]+) before=(\d+) after=(\d+) growth=(-?\d+) count=(\d+) capacity=(\d+) bytes=(\d+) chunks=(\d+)")
hard_error = False
ordinary_red = []
for label in ("stock-1", "stock-2", "group-1", "group-2", "only-1", "only-2", "after-1", "after-2", "after-3", "plant-1"):
    text = (d / f"{label}.log").read_text(errors="replace")
    status = int((d / f"{label}.exit").read_text())
    values = list(dict.fromkeys(fields.findall(text)))
    suite = label.startswith(("stock-", "group-"))
    total = re.search(r"(?m)^\s*Total tests:\s*(\d+)\s*$", text)
    case = "BoundedResourceTests.DownloadHasherDoesNotRetainAnOutboardForEveryChunk" if suite else "PinholeContextMemoryProof.MeasureInControlledOrder"
    exact = re.escape("Pinhole.Tests." + case)
    selected = re.findall(rf"(?m)^[ \t]*(Passed|Failed) {exact} \[[^\]\r\n]+\][ \t]*$", text)
    if ".NET 8.0.34)" not in text or not total or int(total[1]) != (10 if suite else 1) or len(selected) != 1:
        print(f"INVALID {label}: missing expected runtime, test name, or test count")
        emit("invalid", case=label, reason="identity-or-selection", exit=status)
        hard_error = True
        continue
    if label.startswith("stock"):
        emit("case", case=label, tests=int(total[1]), named_outcome=selected[0], exit=status)
        summary.append(f"| {label} | — | — | — | {status} |")
        if status:
            ordinary_red.append(label)
        continue
    if len(values) != 1:
        print(f"INVALID {label}: expected exactly one measured window; saw {len(values)}")
        emit("invalid", case=label, reason="measurement-cardinality", observed=len(values), exit=status)
        hard_error = True
        continue
    mode, previous, runtime, before, after, growth, count, capacity, n, chunks = values[0]
    previous, before, after, growth, count, capacity, n, chunks = map(int, (previous, before, after, growth, count, capacity, n, chunks))
    calc_ok = runtime == "8.0.34" and n == 32 * 1024 * 1024 and chunks == 32768 and after-before == growth
    expected_previous = {"only": 0, "after": 1, "plant": 1}.get(mode)
    context_ok = mode == label.rsplit("-", 1)[0] and (expected_previous is None or previous == expected_previous)
    if not calc_ok or not context_ok:
        print(f"INVALID {label}: identity, order, size, or arithmetic mismatch")
        emit("invalid", case=label, reason="calculation-or-order")
        hard_error = True
    if mode == "plant":
        plant_assert = f"streaming root retained {growth // 1024} KiB for 32 MiB of data"
        asserted = re.findall(rf"(?m)^[ \t]*{re.escape(plant_assert)}[ \t]*$", text)
        if not (status == 1 and selected == ["Failed"] and count == 32767 and capacity >= count and growth > 512 * 1024 and len(asserted) == 1):
            print("INVALID plant: failed to trip both owned-storage and original process-heap gates")
            emit("invalid", case=label, reason="retention-control")
            hard_error = True
    else:
        if count != 0 or capacity != 0:
            print(f"OWNED STORAGE {label}: nonzero retention independently of heap")
            emit("invalid", case=label, reason="owned-retention")
            hard_error = True
        if growth > 512 * 1024 or status:
            ordinary_red.append(label)
    emit("case", case=label, tests=int(total[1]), prior_cancel_resume=previous, before=before, after=after,
         growth=growth, outboard_count=count, outboard_capacity=capacity, hashed_bytes=n, chunks=chunks,
         named_outcome=selected[0], exit=status)
    summary.append(f"| {label} | {previous} | {growth:+d} B | {count}/{capacity} | {status} |")
    print(f"{label}: context={previous} process={growth:+d} bytes owned={count}/{capacity} exit={status}")

if ordinary_red:
    print("Genuine runs remain red:", ", ".join(ordinary_red))
outcome = 2 if hard_error else int(bool(ordinary_red))
emit("summary", outcome=outcome, ordinary_red=ordinary_red, heap_limit_bytes=512*1024,
     replaces_required_ci=False)
summary += ["", f"Outcome: {'invalid proof' if hard_error else 'genuine red retained' if ordinary_red else 'paired controls completed; original red not reproduced'}."]
if os.environ.get("GITHUB_STEP_SUMMARY"):
    with open(os.environ["GITHUB_STEP_SUMMARY"],"a") as f:
        f.write("\n".join(summary)+"\n")
sys.exit(outcome)
PY
