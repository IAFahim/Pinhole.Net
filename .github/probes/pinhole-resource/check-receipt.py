import sys
from collections import Counter
from pathlib import Path

lines = Path(sys.argv[1]).read_text().splitlines()
assert len(lines) == 22, f"expected 11 pairs, found {len(lines)} lines"
cases = Counter()
roots = set()
for line, code in zip(lines[::2], lines[1::2], strict=True):
    row = dict(field.split("=", 1) for field in line.split())
    mode = row["mode"]
    scalar = row["forceScalar"] == "True"
    cases[mode, scalar] += 1
    roots.add(row["root"])
    assert row["rootMatches"] == row["shapeMatches"] == row["unfinalizedBeforeRoot"] == "True", row
    assert (row["total"], row["chunks"], row["stack"], row["stackChunks"], row["pending"]) == (
        "33554432", "32768", "512", "64", "1024"), row
    assert row["threshold"] == "524288", row
    expected = ("32767", "32768") if mode == "plant" else ("0", "0")
    assert (row["outboardCount"], row["capacity"]) == expected, row
    assert code == ("exit=3" if mode == "plant" else "exit=0"), (row, code)
assert cases == Counter({
    ("cold", False): 3, ("warm", False): 3, ("plant", False): 2,
    ("cold", True): 1, ("warm", True): 1, ("plant", True): 1,
}), cases
assert len(roots) == 1
print("11 fresh processes: 8 clean accepted; 3 planted controls rejected by both gates; all roots agree.")