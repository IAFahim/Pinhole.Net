from pathlib import Path
from datetime import datetime
import json, os, re, sys, xml.etree.ElementTree as ET
d, ecode = Path(sys.argv[1]), int(sys.argv[2])
files = list(d.glob("**/*.trx"))
assert len(files) == 1, "expected one full resource TRX"
root = ET.parse(files[0]).getroot()
tests = list(root.findall(".//{*}UnitTestResult"))
target, = [t for t in tests if t.attrib["testName"].endswith(".DownloadHasherDoesNotRetainAnOutboardForEveryChunk")]
m = re.search(r"hash-window runtime=(8\.0\.34) arch=(Arm64) input=(33554432) threadBytes=(\d+) processHeap=(-?\d+) outboard=(\d+) capacity=(\d+)", " ".join(target.itertext()))
assert m, "missing exact testhost/arch/input receipt"
assert len(tests) == 10, "resource discovery changed"
keys = ["runtime","arch","input","threadBytes","processHeap","outboard","capacity"]
receipt = dict(zip(keys,m.groups()))
receipt.update(test_outcome=target.attrib["outcome"], cases=len(tests), failed=sum(t.attrib.get("outcome")=="Failed" for t in tests), skipped=sum(t.attrib.get("outcome")=="NotExecuted" for t in tests), exit=ecode, image=os.environ.get("ImageVersion","unreported"))
receipt.update(started_before=None, previous_start_cancel_resume=None)
executed = [t for t in tests if t.attrib.get("outcome") in {"Passed","Failed"}]
try:
    stamps = {t: datetime.fromisoformat(t.attrib["startTime"].replace("Z","+00:00")) for t in executed}
    if all(t.tzinfo is not None for t in stamps.values()):
        older = [t for t, stamp in stamps.items() if stamp < stamps[target]]
        receipt["started_before"] = len(older)
        if older and sum(stamp == stamps[target] for stamp in stamps.values()) == 1:
            last = max(stamps[t] for t in older)
            recent = [t for t in older if stamps[t] == last]
            if len(recent) == 1:
                receipt["previous_start_cancel_resume"] = recent[0].attrib["testName"].endswith(".RepeatedCancelResume_ReturnsEveryReservation")
except (KeyError, ValueError):
    pass
print(json.dumps(receipt, sort_keys=True))
Path(os.environ["RUNNER_TEMP"],"hash-receipt.json").write_text(json.dumps(receipt, sort_keys=True)+"\n")
assert ecode == 0 and target.attrib["outcome"] == "Passed" and receipt["failed"] == 0 and receipt["skipped"] == 2 and sum(t.attrib.get("outcome")=="Passed" for t in tests) == 8
