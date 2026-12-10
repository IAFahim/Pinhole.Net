from pathlib import Path
import json, os, subprocess, tempfile, xml.etree.ElementTree as E
for name,code,arch,measurement,target_outcome,bad_skips,want_before,want_prior,want_receipt,want_ok in [
 ("valid",0,"Arm64",True,"Passed",False,1,True,True,True),
 ("other-prior",0,"Arm64",True,"Passed",False,1,False,True,True),
 ("tied",0,"Arm64",True,"Passed",False,0,None,True,True),
 ("missing-time",0,"Arm64",True,"Passed",False,None,None,True,True),
 ("hash-failure",1,"Arm64",True,"Failed",False,1,True,True,False),
 ("other-failure",1,"Arm64",True,"Passed",False,1,True,True,False),
 ("architecture",0,"X64",True,"Passed",False,None,None,False,False),
 ("no-measurement",0,"Arm64",False,"Passed",False,None,None,False,False),
 ("new-skip",0,"Arm64",True,"Passed",True,1,True,True,False)]:
 with tempfile.TemporaryDirectory() as d:
  root=E.Element("TestRun",xmlns="http://microsoft.com/schemas/VisualStudio/TeamTest/2010")
  nodes=E.SubElement(root,"Results")
  for i in range(10):
   target=i==1
   case=("DownloadHasherDoesNotRetainAnOutboardForEveryChunk" if target else "RepeatedCancelResume_ReturnsEveryReservation" if i==0 and name!="other-prior" else "Other"+str(i))
   t=E.SubElement(nodes,"UnitTestResult",testName="Pinhole.Tests.BoundedResourceTests."+case,outcome=target_outcome if target else "NotExecuted" if i>=(7 if bad_skips else 8) else "Passed")
   if not (name=="missing-time" and i==0): t.set("startTime",f"2026-02-02T12:00:{(1 if name=='tied' and i==0 else i):02d}.0000000+00:00")
   if target and measurement:
    E.SubElement(E.SubElement(t,"Output"),"StdOut").text=f"hash-window runtime=8.0.34 arch={arch} input=33554432 threadBytes=344 processHeap=152 outboard=0 capacity=0"
  root.find("{*}Results")[:] = reversed(root.find("{*}Results")[:])
  E.ElementTree(root).write(Path(d,"result.trx"))
  proc=subprocess.run(["python3","run-receipt.py",d,str(code)],env=dict(os.environ,RUNNER_TEMP=d),capture_output=True)
  rec=Path(d,"hash-receipt.json")
  assert (proc.returncode==0)==want_ok and rec.exists()==want_receipt,(name,proc.stdout,proc.stderr)
  if want_receipt:
   r=json.loads(rec.read_text()); assert (r["started_before"],r["previous_start_cancel_resume"])==(want_before,want_prior),(name,r)
   assert "2026-02" not in rec.read_text()
  print(name,"ok")
