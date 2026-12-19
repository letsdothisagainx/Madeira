#!/usr/bin/env python3
"""Actual recorder, ordinary metadata fixtures only. Never execute guest code."""
from pathlib import Path
import os,shutil,subprocess,tempfile,argparse,re
r=Path(__file__).resolve().parents[2]
p=argparse.ArgumentParser();p.add_argument('--require-swift',action='store_true');a=p.parse_args()
with tempfile.TemporaryDirectory() as d:
    t=Path(d)
    subprocess.run([os.getenv('CC','cc'),'-std=c11','-O2','-Wall','-Wextra','-Werror','-pthread','-I'+str(r/'build/ntdll-unix'),str(r/'tests/host/run_evidence_ring_test.c'),'-o',str(t/'ring')],check=True)
    subprocess.run([str(t/'ring')],check=True)
    subprocess.run([os.getenv('CC','cc'),'-std=c11','-O1','-g','-fsanitize=address,undefined','-fno-omit-frame-pointer','-pthread','-I'+str(r/'build/ntdll-unix'),str(r/'tests/host/run_evidence_ring_test.c'),'-o',str(t/'ring-san')],check=True)
    subprocess.run([str(t/'ring-san')],check=True)
    subprocess.run([os.getenv('CC','cc'),'-std=c11','-O2','-Wall','-Wextra','-Werror','-pthread','-I'+str(r/'build/ntdll-unix'),str(r/'tests/host/runtime_progress_test.c'),'-o',str(t/'runtime')],check=True)
    subprocess.run([str(t/'runtime')],check=True)
    source=(r/'build/ntdll-unix/virtual_ios.c').read_text()
    for function in ['set_vprot','set_vprot_evidence_impl','decommit_pages','decommit_pages_evidence_impl']:
        assert len(re.findall(r'^static (?:BOOL|NTSTATUS) '+function+r'\([^;]+?\)\n\{',source,re.M))==1, function+' body/prototype confused'
    begin=source.index('void ios_evidence_access(');end=source.index('\n}',begin)+2
    access=source[begin:end]
    assert 'pthread_mutex_trylock' in access and 'mach_vm_region_recurse' in access
    assert 'pthread_mutex_lock(' not in access and 'ios_ts_read' not in access and 'mprotect(' not in access
    assert access.index('pthread_mutex_unlock(&virtual_mutex)') < access.index('kr=mach_vm_region_recurse')
    raw=source.index('static uint64_t ios_swap_raw(')
    (t/'actual_evidence_access.h').write_text(source[raw:source.index('\n}',raw)+2]+'\n'+access)
    subprocess.run([os.getenv('CC','cc'),'-std=c11','-O2','-Wall','-Wextra','-Werror','-pthread','-I'+str(r/'build/ntdll-unix'),'-I'+str(t),str(r/'tests/host/run_evidence_access_test.c'),'-o',str(t/'access')],check=True)
    subprocess.run([str(t/'access')],check=True)
    server=(r/'build/ntdll-unix/server_ios.c').read_text()
    begin=server.index('static uint64_t ios_ev_frame_count[');end=server.index('void madeira_evidence_host_io',begin)
    (t/'actual_evidence_frames.h').write_text(server[begin:end])
    subprocess.run([os.getenv('CC','cc'),'-std=c11','-O2','-Wall','-Wextra','-Werror','-I'+str(t),str(r/'tests/host/run_evidence_frame_test.c'),'-o',str(t/'frames')],check=True)
    subprocess.run([str(t/'frames')],check=True)
    swift=os.getenv('SWIFTC') or shutil.which('swiftc')
    if not swift:
        if a.require_swift:raise SystemExit('Swift compiler required')
        print('Swift runtime fixtures unavailable locally');raise SystemExit(0)
    (t/'Stubs.swift').write_text('import Foundation\nenum SteamGameDiagnostics { static func openOwned(_ root: Int32, _ parts: [String]) -> Int32? { nil } }\n')
    (t/'Check.swift').write_text(r'''import Foundation
enum FixtureError: Error { case check(String,Int) }
func verify(_ ok:@autoclosure ()->Bool,_ file:StaticString=#file,_ line:Int=#line) throws {
 if !ok() { throw FixtureError.check(String(describing:file),line) }
}
@main struct Check {
 static func main() { do { try run() } catch { print("FAIL recorder fixture: \(error)"); exit(1) } }
 static func run() throws {
  var counter=[UInt64](repeating:0,count:48);counter[0]=1;counter[1]=14;counter[9]=77;counter[11]=77
  var failed=[UInt64](repeating:0,count:48);failed[0]=1;failed[1]=13;failed[2]=9;failed[4]=1;failed[5]=2;failed[8]=77;failed[9]=2;failed[25]=0x8007000e
  let finalStats:[UInt64]=[1,9,0,0,20,77,3,3,0]
  let tail=RunEvidenceSchema.graphicsExport(counter+failed+failed,count:3,stats:finalStats,runID:"10213243-5465-7687-98A9-BACBDCEDFE0F",begin:10,end:20)
  let finalRows=try tail.split(separator:10).map{try JSONSerialization.jsonObject(with:Data($0)) as! [String:Any]}
  try verify(finalRows.count==3 && (finalRows[0]["duplicatesSuppressed"] as? Int)==1 && finalRows[1]["event"] as? String=="resource-request-counters")
  try verify(finalRows[2]["owner"] as? String=="0x1" && finalRows[2]["lease"] as? String=="2" && tail.count<=256<<10)
  try verify(finalRows[2]["privateDebtBytes"] is NSNull && finalRows[2]["effectiveAvailableBytes"] is NSNull)
  failed[20]=253806704;failed[22]=65536;failed[24]=(3<<32)|5;failed[25]=(43991041<<32)|0x8007000e
  let debtTail=RunEvidenceSchema.graphicsExport(failed,count:1,stats:finalStats,runID:"test",begin:10,end:20)
  let debtRow=try JSONSerialization.jsonObject(with:Data(debtTail.split(separator:10)[1])) as! [String:Any]
  try verify(debtRow["privateDebtBytes"] as? UInt64 == 43991040 && debtRow["effectiveAvailableBytes"] as? UInt64 == 209750128)
  try verify(debtRow["budgetReason"] as? UInt64 == 5 && debtRow["HRESULT"] as? String=="0x8007000e")
  failed[20]=1
  try verify(RunEvidenceSchema.native(failed)!.1["effectiveAvailableBytes"] as? UInt64 == 0)
  failed[25]=(1<<32)|0x8007000e;failed[24]=(3<<32)|1
  try verify(RunEvidenceSchema.native(failed)!.1["privateDebtBytes"] as? UInt64 == 0)
  try verify(RunEvidenceSchema.native(failed)!.1["effectiveAvailableBytes"] as? UInt64 == 0)
  let exportBusyTail=RunEvidenceSchema.graphicsExport([],count:0,stats:[UInt64](repeating:0,count:9),runID:"test",begin:10,end:20)
  let busyRow=try JSONSerialization.jsonObject(with:Data(exportBusyTail.dropLast())) as! [String:Any]
  try verify(busyRow["status"] as? String=="try-lock-busy" && busyRow["nativeRequestsObserved"] is NSNull)
  print("PASS final export schema: native identity, request deduplication, independent clock boundary, byte cap and unavailable is not zero")
  let root=URL(fileURLWithPath:CommandLine.arguments[1]); let fm=FileManager.default
  let retention=root.appendingPathComponent("retention-fixture")
  try fm.createDirectory(at:retention,withIntermediateDirectories:true)
  let older=retention.appendingPathComponent(UUID().uuidString),recent=retention.appendingPathComponent(UUID().uuidString)
  try fm.createDirectory(at:older,withIntermediateDirectories:true);try fm.createDirectory(at:recent,withIntermediateDirectories:true)
  try Data("old incident".utf8).write(to:older.appendingPathComponent("incident.jsonl"))
  try Data("new incomplete journal".utf8).write(to:recent.appendingPathComponent("thread-frame-memory.0.jsonl"))
  try fm.setAttributes([.modificationDate:Date(timeIntervalSince1970:100)],ofItemAtPath:older.path)
  try fm.setAttributes([.modificationDate:Date(timeIntervalSince1970:200)],ofItemAtPath:recent.path)
  try verify(RunEvidenceStore.retainPreceding(in:retention)==recent.lastPathComponent)
  try verify(fm.fileExists(atPath:recent.appendingPathComponent("thread-frame-memory.0.jsonl").path) && !fm.fileExists(atPath:older.path))
  try fm.createDirectory(at:older,withIntermediateDirectories:true)
  try fm.setAttributes([.modificationDate:Date(timeIntervalSince1970:900)],ofItemAtPath:older.path)
  try Data(recent.lastPathComponent.utf8).write(to:retention.appendingPathComponent("last-session"))
  try verify(RunEvidenceStore.retainPreceding(in:retention)==recent.lastPathComponent)
  try fm.removeItem(at:retention)
  let fixturePath=CommandLine.arguments[2]
  let fixture=try JSONSerialization.jsonObject(with:Data(contentsOf:URL(fileURLWithPath:fixturePath))) as! [String:Any]
  RunEvidenceRecorder.start(documents:root.appendingPathComponent("parser-fixture"),bundle:[:])
  let recorder=RunEvidenceRecorder.shared!
  // Ordinary unsuccessful helper exit; no crash, fault or guest instruction execution.
  let failedHelper=Process();failedHelper.executableURL=URL(fileURLWithPath:"/bin/sh");failedHelper.arguments=["-c","exit 6"]
  try failedHelper.run();failedHelper.waitUntilExit();try verify(failedHelper.terminationReason == .exit && failedHelper.terminationStatus==6)
  try recorder.queue.sync {
    recorder.store.record("timeline",["event":"fixture-unsuccessful-launch-return","status":failedHelper.terminationStatus])
    recorder.store.calibration("fixture-after-ordinary-exit")
    for _ in 0..<64 {recorder.store.record("thread-frame-memory",["event":"fixture-recording-after-guest-exit"])}
    recorder.store.flush();try recorder.store.checkpoint()
    let capture=try RunEvidenceStore.snapshotRun(recorder.store.directory,destination:root.appendingPathComponent("failed-launch-export"),hostRunning:true)
    let lines=try String(contentsOf:capture["thread-frame-memory.jsonl"]!,encoding:.utf8).split(separator:"\n")
    try verify(!lines.isEmpty)
    for line in lines {let row=try JSONSerialization.jsonObject(with:Data(line.utf8)) as! [String:Any];try verify(row["receivedUnixSeconds"] is NSNumber && row["receivedUTC"] is NSNull && row["receivedMonotonicNS"] is String)}
    recorder.store.record("timeline",["event":"fixture-orderly-session-stop","hostStillRunning":true]);try recorder.store.checkpoint()
  }

  try recorder.queue.sync {
    let console=fixture["console"] as! [String],native=fixture["native"] as! [String]
    for (i,line) in console.enumerated(){recorder.observe(line,console:true,occurrence:"console-\(i)")}
    recorder.observe(console.last!,console:true,occurrence:"console-\(console.count-1)")
    for (i,line) in native.enumerated(){recorder.observe(line,console:false,occurrence:"native-\(i)")}
    for line in fixture["termination"] as! [String] {recorder.observe(line,console:false)}
    try recorder.store.checkpoint()
    let summary=try JSONSerialization.jsonObject(with:Data(contentsOf:recorder.store.directory.appendingPathComponent("graphics-summary.json"))) as! [String:Any]
    let rows=summary["errors"] as! [[String:Any]]
    func count(_ source:String)->Int {rows.filter{($0["fields"] as! [String:String])["sourceKind"]==source}.reduce(0){$0+($1["count"] as! NSNumber).intValue}}
    try verify(count("console-occurrence")==81 && count("native-admission-occurrence")==8)
    try verify((fixture["originalStructuredGraphicsRows"] as! NSNumber).intValue==299)
    let termination=try JSONSerialization.jsonObject(with:Data(contentsOf:recorder.store.directory.appendingPathComponent("termination.json"))) as! [String:Any]
    let exits=termination["observedGuestExits"] as! [[String:Any]]
    try verify(exits.contains{($0["exitStatus"] as? String)=="0xc0000005" && ($0["signedExitStatus"] as? Int64) == -1073741819})
    try verify(termination["hostRunningAtCheckpoint"] as? Bool == true && termination["reason"] as? String == "unknown")
    print("Run19 actual parser: 81 console occurrences + eight native reports, distinct from 299 old structured rows; repeated same occurrence suppressed; guest C0000005 with host running PASS")
  }
  try recorder.queue.sync {
  let prelaunch=recorder
  prelaunch.observe("[loader-wait-v1] owner=0x104e60000 lease=5 pid=0068 owner-tid=0320 waiter-tid=0324 timeout-seq=44 capture-ns=400 module=ntdll.dll rva=0xd0278 module-status=1 phase=3 phase-ns=200",console:false)
  let prelaunchFile=prelaunch.store.directory.appendingPathComponent("incident-prelaunch-first.jsonl")
  let prelaunchBytes=try Data(contentsOf:prelaunchFile)
  prelaunch.store.incident("resource-admission-failure");prelaunch.store.incident("disconnect-timeout")
  let retainedPrelaunch=try Data(contentsOf:prelaunchFile)
  try verify(prelaunchBytes == retainedPrelaunch)
  try prelaunch.store.checkpoint()
  let prelaunchExport=try RunEvidenceStore.snapshotRun(prelaunch.store.directory,destination:root.appendingPathComponent("prelaunch-export"),hostRunning:true)
  let exportedPrelaunch=try Data(contentsOf:prelaunchExport["incident-prelaunch-first.jsonl"]!)
  try verify(exportedPrelaunch == prelaunchBytes)
  try verify(RunEvidenceRecorder.prerequisiteStamp("embedded=11/29/26T08:29:40 outcome=unverified") == "11/29/26T08:29:40")
  // Producer details precede the typed timeout trigger, with raw and canonical
  // guest32 pointers distinct. A generic sampler row alone does not capture.
  prelaunch.observe("[loader-sampler-v1] printed=64 limit=64",console:false)
  let wowFile=prelaunch.store.directory.appendingPathComponent("incident-prelaunch-wow64-first.jsonl")
  try verify(!fm.fileExists(atPath:wowFile.path))
  prelaunch.observe("[loader-inner-wait-v1] owner=0x7200310000 lease=7 pid=0098 tid=0214 native=123 abi=32 seq=45 address=0x7279924102 raw-address=0x79924102 width=2 compare=0x2 observed=0x2 compare-known=1 caller-module=ntdll.dll caller-rva=0x1234 source=producer-return-context",console:false)
  prelaunch.observe("[loader-wake-v1] owner=0x7200310000 lease=7 tid=0214 native=123 selections=0 alerts=0 consumption=unverified",console:false)
  prelaunch.observe("[loader-wait-v1] owner=0x7200310000 lease=7 pid=0098 abi=32 lock=0x72fffc91d8 raw-lock=0xfffc91d8 owner-tid=0214 waiter-tid=009c timeout-seq=46 capture-ns=500 module=ntdll.dll rva=0x891d8 module-status=1 phase=9 phase-known=1 owner-native=123 waiter-native=124",console:false)
  let wowBytes=try Data(contentsOf:wowFile),wowText=String(decoding:wowBytes,as:UTF8.self)
  try verify(wowText.contains("loader-owned-address-wait") && wowText.contains("loader-address-wake-progress") && wowText.contains("0x79924102") && wowText.contains("0x7279924102") && wowText.contains("0x891d8"))
  prelaunch.store.incident("resource-admission-failure");prelaunch.store.incident("disconnect-timeout")
  let laterWow=try Data(contentsOf:wowFile);try verify(wowBytes==laterWow && wowBytes.count<=128<<10)
  try prelaunch.store.checkpoint()
  let wowExport=try RunEvidenceStore.snapshotRun(prelaunch.store.directory,destination:root.appendingPathComponent("wow-prelaunch-export"),hostRunning:true)
  let wowExportBytes=try Data(contentsOf:wowExport["incident-prelaunch-wow64-first.jsonl"]!);try verify(wowExportBytes==wowBytes)
  print("Run30 typed guest32 owner/wait/comparison/wake evidence retained independently of higher-priority failures and activation; generic sampler is not owner evidence PASS")
  let run32=try JSONSerialization.jsonObject(with:Data(contentsOf:URL(fileURLWithPath:CommandLine.arguments[4]))) as! [String:Any]
  let registration=try RunEvidenceStore(root:root.appendingPathComponent("registration"),runID:run32["runID"] as! String)
  for row in run32["rows"] as! [[String:Any]] {registration.record("timeline",row)}
  for i in 0..<250 {registration.record("timeline",["event":"process-architecture","requestID":"routine-\(i)","nativeMonotonicNS":"451210000000000","parentPID":"0x10","parentOwner":"0x10000","parentLease":"1","selectedFileMachine":"0x14c"])}
  try registration.checkpoint()
  let regSummary=try JSONSerialization.jsonObject(with:Data(contentsOf:registration.directory.appendingPathComponent("run-summary.json"))) as! [String:Any]
  let regCoverage=regSummary["registrationArchitecture"] as! [String:Any], reg=regCoverage["snapshot"] as! [String:Any]
  let helpers=reg["helpers"] as! [[String:Any]], requests=reg["requests"] as! [[String:Any]], exits=reg["prerequisiteExits"] as! [[String:Any]]
  let helper=helpers.first{$0["pid"] as? String=="0x394"}!
  try verify((helper["retryArchitecture"] as? [String:Any])?["requestID"] as? String=="32")
  let retry=requests.first{$0["requestID"] as? String=="32"}!,initial=requests.first{$0["requestID"] as? String=="31"}!
  try verify(retry["childPID"] as? String=="0x39c" && retry["startupStatus"] as? String=="0xc0000135")
  try verify(initial["finalImageMachine"] as? String=="0xaa64" && initial["finalMachineAvailability"] as? String=="actual-map-metadata")
  try verify(exits.last?["status"] as? String=="fffffff7" && (helper["prerequisiteExit"] as? [String:Any])?["status"] as? String=="fffffff7")
  let regBytes=try RunEvidenceSchema.json(reg)
  try verify((regCoverage["omittedUpdates"] as! NSNumber).intValue==0 && regBytes.count<=16384)
  var pathWire=[UInt64](repeating:0,count:48);pathWire[0]=1;pathWire[1]=18;pathWire[10]=9;pathWire[26]=1;pathWire[27]=1;pathWire[28]=0xc0000034;pathWire[29]=1;pathWire[31]=184;pathWire[32]=184;pathWire[33]=184;pathWire[34]=1;pathWire[35]=1;pathWire[36]=2;pathWire[39]=1;pathWire[40]=1;pathWire[43]=2
  let pathRecord=RunEvidenceSchema.native(pathWire)!.1
  try verify(pathRecord["mainPathResolutionStatus"] as? String=="0xc0000034" && pathRecord["pathnameResolutionStatus"] as? String=="0xc0000034" && pathRecord["publicExecutableVariant"] as? String=="regsvr32.exe" && pathRecord["reconstructedNameMatchesSelection"] as? Bool==true)
  try verify(pathRecord["resolvedUnixNameMatchesSelection"] as? Bool==false && pathRecord["serializedNameBytes"] as? UInt64==184)
  print("Run32 actual typed rows: retry request32 correlated with zero returned child PID via parent lifetime/thread/time; known final machine retained; DXSETUP -9 retained after250 routine updates; compact summary <16KiB PASS")
  let uiFields=RunEvidenceSchema.fields("pid=008c tid=0090 attached=1 native-found=1 compositor-hidden=0 frame-age-ms=18000 poll-age-ms=17000",keys:["pid","tid","attached","native-found","compositor-hidden","frame-age-ms","poll-age-ms"])
  try verify(uiFields["pid"]=="008c" && RunEvidenceRecorder.uiStallEligible(uiFields,pending:true,foreground:true))
  try verify(!RunEvidenceRecorder.uiStallEligible(uiFields,pending:false,foreground:true) && !RunEvidenceRecorder.uiStallEligible(uiFields,pending:true,foreground:false))
  prelaunch.store.record("timeline",["event":"Steam-UI-progress","fields":uiFields])
  prelaunch.store.incident("prelaunch-UI-stall")
  prelaunch.observe("[ui-wait-v1] owner=0x7200310000 lease=7 pid=008c tid=0090 native=123 abi=32 native-matched=1 width=2 address=0x7221869cce raw-address=0x21869cce compare=0x2 observed=0x2 compare-known=1 caller-module=libcef.dll caller-rva=0x1234 timeout=0x0 timeout-known=1",console:false)
  let uiFile=prelaunch.store.directory.appendingPathComponent("incident-prelaunch-ui-first.jsonl")
  let uiBytes=try Data(contentsOf:uiFile);try verify(String(decoding:uiBytes,as:UTF8.self).contains("prelaunch-UI-address-wait") && uiBytes.count<=128<<10)
  prelaunch.store.incident("resource-admission-failure");prelaunch.store.incident("disconnect-timeout");prelaunch.store.incident("prelaunch-UI-stall")
  let uiAfter=try Data(contentsOf:uiFile);try verify(uiBytes==uiAfter)
  print("Run31 first UI stall: four-digit hex PID retained, foreground/pending/stale decision, loader-independent detail upgrade, later incidents cannot erase first useful capture PASS")
  print("Run29 prelaunch wait preserved independently of CS2 start/activation and later incidents PASS")
  }
  let stallRetention=try RunEvidenceStore(root:root.appendingPathComponent("first-play-stall"))
  stallRetention.record("timeline",["event":"resource-failure-before-activation"])
  stallRetention.incident("resource-admission-failure")
  let failureFirst=try Data(contentsOf:stallRetention.directory.appendingPathComponent("incident-first.jsonl"))
  stallRetention.record("timeline",["event":"remote-activated"])
  stallRetention.record("thread-frame-memory",["event":"main-progress","fixture":"first-post-activation-window"])
  stallRetention.incident("post-activation-frame-stall")
  let originalStall=try Data(contentsOf:stallRetention.directory.appendingPathComponent("incident-post-activation-first.jsonl"))
  for i in 0..<300 {stallRetention.record("thread-frame-memory",["event":"frame-progress","fixture":i]);stallRetention.incident("post-activation-frame-stall")}
  stallRetention.record("timeline",["event":"disconnect-timeout"]);stallRetention.incident("disconnect-timeout")
  let retainedStall=try Data(contentsOf:stallRetention.directory.appendingPathComponent("incident-post-activation-first.jsonl"))
  let retainedFailure=try Data(contentsOf:stallRetention.directory.appendingPathComponent("incident-first.jsonl"))
  try verify(originalStall == retainedStall && failureFirst==retainedFailure && originalStall.count<=256<<10)
  try stallRetention.checkpoint()
  let exported=try RunEvidenceStore.snapshotRun(stallRetention.directory,destination:root.appendingPathComponent("stall-export"),hostRunning:true)
  let exportedStall=try Data(contentsOf:exported["incident-post-activation-first.jsonl"]!)
  try verify(exportedStall == originalStall)
  // An empty recording is data, not a simulated IO failure. It must leave the
  // independent first-window lane available for later real progress records.
  let emptyStall=try RunEvidenceStore(root:root.appendingPathComponent("empty-stall"))
  emptyStall.incident("post-activation-frame-stall")
  emptyStall.record("thread-frame-memory",["event":"main-progress","fixture":"retry-after-empty-input"])
  emptyStall.incident("post-activation-frame-stall")
  let retryStall=try String(contentsOf:emptyStall.directory.appendingPathComponent("incident-post-activation-first.jsonl"))
  try verify(retryStall.contains("retry-after-empty-input"))
  print("Run23 resource-before-activation -> stall -> disconnect: independent first stall + resource windows survive; exported byte equality; empty-input retry PASS")
  var pager=[UInt64](repeating:0,count:48);pager[0]=1;pager[1]=6;pager[9]=2;pager[28]=1;pager[29]=2;pager[30]=2;pager[32]=8388608
  let (_,paging)=RunEvidenceSchema.native(pager)!
  try verify(paging["privatePagingPolicy"] as? String == "cs2-private-random-pager-v1" && paging["pagingAdviceAccepted"] as? UInt64 == 2)
  pager[28]=2;pager[34]=1;pager[35]=1;pager[37]=33554432
  let (_,splitPaging)=RunEvidenceSchema.native(pager)!
  try verify(splitPaging["privatePagingPolicy"] as? String == "cs2-private-bulk-normal-v1")
  try verify(splitPaging["randomAdviceAccepted"] as? UInt64 == 2 && splitPaging["normalAdviceBytesCumulative"] as? UInt64 == 33554432)
  var runtime=[UInt64](repeating:0,count:48);runtime[0]=1;runtime[1]=16;runtime[4]=0x1000;runtime[5]=34;runtime[8]=98;runtime[9]=10;runtime[10]=40;runtime[11]=2;runtime[12]=3;runtime[16]=4;runtime[20]=30;runtime[24]=20;runtime[32]=1
  let (_,runtimeRow)=RunEvidenceSchema.native(runtime)!
  try verify(runtimeRow["event"] as? String == "main-runtime-operations" && runtimeRow["nativeThreadLifetimeID"] as? String == "98")
  try verify(runtimeRow["consistency"] as? String == "changed-during-query")
  let ops=runtimeRow["operations"] as! [[String:Any]];try verify(ops.count==4 && ops[0]["activeAgeNS"] as? UInt64 == 20)
  runtime[1]=17;runtime[13]=0x713000;runtime[14]=0x123;runtime[15]=1;runtime[16]=1
  for i in 20..<25 {runtime[i]=0}
  for(i,c) in "tier0.dll".utf8.enumerated(){runtime[20+i/8] |= UInt64(c)<<UInt64((i%8)*8)}

  let (_,resolved)=RunEvidenceSchema.native(runtime)!
  try verify(resolved["RIPEntryLimit"] as? Int == 256 && resolved["guestPC"] as? String == "0x713000")
  let privateResource=RunEvidenceRecorder.graphicsFailure("Error pipeline missing materials/private/customer.vmat_c")!
  try verify(privateResource.fields["resourceStableID"] != nil && !String(describing:privateResource).contains("customer"))
  try verify(RunEvidenceRecorder.graphicsFailure("chat missing resource materials/private/customer.vmat_c")==nil)
  let run20=try JSONSerialization.jsonObject(with:Data(contentsOf:URL(fileURLWithPath:CommandLine.arguments[3]))) as! [String:Any]
  try verify((run20["console"] as! [String]).count==222 && (run20["native"] as! [String]).count==8)
  try verify(RunEvidenceRecorder.consoleEvent(run20["close"] as! String)=="disconnect-kicked-votedoff")
  try verify(run20["originalRetainedRequestResults"] as? Int == 7 && run20["originalRetainedFailedRequestResults"] as? Int == 0)
  let retained=try RunEvidenceStore(root:root.appendingPathComponent("failure-retention"))
  var deniedWord=[UInt64](repeating:0,count:48);deniedWord[0]=1;deniedWord[1]=13;deniedWord[9]=2;deniedWord[15]=3;deniedWord[16]=1048576;deniedWord[17]=65536;deniedWord[18]=1114112;deniedWord[20]=202196504;deniedWord[23]=201326592;deniedWord[24]=(3<<32)|1;deniedWord[25]=0x8007000e
  for id in 1...222 {
    deniedWord[2]=UInt64(id);deniedWord[8]=UInt64(id)
    let (_,detail)=RunEvidenceSchema.native(deniedWord)!
    retained.record("graphics-errors",detail);retained.record("graphics-errors",detail)
  }
  let firstWindow=try Data(contentsOf:retained.directory.appendingPathComponent("incident-first.jsonl"))
  let recentWindow=try Data(contentsOf:retained.directory.appendingPathComponent("incident.jsonl"))
  let beforeRoutine=retained.persistenceCounters()["logicalBytesWritten"] as! UInt64
  for _ in 0..<6119 {retained.record("graphics-errors",["event":"resource-reclamation-observation","releasedCapacityBytes":UInt64(0)])}
  for id in 0..<5000 {retained.record("graphics-errors",["event":"resource-request-result","HRESULT":"0x0","requestID":"success-\(id)"])}
  try verify(retained.persistenceCounters()["logicalBytesWritten"] as! UInt64 == beforeRoutine)
  for _ in 0..<100 {retained.incident("foreground-frame-stall")}
  let firstAfterStalls=try Data(contentsOf:retained.directory.appendingPathComponent("incident-first.jsonl"));try verify(firstAfterStalls==firstWindow)
  let recentAfterStalls=try Data(contentsOf:retained.directory.appendingPathComponent("incident.jsonl"));try verify(recentAfterStalls==recentWindow)
  for i in 0..<5000 {retained.record("graphics-errors",["event":"resource-request-counters","counter":i])}
  retained.incident("disconnect-kicked-votedoff");try retained.checkpoint();retained.flush()
  let snapshot=try RunEvidenceStore.snapshotRun(retained.directory,destination:root.appendingPathComponent("failure-export"),hostRunning:true)
  func jsonRows(_ name:String)throws->[[String:Any]]{try String(contentsOf:snapshot[name]!).split(separator:"\n").map {try JSONSerialization.jsonObject(with:Data($0.utf8)) as! [String:Any]}}
  let details=try jsonRows("resource-failures.jsonl")
  try verify(details.count==222 && Set(details.compactMap{$0["requestID"] as? String}).count==222)
  try verify(details.allSatisfy{$0["destinationEstimateBytes"] as? UInt64 == 1048576 && $0["temporaryGrowthBytes"] as? UInt64 == 65536 && $0["safetyFloorBytes"] as? UInt64 == 201326592})
  let firstDetails=try jsonRows("resource-failures-first.jsonl");try verify(firstDetails.first?["requestID"] as? String == "1")
  let exportedFirstWindow=try Data(contentsOf:snapshot["incident-first.jsonl"]!);try verify(exportedFirstWindow==firstWindow)
  let coverage=try JSONSerialization.jsonObject(with:Data(contentsOf:snapshot["run-summary.json"]!)) as! [String:Any]
  try verify((coverage["failureDetailRetention"] as! [String:Any])["duplicateDetailsSuppressed"] as? Int == 222)
  let bytes=try fm.contentsOfDirectory(at:retained.directory,includingPropertiesForKeys:[.fileSizeKey]).reduce(0){$0+((try $1.resourceValues(forKeys:[.fileSizeKey]).fileSize) ?? 0)}
  try verify(bytes<16<<20)
  var input=[UInt64](repeating:0,count:64);input[0]=1;input[2]=7;input[4]=3;input[5]=0x100;input[6]=34;input[7]=17;input[31]=1;input[32]=0x10;input[33]=0x20;input[34]=17;input[35]=18;input[36]=0x100;input[37]=34;input[39]=1;input[50]=1;input[48]=47;input[63]=1
  let route=RunEvidenceSchema.input(input)!
  try verify(route["targetMatchesWatchedCS2"] as? Bool == true && route["targetLifetimeID"] as? String == "0x100-34" && route["routeTargetTID"] as? String == "0x12")
  input[37]=35;try verify(RunEvidenceSchema.input(input)!["targetMatchesWatchedCS2"] as? Bool == false)
  input[37]=0;try verify(RunEvidenceSchema.input(input)!["targetMatchesWatchedCS2"] is NSNull)
  retained.record("input-path",route)
  try verify(RunEvidenceSchema.input([UInt64](repeating:0,count:63))==nil)
  print("Run20: 222 console vs 8 native reports vs 7 old successful results remain distinct; 222 unique failure details survive 11119 routine records and later stalls; first + terminal incidents, input identity and fixed disk bound PASS; routine logical writes=0 before aggregate checkpoint")

  let store=try RunEvidenceStore(root:root)
  var socket=[UInt64](repeating:0,count:48);socket[0]=1;socket[1]=20;socket[2]=34;socket[3]=999;socket[4]=0x1234;socket[8]=777;socket[9]=65;socket[11]=4;socket[12]=0xc000009a;socket[13]=64;socket[14]=65;socket[15]=65;socket[18]=1;socket[26]=2
  let (socketChannel,socketRow)=RunEvidenceSchema.native(socket)!
  try verify(socketChannel=="timeline" && socketRow["lease"] is NSNull && socketRow["nativeThreadLifetimeID"] as? String == "777")
  store.record(socketChannel,socketRow)
  socket[26]=1;let busySocket=RunEvidenceSchema.native(socket)!.1;try verify(busySocket["occupancy"] is NSNull)
  socket[11]=5;socket[12]=0;socket[26]=2;store.record("timeline",RunEvidenceSchema.native(socket)!.1)

  store.calibration("fixture")
  var w=[UInt64](repeating:0,count:48);w[0]=1;w[1]=3;w[2]=19;w[3]=100;w[4]=0x100;w[5]=34;w[9]=80;w[10]=0x7c3531d840;w[11]=0xc89ffcd3;w[12]=0x7a58142b58;w[13]=8;w[35]=1;w[37]=90;w[38]=3
  let (channel,busy)=RunEvidenceSchema.native(w)!;try verify(channel=="memory-access");try verify(busy["hostProtection"] is NSNull && busy["allocationBytes"] is NSNull && busy["allocationGeneration"] is NSNull);try verify(busy["bookkeepingResult"] as? String == "VM-lock-busy")
  w[35]=3;w[17]=1;w[18]=2;w[39]=2;w[43]=1;w[28]=3;w[29]=7;w[44]=123456
  let (_,changed)=RunEvidenceSchema.native(w)!;try verify(changed["metadataConsistency"] as? String == "VM-changed-during-query");try verify(changed["instruction"] as? String == "0xc89ffcd3")
  try verify(changed["machRegionObjectOffsetBytes"] as? String == "123456" && changed["accessType"] as? String == "store-release")
  try verify(RunEvidenceSchema.accessType(0x889fff56)=="store-release" && RunEvidenceSchema.accessType(0x99000356)=="store-release" && RunEvidenceSchema.accessType(0x3d800500)=="store")
  store.record(channel,changed)
  var page=[UInt64](repeating:0,count:48);page[0]=1;page[1]=11;page[4]=0x100;page[5]=34;page[9]=80;page[14]=88;page[15]=99;page[16]=1;page[17]=1;page[18]=2;page[19]=2;page[39]=2;page[40]=2;page[20]=0x10000;page[21]=100;page[23]=5;page[24]=2;page[28]=0x14000;page[29]=101;page[30]=5;page[36]=2
  let (_,pages)=RunEvidenceSchema.native(page)!
  let entries=pages["pages"] as! [[String:Any]]
  try verify(entries.count==2 && entries[1]["dispositionBits"] is NSNull && pages["allocationOrigin"] as? String == "Wine-private-virtual-allocation")
  var aggregate=page;aggregate[1]=12;aggregate[9]=5;aggregate[10]=2;aggregate[11]=3;aggregate[12]=4096
  let (_,agg)=RunEvidenceSchema.native(aggregate)!
  try verify(agg["execution"] as? String == "deferred" && agg["VM-lock-held"] as? Bool == false && agg["countCumulative"] as? UInt64 == 3)
  try verify(RunEvidenceRecorder.consoleEvent("Host activate: Loopback") == "loopback-activated")
  let connected=RunEvidenceRecorder.attemptAfter("loopback-connected",attempt:0,kind:"unknown")
  let activated=RunEvidenceRecorder.attemptAfter("loopback-activated",attempt:connected.0,kind:connected.1)
  try verify(connected.0==1 && activated.0==1 && activated.1=="loopback")
  for message in ["E_INVALIDARG CreateTexture2D width=32 height=32","shader compilation failed code=5","pipeline failed code=6","material missing"] {try verify(RunEvidenceRecorder.graphicsFailure(message) != nil)}
  try verify(RunEvidenceRecorder.graphicsFailure("chat: shader failed ticket=SECRET") == nil)
  let samples:[[String:Any]]=[
    ["owner":"0x100","lease":"34","registerCaptureBeginNS":"8000","intervalUS":UInt64(2),"userCPUUS":UInt64(0),"kernelCPUUS":UInt64(1)],
    ["owner":"0x100","lease":"34","registerCaptureBeginNS":"6000","intervalUS":UInt64(2),"userCPUUS":UInt64(0),"kernelCPUUS":UInt64(1)],
    ["owner":"0x100","lease":"34","registerCaptureBeginNS":"12000","intervalUS":UInt64(2),"userCPUUS":UInt64(0),"kernelCPUUS":UInt64(1)],
    ["owner":"0x100","lease":"34","registerCaptureBeginNS":"15000","intervalUS":UInt64(2),"userCPUUS":UInt64(0),"kernelCPUUS":UInt64(1)]]
  let cpu=RunEvidenceRecorder.cpuSummary(samples,start:5000,end:15000,lifetime:"0x100-34",background:[(11000,12000)])
  try verify(cpu["includedIntervals"] as? Int == 2 && cpu["boundaryIntervalsExcluded"] as? Int == 1 && cpu["backgroundIntervalsExcluded"] as? Int == 1 && cpu["intervalUS"] as? UInt64 == 4)
  var operation=[UInt64](repeating:0,count:48);operation[0]=1;operation[1]=4;operation[8]=123
  let (_,op)=RunEvidenceSchema.native(operation)!
  try verify(op["nativeThreadLifetimeID"] is NSNull && op["operationToken"] as? String == "123")
  let technical=RunEvidenceSchema.fields("policy=stlr-fallback-v1 password=PRIVATE ticket=SECRET LRCPC2=false",keys:["policy","LRCPC2"])
  try verify(technical.count==2 && technical["policy"]=="stlr-fallback-v1")
  try verify(RunEvidenceRecorder.consoleEvent("11/23 09:19:43 [Networking] closed: NETWORK_DISCONNECT_TIMEDOUT") == "disconnect-network-timeout")
  try verify(RunEvidenceRecorder.consoleEvent("11/23 09:17:02 NetChan Setting Timeout to 30.00") == "timeout-configured")
  try verify(RunEvidenceRecorder.consoleEvent("chat: NETWORK_DISCONNECT_TIMEDOUT SECRET") == nil)
  try verify(RunEvidenceRecorder.consoleStamp("11/23 09:19:43 [Client]") == "09:19:43")
  let installed=RunEvidenceRecorder.installedBuildFields("\"AppState\" { \"buildid\" \"1234567\" \"LastUpdated\" \"12345\" \"username\" \"PRIVATE\" }")
  try verify(installed["buildid"]=="1234567" && installed["LastUpdated"]=="12345" && installed["username"]==nil)
  let other=RunEvidenceRecorder.correlate(["owner":"0x100","lease":"35"],current:"0x100-34",attempt:1,kind:"remote",phase:"active")
  try verify(other["processLifetimeID"] as? String == "0x100-35" && other["attemptID"] is NSNull && other["phase"] as? String == "unclassified-other-lifetime")
  var request=[UInt64](repeating:0,count:48);request[0]=1;request[1]=13;request[8]=99;request[9]=2;request[15]=(1<<32)|3;request[16]=22543008;request[17]=23003648;request[18]=45546656;request[19]=8388608;request[20]=239208200;request[23]=201326592;request[24]=(3<<32)|1;request[25]=0x8007000e
  let (_,denied)=RunEvidenceSchema.native(request)!
  try verify(denied["requestID"] as? String == "99" && denied["HRESULT"] as? String == "0x8007000e" && denied["chargedBytes"] as? UInt64 == 45546656 && denied["nativeThreadLifetimeID"] is NSNull)
  let unresolved=RunEvidenceRecorder.correlate(denied,current:"0x100-34",attempt:1,kind:"remote",phase:"active")
  try verify(unresolved["attemptID"] is NSNull && unresolved["processLifetimeID"] is NSNull)
  request[9]=6;request[15]=(2<<32);request[24]=0;request[25]=0x80070057
  let (_,view)=RunEvidenceSchema.native(request)!;try verify(view["width"] is NSNull && view["availableBytes"] is NSNull && view["HRESULT"] as? String == "0x80070057")
  request[1]=15;request[9]=0xc0000005;let (_,guest)=RunEvidenceSchema.native(request)!
  try verify(guest["exitStatus"] as? String == "0xc0000005" && guest["signedExitStatus"] as? Int64 == -1073741819)
  try verify(RunEvidenceRecorder.guestTermination("unrelated NtTerminateProcess text") == nil)
  let retired=RunEvidenceRecorder.guestTermination("[process-retire-v1] owner=0x100 known=1 native-threads=4 ready=0 reclaimed=0")!
  try verify(retired["owner"] as? String == "0x100" && retired["event"] as? String == "guest-retirement-or-quarantine")
  store.setConfig("effective",technical)
  store.graphic(["API":"CreateTexture2D","HRESULT":"E_OUTOFMEMORY"],category:"allocation")
  store.graphic(["API":"CreateTexture2D","HRESULT":"E_OUTOFMEMORY"],category:"allocation")
  try store.checkpoint()
  let initialWrites=store.persistenceCounters()["metadataWrites"] as! UInt64
  let initialBytes=store.persistenceCounters()["logicalBytesWritten"] as! UInt64
  for _ in 0..<100 {try store.checkpoint()}
  try verify((store.persistenceCounters()["metadataWrites"] as! UInt64)-initialWrites==200)
  print("100 unchanged checkpoints: 200 metadata writes, baseline method unconditionally wrote 500; logical bytes=\((store.persistenceCounters()["logicalBytesWritten"] as! UInt64)-initialBytes); measured checkpoint ns=\(store.persistenceCounters()["checkpointDurationNS"]!) (host fixture, not iPhone)")
  store.flush();let syncs=store.persistenceCounters()["fsyncCount"] as! UInt64;store.flush();try verify(store.persistenceCounters()["fsyncCount"] as! UInt64 == syncs)
  let padding=String(repeating:"x",count:8000)
  for i in 0..<1800 {store.record("thread-frame-memory",["event":"fixture-normal-metadata","index":i,"padding":padding])}
  store.incident("post-activation-fixture");try store.checkpoint()
  try verify(store.overwritten>0)
  let snap=try RunEvidenceStore.snapshotRun(store.directory,destination:root.appendingPathComponent("snapshot"),hostRunning:true)
  try verify(snap["memory-access.jsonl"] != nil && snap["incident.jsonl"] != nil)

  let socketCoverage=try JSONSerialization.jsonObject(with:Data(contentsOf:snap["run-summary.json"]!)) as! [String:Any]
  let socketSummary=socketCoverage["processSocketRegistry"] as! [String:Any]
  try verify((socketSummary["firstFailure"] as! [String:Any])["requestID"] as? String == "65" && (socketSummary["lastFailure"] as! [String:Any])["status"] as? String == "0xc000009a")
  let termination=try JSONSerialization.jsonObject(with:Data(contentsOf:snap["termination.json"]!)) as! [String:Any]
  try verify(termination["reason"] as? String == "unknown" && termination["cleanHostExitObserved"] as? Bool == false && termination["hostRunningAtSnapshot"] as? Bool == true)
  let graphics=try JSONSerialization.jsonObject(with:Data(contentsOf:snap["graphics-summary.json"]!)) as! [String:Any]
  let errors=graphics["errors"] as! [[String:Any]]; try verify(errors.count==1 && (errors[0]["count"] as! NSNumber).intValue==2)
  let second=try RunEvidenceStore(root:root);second.record("timeline",["event":"app-session-start"]);try second.checkpoint()
  let previous=try RunEvidenceStore.snapshotRun(store.directory,destination:root.appendingPathComponent("previous-fixture"),hostRunning:false)
  let priorSummary=try JSONSerialization.jsonObject(with:Data(contentsOf:previous["run-summary.json"]!)) as! [String:Any]
  try verify(priorSummary["runID"] as? String == store.runID && store.runID != second.runID)
  let all=try fm.contentsOfDirectory(at:store.directory,includingPropertiesForKeys:[.fileSizeKey]);var total=0
  for file in all {total += (try file.resourceValues(forKeys:[.fileSizeKey]).fileSize) ?? 0}
  try verify(total<RunEvidenceSchema.perRunLimit)
  print("actual Swift recorder: schema/nulls, identity, clock separation, privacy, dedup, rotation, pinned incident, incomplete previous run, disk cap PASS; bytes=\(total)")
 }
}''')
    subprocess.run([swift,'-swift-version','5',str(r/'app/Madeira/RunEvidence.swift'),str(t/'Stubs.swift'),str(t/'Check.swift'),'-o',str(t/'check')],check=True)
    subprocess.run([str(t/'check'),str(t/'fixture'),str(r/'tests/fixtures/run19-resource-failure.json'),str(r/'tests/fixtures/run20-failure-retention.json'),str(r/'tests/fixtures/run32-registration-path.json')],check=True)
