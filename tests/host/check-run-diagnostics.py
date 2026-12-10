#!/usr/bin/env python3
"""Exercise the real bounded run collector, sanitizer and compressed ZIP writer.

Only isolated synthetic Documents/Steam trees are read. A missing Swift compiler
is reported SKIP; CI must pass --require-swift to require actual execution.
"""
from pathlib import Path
import argparse
import ast
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[2]
parser = argparse.ArgumentParser()
parser.add_argument('--require-swift', action='store_true')
args = parser.parse_args()
source = (ROOT / 'app/Madeira/RunDiagnostics.swift').read_text()
writer_source = (ROOT / 'app/Madeira/SavesAndShortcuts.swift').read_text()
writer = writer_source[writer_source.index('final class SaveZipWriter {'):writer_source.index('// MARK: - Zip reading')]
assert 'SteamGameDiagnostics.snapshot(' in source
assert 'compression: .deflate' in source
assert 'O_EXCL | O_NOFOLLOW' in source
assert 'if created && !complete' in source
assert 'SteamGameDiagnostics.collect(documents: documents)' in source
assert all(name not in source for name in ['loginusers.vdf', 'ssfn', 'config.vdf', 'URLSession'])
assert 'annotateGap: Bool = false' in (ROOT / 'app/Madeira/SteamGameDiagnostics.swift').read_text()
print('PASS run export source scope: fixed-source snapshots, typed VAC remains separate, compressed ZIP, owned-directory failure cleanup')

# Read the emitter's complete replacement format directly from the owned
# downstream patch; check-fex-cb-summary.py separately verifies these bytes in
# the actual staged CompileBlock. Keep the sanitizer unchanged.
patch = (ROOT / 'build/fex-compat/native-diagnostics.patch').read_text()
emitted = '\n'.join(line[1:] for line in patch.splitlines()
                    if line.startswith((' ', '+')) and not line.startswith('+++'))
literals = re.search(r'LogMan::Msg::EFmt\(((?:"(?:[^"\\]|\\.)*"\s*)+),', emitted).group(1)
summary_format = ''.join(ast.literal_eval(literal) for literal in re.findall(r'"(?:[^"\\]|\\.)*"', literals))
assert summary_format.startswith('[CB_SUMMARY] ') and summary_format.isascii()
summary_fixture = summary_format.format(16384, 4096, 12288, 75, 0x71d514f5d8, 17, 3, 0x12340000, 255, 0x12340000)

swift = os.environ.get('SWIFTC') or shutil.which('swiftc')
if not swift:
    if args.require_swift:
        raise SystemExit('FAIL --require-swift: Swift toolchain unavailable')
    print('SKIP run collector/ZIP execution: no Swift toolchain; actual-source harness is ready for CI --require-swift')
    raise SystemExit(0)

code = r'''
import Foundation
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif
@main struct Check {
    static func main() throws {
        let fm = FileManager.default
        let base = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true).resolvingSymlinksInPath()
        let documents = base.appendingPathComponent("Documents", isDirectory: true)
        let output = base.appendingPathComponent("Exports", isDirectory: true)
        try fm.createDirectory(at: documents, withIntermediateDirectories: true)
        try fm.createDirectory(at: output, withIntermediateDirectories: true)
        func checkpoint(_ text: String) { FileHandle.standardError.write(Data(("[run-diagnostics-test] " + text + "\n").utf8)) }
        func put(_ relative: String, _ text: String, root: URL? = nil) throws {
            let url = (root ?? documents).appendingPathComponent(relative)
            try fm.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            try Data(text.utf8).write(to: url)
        }
        func fails(_ label: String, _ operation: () throws -> Void) {
            do { try operation(); fatalError("accepted: " + label) } catch {}
        }
        func json(_ entries: [SteamGameDiagnostics.Entry], _ name: String) throws -> [String: Any] {
            let bytes = entries.first { $0.name == name }!.data
            return try JSONSerialization.jsonObject(with: bytes) as! [String: Any]
        }
        func text(_ entries: [SteamGameDiagnostics.Entry], _ name: String) -> String {
            String(decoding: entries.first { $0.name == name }!.data, as: UTF8.self)
        }
        let revision = String(repeating: "a", count: 40), virtualHash = String(repeating: "b", count: 64)
        let jitHash = String(repeating: "c", count: 64)
        let compactUUID = "00112233445566778899aabbccddeeff"
        let nativeUUID = "00112233-4455-6677-8899-aabbccddeeff"
        let flags = "[cs2-launch-flags-v1] pid=033c tid=0340 steam=1 condebug=1 joy=1 insecure=0 allow-third-party=0 argument-count=3 unknown-count=0 known-sequence=0,1,2 parse-complete=1 coverage=accepted-process-params"
        let cbSummary = __CB_SUMMARY_FIXTURE__
        let oldCBSummary = cbSummary.replacingOccurrences(of: "candidate_rip=", with: "candidate_rip\u{2248}")
        assert(RunDiagnostics.sanitize(oldCBSummary) == nil, "baseline non-ASCII summary must reproduce omission")
        assert(RunDiagnostics.sanitize(cbSummary) == cbSummary, "ASCII production summary lost useful counters")
        assert(RunDiagnostics.sanitize(cbSummary + " Cookie: PRIVATE_COOKIE") == nil)
        assert(RunDiagnostics.sanitize(cbSummary + " access_token=PRIVATE_TOKEN") == nil)
        let dispatch = "[self-suspend-dispatch-v1] result=captured pid=03c0 tid=03c4 dispatch=inline-submit-validated creator-tid=03c4 creator-is-current=1 job=0x7100123400 pool=0x7100234500 job-u8-15=2 pool-u32-130=0 pool-u8-159=0 pool-u8-15a=0 pool-u64-138=0x7100345600 pool-u64-140=0x7100345600 state-time=after-suspend historical-state=unmeasured frames=matched-run11-contract"
        assert(RunDiagnostics.sanitize(dispatch) == dispatch, "bounded dispatch state lost from export")
        assert(RunDiagnostics.sanitize(dispatch + " Cookie: PRIVATE_COOKIE") == nil)
        assert(RunDiagnostics.sanitize(dispatch + " access_token=PRIVATE_TOKEN") == nil)
        assert(RunDiagnostics.sanitize(dispatch + " UNKNOWN_OPAQUE_DISPATCH_PAYLOAD_1234")!.hasSuffix("[redacted-opaque-value]"))
        let provenance = "[native-build-provenance-v1] package-source=\(revision) native-uuid=\(compactUUID) packaged-uuid=\(nativeUUID) uuid-status=match virtual-source=\(virtualHash) expected-virtual=\(virtualHash) virtual-build=\(revision) virtual-status=match jit-source=\(jitHash) expected-jit=\(jitHash) jit-build=\(revision) jit-status=match compiled-code-tail-mb=512 expected-code-tail-mb=512 policy-status=match"
        let faultPrefix = "[fault-site-v1] family=exclusive tracked-rank=1 hits=42 pc=0x7c01234560 code-pe=0x71c0000000 code-rva=123456 "
        let faultRows = ["unchanged", "changed", "unverifiable"].map { faultPrefix + "cookies=" + $0 + " metadata=first-event" }
        let useful = ["[build] source=\(revision)", provenance,
            "[dynamic-memory-pressure-v1] cache-detached=151010992 entries=2430 coherent=202 physical-freed=unmeasured",
            "[allocator] event=code-buffer-capacity reserved-mb=4096 committed-mb=512 free-mb=3584",
            "[process] pid=033c parent=0020 image=cs2.exe machine=8664 status=00000000",
            "[module] pid=033c module=libarm64ecfex.dll image-size=1048576 base=0x12345678",
            "[steam-service] result=1053", flags, cbSummary]
        let privateRows = [
            "Authorization: Bearer BEARER_PRIVATE_SENTINEL",
            "refresh_token=REFRESH_PRIVATE_SENTINEL", "Set-Cookie: COOKIE_PRIVATE_SENTINEL",
            "JWT eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJQUklWQVRFIn0.c2lnbmF0dXJl",
            "row status=ready person=\"QUOTED_PRIVATE_NAME\"",
            "Connected to private-host.example.com:27015", "remote=203.0.113.7:27015",
            "remote=[2001:db8::1234]:27015", "SteamID=76561198012345678",
            #"file=C:\Users\PRIVATE_WINDOWS_USER\Documents\save.dat"#,
            "file=/Users/PRIVATE_MAC_USER/Documents/save.dat",
            #"file=C:\Steam\userdata\72345678\730\cache.dat"#,
            "[Client] PRIVATE_CHAT_NAME: PRIVATE_CHAT_BODY", "Account ID: 87654321",
            "[ALL] PRIVATE_ALL_CHAT", "say_team PRIVATE_TEAM_CHAT",
            "payload=ABCDEFGHIJKLMNOPQRSTUVWX0123456789",
            "unknown=dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
        ]
        let rejectedFaultRows = [
            "cookies=unchanged metadata=first-event", "[other-site-v1] cookies=unchanged metadata=first-event",
            faultPrefix + "cookies=REAL_COOKIE_PRIVATE_SENTINEL metadata=first-event",
            faultPrefix + "Cookie: REAL_COOKIE_PRIVATE_SENTINEL cookies=unchanged metadata=first-event",
            faultPrefix + "cookies=unchanged metadata=first-event Cookie: REAL_COOKIE_PRIVATE_SENTINEL",
            faultPrefix + "password=PASSWORD_PRIVATE_SENTINEL cookies=unchanged metadata=first-event",
            faultPrefix + "Authorization: Bearer AUTH_PRIVATE_SENTINEL cookies=unchanged metadata=first-event",
            faultPrefix + "access_token=TOKEN_PRIVATE_SENTINEL cookies=unchanged metadata=first-event"
        ]
        for row in rejectedFaultRows { assert(RunDiagnostics.sanitize(row) == nil, "secret row accepted") }
        assert(RunDiagnostics.sanitize("[unrecognized-diagnostic-marker-v1] status=ready") == "[[redacted-opaque-value]] status=ready")
        let closure = "11/12 14:53:04 [Networking] Netchan client closed unexpectedly: NETWORK_DISCONNECT_TIMEOUT"
        assert(RunDiagnostics.sanitize(closure) == closure)
        assert(RunDiagnostics.sanitize("payload=NETWORK_DISCONNECT_TIMEOUT") == "payload=[redacted-opaque-value]")
        assert(RunDiagnostics.sanitize(closure + " Cookie: PRIVATE_COOKIE") == nil)
        assert(RunDiagnostics.sanitize(closure + " access_token=PRIVATE_TOKEN") == nil)
        assert(RunDiagnostics.sanitize(closure + " UNKNOWN_CONNECTION_PAYLOAD_1234567890")!.hasSuffix("[redacted-opaque-value]"))
        let repeated = String(repeating: "[allocator] event=sample reserved-mb=4096 committed-mb=512 status=ready\n", count: 8_000)
        let main = (useful + faultRows + privateRows + rejectedFaultRows + [oldCBSummary, String(repeating: "x", count: 20_000), "non-ascii=\u{00e9}"]).joined(separator: "\n") + "\n" + repeated
        try put("madeira-log.txt", main)
        let steam = "wine/drive_c/Program Files (x86)/Steam/"
        let console = steam + "steamapps/common/Counter-Strike Global Offensive/game/csgo/console.log"
        try put(console, "11/10 12:34:56 VAC was unable to verify your game session.\n[Client] console-status=ready frame=123\n[Client] PRIVATE_CONSOLE_CHAT: PRIVATE_CONSOLE_MESSAGE\n")
        for name in ["console", "gameprocess", "service", "content", "connection"] {
            try put(steam + "logs/" + name + "_log.txt", "[Steam] component=\(name) status=ready result=0\n" + privateRows.joined(separator: "\n") + "\n")
        }
        let privateFiles = ["wine/drive_c/Program Files (x86)/Steam/config/loginusers.vdf",
            "wine/drive_c/Program Files (x86)/Steam/config/config.vdf", "wine/drive_c/Program Files (x86)/Steam/ssfn123456",
            "wine/drive_c/Program Files (x86)/Steam/userdata/72345678/config/localconfig.vdf", "arbitrary.txt"]
        for name in privateFiles { try put(name, "PRIVATE_CONFIG_CONTENT_DONT_READ:" + name + "\n") }
        let external = base.appendingPathComponent("External", isDirectory: true)
        try fm.createDirectory(at: external, withIntermediateDirectories: true)
        try put("logs/bootstrap_log.txt", "PRIVATE_EXTERNAL_LINK_CONTENT\n", root: external)
        let linked = documents.appendingPathComponent(steam + "logs/bootstrap_log.txt")
        try fm.createSymbolicLink(at: linked, withDestinationURL: external.appendingPathComponent("logs/bootstrap_log.txt"))
        let fifo = documents.appendingPathComponent(steam + "logs/cef_log.txt")
        guard mkfifo(fifo.path, 0o600) == 0 else { fatalError("could not create FIFO fixture") }
        let alternateParent = documents.appendingPathComponent("wine/drive_c/Program Files", isDirectory: true)
        try fm.createDirectory(at: alternateParent, withIntermediateDirectories: true)
        try fm.createSymbolicLink(at: alternateParent.appendingPathComponent("Steam"), withDestinationURL: external)
        let originals = try (["madeira-log.txt", console] + privateFiles).map {
            ($0, try Data(contentsOf: documents.appendingPathComponent($0)))
        }
        let info: [String: Any] = ["CFBundleShortVersionString": "1.2.3", "CFBundleVersion": "456", "MadeiraBuild": "fixture-build",
            "UnapprovedBundleField": "PRIVATE_BUNDLE_FIELD",
            "MadeiraNativeBuildProvenance": ["packageSourceRevision": revision, "virtualBuildRevision": revision,
                "jitallocatorBuildRevision": revision, "expectedVirtualSourceSHA256": virtualHash,
                "expectedJITAllocatorSourceSHA256": jitHash, "nativeImageUUID": nativeUUID,
                "expectedJITCodeTailLimitMB": 512, "unapproved": "PRIVATE_PROVENANCE_FIELD"]]
        CS2VACMarkers.shared.begin(appID: 730)
        _ = CS2VACMarkers.shared.beginTest()
        _ = CS2VACMarkers.shared.markError()
        checkpoint("collect broad/default")
        let entries = try RunDiagnostics.collect(documents: documents, bundleInfo: info,
            now: Date(timeIntervalSince1970: 1_800_000_000), uptimeNanoseconds: 424242)
        assert(Set(entries.map(\.name)).count == entries.count)
        let names = Set(entries.map(\.name))
        assert(["manifest.json", "metadata.json", "clocks-and-markers.json", "sanitized/madeira-session.log", "sanitized/cs2-console.log", "sanitized/steam-console.log", "vac/observations.json", "vac/cs2-console.json", "vac/summary.json"].allSatisfy(names.contains))
        let sanitized = text(entries, "sanitized/madeira-session.log")
        for row in useful { assert(sanitized.contains(row), "useful row lost: " + row) }
        assert(!sanitized.contains(oldCBSummary), "baseline non-ASCII summary unexpectedly exported")
        print("PASS actual RunDiagnostics sanitizer: old non-ASCII CB_SUMMARY omitted, production ASCII counters retained, secret-bearing variants still rejected")
        for row in faultRows {
            let expected = row.replacingOccurrences(of: " cookies=", with: " code-seal=")
            assert(RunDiagnostics.sanitize(row) == expected)
            assert(sanitized.contains(expected), "fault module/RVA row lost")
        }
        assert(text(entries, "sanitized/cs2-console.log").contains("VAC was unable to verify your game session."))
        assert(!text(entries, "vac/observations.json").contains("code-buffer-capacity"))
        assert(text(entries, "vac/observations.json").contains("cs2-launch-flags-v1"))
        let manifest = try json(entries, "manifest.json")
        assert(manifest["schema"] as? String == "madeira-run-diagnostics-v1")
        assert(manifest["compression"] as? String == "ZIP-method-8-raw-DEFLATE")
        let sources = manifest["sources"] as! [[String: Any]]
        let mainSource = sources.first { $0["source"] as? String == "madeira-session" }!
        assert((mainSource["rowsOmitted"] as! NSNumber).intValue > 0)
        assert((mainSource["rowsRedacted"] as! NSNumber).intValue > 0)
        assert((mainSource["overlongRowsOmitted"] as! NSNumber).intValue == 1)
        assert(sources.first { $0["source"] as? String == "steam-bootstrap" }?["state"] as? String == "unavailable-or-not-owned-regular-file")
        assert(sources.first { $0["source"] as? String == "steam-cef" }?["state"] as? String == "unavailable-or-not-owned-regular-file")
        assert(!names.contains("sanitized/steam-bootstrap.log") && !names.contains("sanitized/steam-cef.log"))
        let metadata = try json(entries, "metadata.json")
        assert(metadata["CFBundleShortVersionString"] as? String == "1.2.3")
        assert(metadata["exportAppDispatchUptimeNanoseconds"] as? String == "424242")
        assert(metadata["UnapprovedBundleField"] == nil)
        let provenanceInfo = metadata["packagedNativeBuildProvenance"] as! [String: Any]
        assert(provenanceInfo["packageSourceRevision"] as? String == revision)
        assert(provenanceInfo["nativeImageUUID"] as? String == nativeUUID && provenanceInfo["unapproved"] == nil)
        let clocks = try json(entries, "clocks-and-markers.json")
        assert(!(clocks["markers"] as! [[String: Any]]).isEmpty)
        checkpoint("export broad/default")
        var structured:[String:URL]=[:]
        for name in ["resource-failures.jsonl","resource-failures-first.jsonl","input-path.jsonl","incident-first.jsonl"] {
            for prefix in ["evidence/","evidence/previous/00112233-4455-6677-8899-AABBCCDDEEFF/"] {
                let input=base.appendingPathComponent(UUID().uuidString+".jsonl")
                try Data(("{\"schema\":\"fixture\",\"source\":\""+prefix+name+"\"}\n").utf8).write(to:input)
                structured[prefix+name]=input
            }
        }
        // Exercise recorder -> immutable snapshot -> final ZIP, not merely
        // snapshotRun's independent filename list. A resource incident must
        // not suppress this lane, and a later disconnect must not replace it.
        let firstStallName="incident-post-activation-first.jsonl"
        let currentRun="10213243-5465-7687-98A9-BACBDCEDFE0F"
        let priorRun="00112233-4455-6677-8899-AABBCCDDEEFF"
        for (run,prefix) in [(currentRun,"evidence/"),(priorRun,"evidence/previous/"+priorRun+"/")] {
            let store=try RunEvidenceStore(root:base.appendingPathComponent("recordings"),runID:run)
            store.record("timeline",["event":"resource-failure-before-activation"])
            store.incident("prelaunch-loader-wait")
            store.incident("resource-admission-failure")
            store.record("timeline",["event":"loader-owned-address-wait","abi":32,"owner":"0x7200310000","lease":7,"fixture":"Run30-current-process"])
            store.record("timeline",["event":"loader-lock-timeout","abi":32,"ownerTID":"0214","waiterTID":"009c"])
            store.incident("prelaunch-wow64-loader-wait")
            store.record("timeline",["event":"Steam-UI-progress","fixture":"stalled-before-prompt"])
            store.incident("prelaunch-UI-stall")
            store.record("timeline",["event":"prelaunch-UI-address-wait","fixture":"producer-without-loader-owner"])
            store.incident("prelaunch-UI-wait-detail")
            let uiFirst=try Data(contentsOf:store.directory.appendingPathComponent("incident-prelaunch-ui-first.jsonl"))
            let wowFirst=try Data(contentsOf:store.directory.appendingPathComponent("incident-prelaunch-wow64-first.jsonl"))
            store.record("timeline",["event":"remote-activated"])
            store.record("thread-frame-memory",["event":"main-progress","fixture":"first-remote-stall"])
            store.incident("post-activation-frame-stall")
            let prelaunch=try Data(contentsOf:store.directory.appendingPathComponent("incident-prelaunch-first.jsonl"))
            let captured=try Data(contentsOf:store.directory.appendingPathComponent(firstStallName))
            store.record("timeline",["event":"later-disconnect"])
            store.incident("disconnect-timeout")
            let afterDisconnect=try Data(contentsOf:store.directory.appendingPathComponent(firstStallName))
            assert(captured==afterDisconnect,"later disconnect replaced the dedicated first stall")
            try store.checkpoint()
            let snapshot=try RunEvidenceStore.snapshotRun(store.directory,destination:base.appendingPathComponent("snapshot-"+run),hostRunning:run==currentRun)
            guard let file=snapshot[firstStallName] else{fatalError("first stall missing from recorder snapshot")}
            structured[prefix+firstStallName]=file
            structured[prefix+"incident-prelaunch-first.jsonl"]=snapshot["incident-prelaunch-first.jsonl"]!
            let preservedPrelaunch=try Data(contentsOf:snapshot["incident-prelaunch-first.jsonl"]!)
            assert(prelaunch==preservedPrelaunch)
            let wowSnapshot=snapshot["incident-prelaunch-wow64-first.jsonl"]!
            let wowBytes=try Data(contentsOf:wowSnapshot)
            assert(wowFirst==wowBytes && wowBytes.count<=128<<10)
            structured[prefix+"incident-prelaunch-wow64-first.jsonl"]=wowSnapshot
            let uiSnapshot=snapshot["incident-prelaunch-ui-first.jsonl"]!
            let uiSnapshotBytes=try Data(contentsOf:uiSnapshot);assert(uiFirst==uiSnapshotBytes && uiSnapshotBytes.count<=128<<10)
            structured[prefix+"incident-prelaunch-ui-first.jsonl"]=uiSnapshot
        }
        var finalCalls=0
        let archive = try RunDiagnostics.export(documents: documents, temporaryDirectory: output, bundleInfo: info, evidenceFiles:structured,finalGraphics:{
            finalCalls+=1
            var w=[UInt64](repeating:0,count:48);w[0]=1;w[1]=14;w[9]=77;w[11]=77
            return RunEvidenceSchema.graphicsExport(w,count:1,stats:[1,9,0,0,200,77,1,1,0],runID:currentRun,begin:100,end:200)
        })
        assert(finalCalls==1)
        // Small line/byte quotas must retain both provenance/start and the
        // recent failure end, with explicit omissions in the manifest.
        let boundedDocs = base.appendingPathComponent("BoundedDocuments", isDirectory: true)
        try fm.createDirectory(at: boundedDocs, withIntermediateDirectories: true)
        let boundedBody = "[allocator] STARTUP_ROW_PRESENT status=ready\n" + String(repeating: "[allocator] sample=ready\n", count: 2_000) + "[process] RECENT_END_PRESENT status=failed\n"
        try put("madeira-log.txt", boundedBody, root: boundedDocs)
        var bounded = RunDiagnostics.Limits()
        bounded.mainBytes = 4096; bounded.consoleBytes = 1024; bounded.steamBytes = 1024
        bounded.totalBytes = 256 << 10; bounded.lines = 4; bounded.lineBytes = 4096
        checkpoint("collect startup/recent four-row budget")
        let rejectedTail = try RunDiagnostics.export(documents:boundedDocs,temporaryDirectory:output,limits:bounded,finalGraphics:{Data(repeating:65,count:257<<10)})
        let limited = try RunDiagnostics.collect(documents: boundedDocs, limits: bounded)
        let limitedText = text(limited, "sanitized/madeira-session.log")
        assert(limitedText.contains("STARTUP_ROW_PRESENT") && limitedText.contains("RECENT_END_PRESENT"))
        let limitedManifest = try json(limited, "manifest.json")
        let limitedMain = (limitedManifest["sources"] as! [[String: Any]]).first { $0["source"] as? String == "madeira-session" }!
        assert(limitedMain["sourceByteTruncated"] as? Bool == true)
        assert(limitedMain["lineBudgetReached"] as? Bool == true)
        assert((limitedMain["capturedSourceBytes"] as! NSNumber).intValue <= bounded.mainBytes)
        assert(limited.reduce(0) { $0 + $1.data.count } <= bounded.totalBytes)
        assert(text(limited, "vac/manifest.json").contains("rawLogBodies"))
        var priority = RunDiagnostics.Limits()
        priority.mainBytes = 256 << 10; priority.consoleBytes = 1024; priority.steamBytes = 1024; priority.totalBytes = 256 << 10
        checkpoint("collect typed VAC priority under total budget")
        let prioritized = try RunDiagnostics.collect(documents: documents, limits: priority)
        let priorityManifest = try json(prioritized, "manifest.json")
        assert(priorityManifest["typedVACSnapshot"] as? String == "included-separate-bounded-typed-snapshot")
        assert(["vac/manifest.json", "vac/observations.json", "vac/cs2-console.json", "vac/summary.json", "vac/README.txt"].allSatisfy { wanted in prioritized.contains { $0.name == wanted } })
        assert(prioritized.reduce(0) { $0 + $1.data.count } <= priority.totalBytes)
        // Cancellation observes only this request's private destination after
        // its first compressed member wrote bytes. Its sibling is retained.
        let cancelRoot = base.appendingPathComponent("CancelExports", isDirectory: true)
        let keep = cancelRoot.appendingPathComponent("unrelated/keep.txt")
        try fm.createDirectory(at: keep.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data("unrelated-kept".utf8).write(to: keep)
        var observedArchiveBytes = false
        let stop: () -> Bool = {
            for name in (try? fm.contentsOfDirectory(atPath: cancelRoot.path)) ?? [] where name.hasPrefix("madeira-run-diagnostics-") {
                let file = cancelRoot.appendingPathComponent(name).appendingPathComponent("Madeira-Run-Diagnostics.zip")
                if let size = try? file.resourceValues(forKeys: [.fileSizeKey]).fileSize, size > 0 {
                    observedArchiveBytes = true; return true
                }
            }
            return false
        }
        checkpoint("cancel after first ZIP member")
        do {
            _ = try RunDiagnostics.export(documents: documents, temporaryDirectory: cancelRoot, cancelled: stop)
            fatalError("cancelled archive was returned")
        } catch RunDiagnostics.Failure.cancelled {}
        assert(observedArchiveBytes)
        assert(try fm.contentsOfDirectory(atPath: cancelRoot.path) == ["unrelated"])
        assert(try Data(contentsOf: keep) == Data("unrelated-kept".utf8))
        let retry = try RunDiagnostics.export(documents: documents, temporaryDirectory: cancelRoot, bundleInfo: info)
        let noOutput = base.appendingPathComponent("not-a-directory")
        try Data("write-failure-input-kept".utf8).write(to: noOutput)
        fails("unavailable output directory") { _ = try RunDiagnostics.export(documents: documents, temporaryDirectory: noOutput) }
        assert(try Data(contentsOf: noOutput) == Data("write-failure-input-kept".utf8))
        let unavailableRoot = base.appendingPathComponent("UnavailableExports", isDirectory: true)
        try fm.createDirectory(at: unavailableRoot, withIntermediateDirectories: true)
        fails("unavailable Documents") { _ = try RunDiagnostics.export(documents: base.appendingPathComponent("missing-documents"), temporaryDirectory: unavailableRoot) }
        assert(try fm.contentsOfDirectory(atPath: unavailableRoot.path).isEmpty)
        let docsLink = base.appendingPathComponent("LinkedDocuments")
        try fm.createSymbolicLink(at: docsLink, withDestinationURL: documents)
        fails("linked Documents root") { _ = try RunDiagnostics.collect(documents: docsLink) }
        for (name, bytes) in originals { assert(try Data(contentsOf: documents.appendingPathComponent(name)) == bytes) }
        assert(try fm.destinationOfSymbolicLink(atPath: linked.path) == external.appendingPathComponent("logs/bootstrap_log.txt").path)
        let result: [String: Any] = ["archive": archive.path, "retry": retry.path,"rejectedTail":rejectedTail.path, "totalUncompressed": entries.reduce(0) { $0 + $1.data.count }]
        try JSONSerialization.data(withJSONObject: result, options: [.sortedKeys]).write(to: base.appendingPathComponent("result.json"))
        print("PASS actual run diagnostics: broad runtime/real console/Steam retention, fixed-source nofollow reads, metadata clocks and typed VAC, bounded startup/recent evidence, cancellation cleanup/retry, input preservation")
    }
}
'''
code = code.replace('__CB_SUMMARY_FIXTURE__', json.dumps(summary_fixture))
# Foundation throwing reads must be evaluated before assert's autoclosure.
replacements = {
    'assert(try fm.contentsOfDirectory(atPath: cancelRoot.path) == ["unrelated"])': 'let cancelRemaining = try fm.contentsOfDirectory(atPath: cancelRoot.path); assert(cancelRemaining == ["unrelated"])',
    'assert(try Data(contentsOf: keep) == Data("unrelated-kept".utf8))': 'let kept = try Data(contentsOf: keep); assert(kept == Data("unrelated-kept".utf8))',
    'assert(try Data(contentsOf: noOutput) == Data("write-failure-input-kept".utf8))': 'let keptOutput = try Data(contentsOf: noOutput); assert(keptOutput == Data("write-failure-input-kept".utf8))',
    'assert(try fm.contentsOfDirectory(atPath: unavailableRoot.path).isEmpty)': 'let unavailableRemaining = try fm.contentsOfDirectory(atPath: unavailableRoot.path); assert(unavailableRemaining.isEmpty)',
    'for (name, bytes) in originals { assert(try Data(contentsOf: documents.appendingPathComponent(name)) == bytes) }': 'for (name, bytes) in originals { let actual = try Data(contentsOf: documents.appendingPathComponent(name)); assert(actual == bytes) }',
    'assert(try fm.destinationOfSymbolicLink(atPath: linked.path) == external.appendingPathComponent("logs/bootstrap_log.txt").path)': 'let linkTarget = try fm.destinationOfSymbolicLink(atPath: linked.path); assert(linkTarget == external.appendingPathComponent("logs/bootstrap_log.txt").path)',
}
for before, after in replacements.items():
    assert before in code
    code = code.replace(before, after)

with tempfile.TemporaryDirectory(prefix='madeira-run-export-') as temporary:
    p = Path(temporary).resolve()
    if os.uname().sysname != 'Darwin':
        (p / 'module.modulemap').write_text('module zlib [system] { header "/usr/include/zlib.h" export * link "z" }')
    (p / 'Writer.swift').write_text('import Foundation\nimport zlib\nenum LibraryError: Error { case message(String) }\n' + writer)
    (p / 'Check.swift').write_text(code)
    executable = p / 'check'
    subprocess.run([swift, '-swift-version', '5', '-parse-as-library', '-I', str(p),
                    str(ROOT / 'app/Madeira/CS2VACMarkers.swift'), str(ROOT / 'app/Madeira/SteamGameDiagnostics.swift'),
                    str(ROOT / 'app/Madeira/RunEvidence.swift'),
                    str(ROOT / 'app/Madeira/RunDiagnostics.swift'), str(p / 'Writer.swift'), str(p / 'Check.swift'), '-o', str(executable)], check=True)
    subprocess.run([str(executable), str(p)], check=True, timeout=180)
    result = json.loads((p / 'result.json').read_text())
    private = ['BEARER_PRIVATE_SENTINEL', 'REFRESH_PRIVATE_SENTINEL', 'COOKIE_PRIVATE_SENTINEL',
               'eyJhbGciOiJIUzI1NiJ9', 'QUOTED_PRIVATE_NAME', 'private-host.example.com', '203.0.113.7',
               '2001:db8::1234', '76561198012345678', 'PRIVATE_WINDOWS_USER', 'PRIVATE_MAC_USER', '72345678', '87654321',
               'PRIVATE_CHAT_NAME', 'PRIVATE_CHAT_BODY', 'PRIVATE_CONSOLE_CHAT', 'PRIVATE_CONSOLE_MESSAGE',
               'PRIVATE_ALL_CHAT', 'PRIVATE_TEAM_CHAT', 'ABCDEFGHIJKLMNOPQRSTUVWX0123456789', 'd' * 64,
               'PRIVATE_CONFIG_CONTENT_DONT_READ', 'PRIVATE_EXTERNAL_LINK_CONTENT', 'PRIVATE_BUNDLE_FIELD', 'PRIVATE_PROVENANCE_FIELD']
    with zipfile.ZipFile(result['rejectedTail']) as rejected:
        assert 'evidence/graphics-export-tail.jsonl' not in rejected.namelist()
        assert json.loads(rejected.read('manifest.json'))['finalGraphicsState']=='unavailable-or-budget-rejected'
        assert sum(x.file_size for x in rejected.infolist()) <= 256<<10
    for filename in ['archive', 'retry']:
        path = Path(result[filename])
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
        with zipfile.ZipFile(path) as archive:
            assert archive.testzip() is None
            if filename == 'archive':
                final=[json.loads(line) for line in archive.read('evidence/graphics-export-tail.jsonl').splitlines()]
                assert final[0]['policy']=='final-owned-native-graphics-v1' and final[0]['endNS']=='200'
                assert final[1]['outOfMemoryResults']==77
                assert json.loads(archive.read('manifest.json'))['finalGraphicsState']=='included-independent-final-cutoff'
                for prefix in ['evidence/','evidence/previous/00112233-4455-6677-8899-AABBCCDDEEFF/']:
                    for name in ['resource-failures.jsonl','resource-failures-first.jsonl','input-path.jsonl','incident-first.jsonl']:
                        assert json.loads(archive.read(prefix+name))['source']==prefix+name
                for run, prefix in [('10213243-5465-7687-98A9-BACBDCEDFE0F', 'evidence/'),
                                    ('00112233-4455-6677-8899-AABBCCDDEEFF', 'evidence/previous/00112233-4455-6677-8899-AABBCCDDEEFF/')]:
                    prelaunch = prefix + 'incident-prelaunch-first.jsonl'
                    assert prelaunch in archive.namelist()
                    early = [json.loads(line) for line in archive.read(prelaunch).splitlines()]
                    assert early and all(row['runID'] == run for row in early)
                    assert not any(row.get('event') == 'remote-activated' for row in early)
                    wow = prefix + 'incident-prelaunch-wow64-first.jsonl'
                    wow_records = [json.loads(line) for line in archive.read(wow).splitlines()]
                    assert wow_records and all(row['runID'] == run for row in wow_records)
                    assert any(row.get('event') == 'loader-owned-address-wait' for row in wow_records)
                    assert not any(row.get('event') in ('remote-activated','later-disconnect') for row in wow_records)
                    wow_source = next(row for row in json.loads(archive.read('manifest.json'))['sources'] if row['source'] == wow)
                    assert wow_source['bytes'] == len(archive.read(wow)) <= 128<<10
                    ui = prefix + 'incident-prelaunch-ui-first.jsonl'
                    ui_records = [json.loads(line) for line in archive.read(ui).splitlines()]
                    assert ui_records and all(row['runID'] == run for row in ui_records)
                    assert any(row.get('event') == 'prelaunch-UI-address-wait' for row in ui_records)
                    assert not any(row.get('event') == 'later-disconnect' for row in ui_records)
                    ui_source = next(row for row in json.loads(archive.read('manifest.json'))['sources'] if row['source'] == ui)
                    assert ui_source['bytes'] == len(archive.read(ui)) <= 128<<10
                    name = prefix + 'incident-post-activation-first.jsonl'
                    assert name in archive.namelist(), 'dedicated first stall omitted by final ZIP exporter'
                    records = [json.loads(line) for line in archive.read(name).splitlines()]
                    assert records and all(row['runID'] == run for row in records)
                    events = {row['event'] for row in records}
                    assert {'resource-failure-before-activation', 'remote-activated', 'main-progress'} <= events
                    assert 'later-disconnect' not in events
                    sources = json.loads(archive.read('manifest.json'))['sources']
                    item = next(row for row in sources if row['source'] == name)
                    assert item['state'] == 'private-typed-recorder-snapshot'
                    assert item['bytes'] == len(archive.read(name))
            assert all(item.compress_type == zipfile.ZIP_DEFLATED for item in archive.infolist())
            assert all(not name.startswith('/') and '..' not in name.split('/') for name in archive.namelist())
            body = b'\n'.join(archive.read(name) for name in archive.namelist()).decode()
            for secret in private:
                assert secret not in body, 'Private fixture leaked: ' + secret
            assert 'event=code-buffer-capacity' in archive.read('sanitized/madeira-session.log').decode()
            assert 'libarm64ecfex.dll' in archive.read('sanitized/madeira-session.log').decode()
            assert summary_fixture in archive.read('sanitized/madeira-session.log').decode()
            assert 'VAC was unable to verify your game session.' in archive.read('sanitized/cs2-console.log').decode()
            assert len(archive.read('vac/observations.json')) > 2
            main = archive.getinfo('sanitized/madeira-session.log')
            assert main.compress_size < main.file_size // 10, 'Repetitive runtime log was not compressed'
            manifest = json.loads(archive.read('manifest.json'))
            assert manifest['schema'] == 'madeira-run-diagnostics-v1'
            assert manifest['typedVACSnapshot'] == 'included-separate-bounded-typed-snapshot'
            assert not any('config/' in name or 'ssfn' in name for name in archive.namelist())
    print('PASS recorder -> snapshot -> final ZIP/manifest: resource-before-activation and later disconnect preserve the dedicated first stall; current/preceding run identities stay separate')
    print('PASS Python run ZIP readback: actual method8 compression, private fixtures absent, broad and typed diagnostics retained, private output permissions and cancellation retry archive valid')
