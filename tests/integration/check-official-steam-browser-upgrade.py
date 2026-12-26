#!/usr/bin/env python3
"""Real Swift pre-Wine upgrade: old debug.log -> verified rebuild -> quiet reuse.

Only the download transport is injected, returning fresh owned copies of actual
pinned archives. Core, sizes, hashes, ZIP parsing, architectures, ownership,
commit, retained-tree validation and subsequent reuse are production code.
With --core-file the installed path is atomically replaced in an owned fixture.
Production CryptoKit, launch preparation and environment export run again. The
optional --bridge-dir supplies the actual compiled bridge and manifest. Otherwise
a non-executable metadata fixture exercises the Swift installer.
No Steam account, installed games or Wine/iOS process is used by this harness.
The logging probe executes the staged native NtCreateFile body with real POSIX
file operations; it is a source-handler control, not an on-device claim.
"""
from pathlib import Path
import argparse,hashlib,importlib.util,json,os,re,shutil,struct,subprocess,tempfile,urllib.request,zipfile
ROOT=Path(__file__).resolve().parents[2]
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--download-official',action='store_true')
parser.add_argument('--core-file',type=Path,help='Verified December Valve core from the official package')
parser.add_argument('--prior-core-file',type=Path,help='Original December 16 core for a same-length replacement')
parser.add_argument('--bridge-dir',type=Path,help='Directory with the compiled bridge DLL and its build manifest')
args=parser.parse_args()
if args.bridge_dir and not args.core_file:parser.error('--bridge-dir requires --core-file')
december_hash='48e1c6a1e8e5384186a8c8e43e1b3149cb5a82995425e8caca20a2aff316fb4e'
december22_hash='7e67a057197d076402351e4ab3990fb8e5826cc15acd3f310c127153344fdb63'
if args.prior_core_file and not args.core_file:parser.error('--prior-core-file requires --core-file')
current_hash=december22_hash if args.prior_core_file else december_hash
for component,expected in [(args.prior_core_file,december_hash),(args.core_file,current_hash)]:
 if component:
  assert component.stat().st_size==1_681_560
  assert hashlib.sha256(component.read_bytes()).hexdigest()==expected
if not args.download_official:parser.error('--download-official required; no implicit network')
assert os.uname().sysname=='Darwin' and shutil.which('swiftc'),'macOS Swift/CryptoKit required'
source=(ROOT/'app/Madeira/SteamBrowserRuntime.swift').read_text()
packages=[(name,int(size.replace('_','')),digest) for name,size,digest in re.findall(
 r'Package\(file: "([A-Za-z0-9_.-]+)", bytes: ([0-9_]+),\s*sha256: "([0-9a-f]{64})"',source)]
assert len(packages)==3
core=('bins_win64.zip.1f91da2609327de9658146b01307e89a13cc1ef8',64_309_479,
      'f34b0d5924d0cca4c81775ed2fef0aee1ca060e2daa5c24270711267786c0236')
core_image_sha=re.search(r'coreSHA256: "([0-9a-f]{64})"',source).group(1)
cache=Path(os.environ['MADEIRA_VALVE_ARCHIVE_CACHE']);cache.mkdir(parents=True,exist_ok=True)
def digest_file(file):
 state=hashlib.sha256()
 with file.open('rb') as stream:
  while chunk:=stream.read(1024*1024):state.update(chunk)
 return state.hexdigest()
for name,size,digest in [*packages,core]:
 file=cache/name
 if not file.is_file():
  url='https://client-update.akamai.steamstatic.com/'+name
  with urllib.request.urlopen(urllib.request.Request(url,headers={'Accept-Encoding':'identity'}),timeout=90) as response:
   assert response.status==200 and response.url==url
   data=response.read(size+1)
  assert len(data)==size and hashlib.sha256(data).hexdigest()==digest
  file.write_bytes(data)
 assert file.stat().st_size==size and digest_file(file)==digest
spec=importlib.util.spec_from_file_location('official_archive',ROOT/'tests/integration/htmlipc/official_archive.py')
archive_policy=importlib.util.module_from_spec(spec);spec.loader.exec_module(archive_policy)
core_bytes=None
with zipfile.ZipFile(cache/core[0]) as archive:
 for entry,path in archive_policy.validated_members(archive):
  if path.as_posix().lower()=='bin/chromehtml.dll':
   assert core_bytes is None;core_bytes=archive.read(entry)
assert core_bytes and hashlib.sha256(core_bytes).hexdigest()==core_image_sha
nt=struct.unpack_from('<I',core_bytes,0x3c)[0];assert struct.unpack_from('<H',core_bytes,nt+4)[0]==0x8664
runtime=(ROOT/'app/Madeira/SteamRuntime.swift').read_text();first=runtime.index('enum SteamRuntimeFiles {');last=runtime.index('\n#if canImport(CryptoKit)',first)
files='import Foundation\nimport zlib\n'+runtime[first:last]
main=r'''
import Foundation
import CryptoKit
@main struct UpgradeProbe {
 @MainActor static func main() async throws {
  typealias B=SteamBrowserRuntimeFiles
  typealias F=SteamNativeBrowserLaunchFiles
  let fm=FileManager.default,base=URL(fileURLWithPath:CommandLine.arguments[1],isDirectory:true).resolvingSymlinksInPath()
  let drive=base.appendingPathComponent("drive_c",isDirectory:true)
  let steam=drive.appendingPathComponent("Program Files (x86)/Steam",isDirectory:true)
  try fm.createDirectory(at:drive.appendingPathComponent("windows/system32"),withIntermediateDirectories:true)
  try fm.createDirectory(at:steam.appendingPathComponent("bin"),withIntermediateDirectories:true)
  let core=steam.appendingPathComponent("bin/chromehtml.dll")
  try fm.copyItem(at:base.appendingPathComponent("core.dll"),to:core)
  let protected=["config/loginusers.vdf","userdata/account/config/localconfig.vdf","steamapps/appmanifest_730.acf","steamapps/common/Counter-Strike Global Offensive/game/bin/win64/cs2.exe"]
  for name in protected {let file=steam.appendingPathComponent(name);try fm.createDirectory(at:file.deletingLastPathComponent(),withIntermediateDirectories:true);try Data(("keep fixture:"+name).utf8).write(to:file)}
  let compat=try F.compatRoot(drive:drive,idle:{true})
  var calls:[String]=[],reports:[String]=[]
  func copyArchive(_ package:B.Package) throws -> URL {
   calls.append(package.file)
   let result=base.appendingPathComponent("transfer-"+UUID().uuidString+".zip")
   try fm.copyItem(at:base.appendingPathComponent(package.file),to:result)
   return result
  }
  func prepare(_ transport:@escaping (B.Package) async throws -> URL) async throws -> B.Prepared {
   try await SteamBrowserRuntime.prepare(cacheBase:compat,steamRoot:steam,chromeHTML:core,idle:{true},progress:{reports.append($0)},download:transport)
  }
  let first=try await prepare({try copyArchive($0)})
  assert(calls==B.official.packages.map(\.file) && !SteamBrowserRuntime.busy)
  let final=first.browserRoot.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
  let owner=final.deletingLastPathComponent()
  let manifestBytes=try Data(contentsOf:final.appendingPathComponent(B.completion))
  let manifest=try JSONDecoder().decode(B.Manifest.self,from:manifestBytes)
  assert(manifest.files.count==80)
  // Compare a real Steam replacement at the same pathname against the
  // already committed cache. The original package pin owns the manifest
  // even when a different compatible core owns the calling process.
  let update=base.appendingPathComponent("current.dll")
  if fm.fileExists(atPath:update.path) {
   let updatedBytes=try Data(contentsOf:update)
   let expected="DECEMBER_HASH"
   assert(B.machine(updatedBytes)==0x8664)
   let metadata=final.appendingPathComponent(B.completion)
   let inode=try fm.attributesOfItem(atPath:metadata.path)[.systemFileNumber] as! NSNumber
   let prior=base.appendingPathComponent("prior.dll")
   if fm.fileExists(atPath:prior.path) {
    let priorBytes=try Data(contentsOf:prior)
    assert(priorBytes.count==updatedBytes.count && priorBytes != updatedBytes)
    try priorBytes.write(to:core,options:.atomic)
    calls.removeAll();reports.removeAll()
    _=try await prepare({_ in fatalError("prior signed update attempted a cache download")})
    assert(try SteamBrowserRuntime.hash(core)=="PRIOR_HASH")
    assert(reports.contains{$0.contains("phase=reuse") && $0.contains("action=verified records=80")})
    assert(calls.isEmpty)
   }
   _=try core.resourceValues(forKeys:[.fileSizeKey])
   try updatedBytes.write(to:core,options:.atomic)
   assert(try B.compatibleCoreSHA256(core,steamRoot:steam,recipe:B.official,digest:SteamBrowserRuntime.hash)==expected)
   calls.removeAll();reports.removeAll()
   let accepted=try await prepare({_ in fatalError("updating ChromeHTML must not download an unchanged cache")})
   assert(accepted.helper.standardizedFileURL.path==first.helper.standardizedFileURL.path)
   assert(accepted.coreSHA256==B.official.coreSHA256)
   assert(reports.contains{$0.contains("phase=reuse") && $0.contains("action=verified records=80")})
   assert(try Data(contentsOf:metadata)==manifestBytes)
   // Reject a same-size, same-architecture, different-content test copy.
   // The downloaded source is always read-only and no PE is ever executed.
   var different=updatedBytes
   different[different.count-1]^=1
   try different.write(to:core,options:.atomic)
   reports.removeAll()
   do {
    _=try await prepare({_ in fatalError("unrecognized core reached transport")})
    fatalError("different core was admitted")
   } catch let issue as B.CoreIssue {
    assert(issue.reason == .unsupportedProfile && issue.bytes==updatedBytes.count)
    assert(issue.machine==0x8664 && issue.sha256 != expected)
    assert(try SteamBrowserRuntime.hash(core)==issue.sha256)
   }
   assert(reports.contains{$0.contains("cache-enumeration=not-started")})
   assert(!reports.contains{$0.contains("phase=reuse") || $0.contains("phase=download")})
   assert(try Data(contentsOf:metadata)==manifestBytes)
   assert(!SteamBrowserRuntime.busy)
   try updatedBytes.write(to:core,options:.atomic)
   let after=try fm.attributesOfItem(atPath:metadata.path)[.systemFileNumber] as! NSNumber
   assert(after==inode && calls.isEmpty)
   print("PASS official core replacement with CryptoKit, immutable 80-record reuse, zero downloads and rejection before enumeration on a single-byte difference")
  }
  let legacyLog=first.browserRoot.appendingPathComponent("debug.log"),legacyBytes=Data("legacy helper log fixture\n".utf8)
  try legacyBytes.write(to:legacyLog)
  func retained() throws -> Set<String> {Set(try fm.contentsOfDirectory(atPath:owner.path).filter{$0.hasPrefix(".retained-")})}
  let interrupted=owner.appendingPathComponent(".stage-interrupted-before-upgrade",isDirectory:true)
  try fm.createDirectory(at:interrupted,withIntermediateDirectories:false)
  try Data("retain interrupted owner fixture".utf8).write(to:interrupted.appendingPathComponent("partial"))
  func stages() throws -> Set<String> {Set(try fm.contentsOfDirectory(atPath:owner.path).filter{$0.hasPrefix(".stage-")})}
  let beforeRetained=try retained(),beforeStages=try stages()
  func unchangedOld() throws {
   assert(try Data(contentsOf:legacyLog)==legacyBytes)
   assert(try Data(contentsOf:final.appendingPathComponent(B.completion))==manifestBytes)
   try B.validateTree(final,recipe:B.official,records:manifest.files,extraFiles:[B.completion,B.official.prefix+"debug.log"],digest:SteamBrowserRuntime.hash)
   assert(try retained()==beforeRetained && stages()==beforeStages)
   assert(!SteamBrowserRuntime.busy)
  }
  calls.removeAll();reports.removeAll()
  var failedRequests=0
  do {_=try await prepare({_ in failedRequests+=1;throw NSError(domain:NSURLErrorDomain,code:NSURLErrorNetworkConnectionLost)});fatalError("failed transport accepted")}catch{}
  assert(failedRequests==1);try unchangedOld()
  calls.removeAll();var cancellationRequests=0
  let cancelled=Task { @MainActor in
   try await prepare({package in
    cancellationRequests+=1
    if cancellationRequests==2 {withUnsafeCurrentTask{$0?.cancel()};throw CancellationError()}
    return try copyArchive(package)
   })
  }
  do {_=try await cancelled.value;fatalError("cancelled rebuild accepted")}catch is CancellationError{}catch{fatalError("unexpected cancellation error type")}
  assert(cancellationRequests==2);try unchangedOld()
  calls.removeAll()
  do {_=try await prepare({package in
    let file=try copyArchive(package),handle=try FileHandle(forUpdating:file);defer{try?handle.close()}
    let old=try handle.read(upToCount:1)![0];try handle.seek(toOffset:0);try handle.write(contentsOf:Data([old^1]));return file
   });fatalError("altered transport archive accepted")}catch let issue as B.ValidationIssue{assert(issue.reason == .archiveHash)}catch{fatalError("wrong altered-archive predicate")}
  assert(calls.count==1);try unchangedOld()
  calls.removeAll();reports.removeAll()
  let rebuilt=try await prepare({try copyArchive($0)})
  assert(calls==B.official.packages.map(\.file))
  assert(reports.contains{$0.contains("phase=reuse reason=unexpected-file") && $0.contains("relative="+B.official.prefix+"debug.log")})
  _=try B.validate(final,recipe:B.official,digest:SteamBrowserRuntime.hash)
  assert(!fm.fileExists(atPath:rebuilt.browserRoot.appendingPathComponent("debug.log").path))
  let newRetained=try retained().subtracting(beforeRetained);assert(newRetained.count==1)
  let old=owner.appendingPathComponent(newRetained.first!,isDirectory:true)
  assert(try Data(contentsOf:old.appendingPathComponent(B.official.prefix+"debug.log"))==legacyBytes)
  assert(try Data(contentsOf:old.appendingPathComponent(B.completion))==manifestBytes)
  try B.validateTree(old,recipe:B.official,records:manifest.files,extraFiles:[B.completion,B.official.prefix+"debug.log"],digest:SteamBrowserRuntime.hash)
  assert(F.prepareMutableLogs(drive:drive,idle:{true}))
  let output=compat.appendingPathComponent(F.logRootName+"/debug.log")
  let image=try F.windowsPath(rebuilt.helper,drive:drive),directory=try F.windowsPath(rebuilt.browserRoot,drive:drive)
  let process=Process();process.executableURL=base.appendingPathComponent("native-log-open")
  process.arguments=["write","\\??\\"+directory+"\\debug.log",image,directory]
  var env=ProcessInfo.processInfo.environment;env["MADEIRA_TEST_HOST_LOG"]=output.path;process.environment=env
  try process.run();process.waitUntilExit();assert(process.terminationStatus==0)
  assert(fm.fileExists(atPath:output.path))
  calls.removeAll();reports.removeAll()
  let reused=try await prepare({_ in fatalError("verified second launch attempted download")})
  assert(calls.isEmpty && reused.recipe==B.official.id)
  assert(reports.contains{$0.contains("phase=reuse") && $0.contains("action=verified records=80")})
  assert(!fm.fileExists(atPath:reused.browserRoot.appendingPathComponent("debug.log").path))
  _=try B.validate(final,recipe:B.official,digest:SteamBrowserRuntime.hash)
  if fm.fileExists(atPath:update.path) {
   // Drive the app's pre-Wine coordinator, including a second launch.
   // The launcher need only exist for location resolution. No executable
   // is loaded and the export is directed to an owned environment.
   try Data("owned launcher pathname fixture".utf8).write(to:steam.appendingPathComponent("steam.exe"))
   let resources=base.appendingPathComponent("Resources",isDirectory:true)
   let (_,expected)=try F.bundle(resources,digest:SteamBrowserRuntime.hash)
   let installed=drive.appendingPathComponent("windows/system32/"+F.bridgeName)
   for attempt in 0..<2 {
    reports.removeAll()
    let task=try SteamNativeBrowserLaunch.shared.begin(drive:drive,resourceRoot:resources,idle:{true},progress:{reports.append($0)})
    let launch=try await task.value
    assert(!SteamNativeBrowserLaunch.shared.busy && !SteamBrowserRuntime.busy)
    assert(reports.contains{$0.contains("phase=reuse") && $0.contains("action=verified records=80")})
    assert(!reports.contains{$0.contains("phase=download")})
    assert(reports.contains{$0.contains("phase=bridge-paths result=verified")})
    assert(reports.contains{$0.contains("phase=bridge-copy result=written")} == (attempt==0))
    try F.verify(installed,fingerprint:expected.fingerprint,digest:SteamBrowserRuntime.hash)
    let stampURL=drive.appendingPathComponent("windows/system32/"+F.stampName)
    let stamp=try JSONDecoder().decode(F.Stamp.self,from:Data(contentsOf:stampURL))
    assert(stamp.owner=="org.madeira.NativeSteamBrowserBridge/v1")
    assert(stamp.installed==launch.bridge && stamp.pending==nil)
    var environment=["MADEIRA_ENV_LOCKED":"existing"]
    try F.export(native:true,prepared:launch,get:{environment[$0]},set:{environment[$0]=$1;return true},unset:{environment[$0]=nil})
    assert(environment["MADEIRA_NATIVE_STEAM_LAUNCH"]=="1")
    assert(environment["MADEIRA_HTMLIPC_HELPER"]==F.nativeCache+"\\steamwebhelper.exe")
    assert(environment["MADEIRA_HTMLIPC_CACHE_DIR"]==F.nativeCache)
    assert(try SteamBrowserRuntime.hash(core)=="DECEMBER_HASH")
   }
   print("PASS production pre-Wine begin, launch-path resolution, owned bridge install and reuse, fingerprint readback and native Steam environment export")
  }
  for name in protected {assert(try Data(contentsOf:steam.appendingPathComponent(name))==Data(("keep fixture:"+name).utf8))}
  assert(try stages()==beforeStages)
  assert(try Data(contentsOf:interrupted.appendingPathComponent("partial"))==Data("retain interrupted owner fixture".utf8))
  print("PASS production prepare genuine upgrade: exact core+3 authentic archives, failures/cancellation/tamper preserve old 80-record cache; successful rebuild retains original log/tree; native source-handler log write stays outside; next launch performs zero downloads and strict reuse succeeds. No Wine/iOS session or CS2 launch claimed.")
 }
}
'''
main=main.replace('assert(try ','assert(try! ').replace('DECEMBER_HASH',current_hash).replace('PRIOR_HASH',december_hash)
with tempfile.TemporaryDirectory(prefix='madeira-official-upgrade-') as folder:
 p=Path(folder)
 for name,_,_ in packages:os.link(cache/name,p/name)
 (p/'core.dll').write_bytes(core_bytes)
 if args.core_file:
  shutil.copyfile(args.core_file,p/'current.dll')
  if args.prior_core_file:shutil.copyfile(args.prior_core_file,p/'prior.dll')
  bridge=p/'Resources/arm64ec-windows'
  bridge.mkdir(parents=True)
  dll='madeira-htmlipc-bridge.dll'
  manifest='madeira-htmlipc-bridge.manifest.json'
  if args.bridge_dir:
   for name in (dll,manifest):shutil.copyfile(args.bridge_dir/name,bridge/name)
   print('Using compiled bridge and build manifest for pre-Wine checks')
  else:
   image=bytearray(512)
   image[:2]=b'MZ'
   struct.pack_into('<I',image,0x3c,0x80)
   image[0x80:0x84]=b'PE\0\0'
   struct.pack_into('<H',image,0x84,0x8664)
   struct.pack_into('<H',image,0x94,240)
   struct.pack_into('<H',image,0x98,0x20b)
   (bridge/dll).write_bytes(image)
   (bridge/manifest).write_text(json.dumps(dict(format=1,mode='native-owner',filename=dll,bytes=len(image),
      sha256=hashlib.sha256(image).hexdigest(),coreSHA256=core_image_sha,
      readinessABI=dict(version=1,size=80,sha256='431e697a27ea58bd662359d3c8bc41a37b4afca2692d6a3b77862743b181fd76'))))
   print('Using owned AMD64 PE metadata fixture for the Swift bridge installer')
 fixture_spec=importlib.util.spec_from_file_location('native_log_open',ROOT/'tests/host/build-native-log-file-fixture.py')
 fixture=importlib.util.module_from_spec(fixture_spec);fixture_spec.loader.exec_module(fixture)
 fixture.build(p/'native-log-open')
 (p/'Files.swift').write_text(files)
 (p/'Browser.swift').write_text(source)
 (p/'Native.swift').write_text((ROOT/'app/Madeira/SteamNativeBrowserLaunch.swift').read_text())
 (p/'Update.swift').write_text((ROOT/'app/Madeira/SteamClientUpdate.swift').read_text().split('#if canImport(SwiftUI)',1)[0])
 (p/'main.swift').write_text(main)
 subprocess.run(['swiftc','-parse-as-library','-swift-version','5',*[str(p/name) for name in ['Files.swift','Browser.swift','Native.swift','Update.swift','main.swift']],'-o',str(p/'upgrade')],check=True)
 subprocess.run([str(p/'upgrade'),str(p)],check=True,timeout=300)
