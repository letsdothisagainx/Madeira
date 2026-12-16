#!/usr/bin/env python3
"""Owned real-Metal crash triage; never a candidate qualification or IPA build.

Compile exact pinned production factory/header and existing correctness fixture.
Only unbuffered output and bounded stage markers are injected in generated code.
No deliberate faults, altered ownership/completion, skipped assertions or probes.
"""
from pathlib import Path
import argparse,hashlib,importlib.util,json,os,platform,signal,statistics,subprocess,sys,time
SOURCE='6e4144f8f67a05ae1efa38eebc27d03f9f84cff9'
DXMT='05876bb6738b879f1da92a1f7f7e118ef2158d96'

def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def command_output(command):return subprocess.check_output(command,text=True).strip()
def load(root,name,path):
    spec=importlib.util.spec_from_file_location(name,root/path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module

def instrument(code):
    # No pool/driver queries, allocations or locks in the marker. Markers occur
    # at existing fixture phase boundaries, never inside allocator hot paths.
    helper='''#include <unistd.h>
static void triage_stage(const char* phase) {
 fprintf(stderr,"METAL_TRIAGE pid=%ld phase=%s\\n",(long)getpid(),phase);
 fflush(stderr);
}
static void triage_resource_step(bool pooled,size_t index,size_t count,size_t length,const char* phase) {
 // At most21 selected indices in the2048-resource measurement, three marks
 // each. Do not query/retain/release a Metal object from diagnostic logging.
 if(index<4 || !(index%128) || index+1==count)
  fprintf(stderr,"METAL_TRIAGE_RESOURCE pid=%ld pooled=%u index=%zu count=%zu length=%zu phase=%s\\n",(long)getpid(),(unsigned)pooled,index,count,length,phase);
}
'''
    anchor='static void contracts(id<MTLDevice> d,id<MTLCommandQueue> q){'
    assert code.count(anchor)==1
    code=code.replace(anchor,helper+anchor+'\n triage_stage("contracts-start");')
    substitutions=[
      (' for(BOOL child:{NO,YES})',' triage_stage("contracts-allocation-rollback");\n for(BOOL child:{NO,YES})'),
      (' void* owned=nullptr;',' triage_stage("contracts-caller-owned-buffer");\n void* owned=nullptr;'),
      (' id<MTLBuffer> a=create(d,4096,true),b=create(d,4096,true);',' triage_stage("contracts-zero-reuse-neighbors");\n id<MTLBuffer> a=create(d,4096,true),b=create(d,4096,true);'),
      (' // Unsupported, private, oversized, unknown owner and pressure rejection fall back.',' triage_stage("contracts-fallbacks");\n // Unsupported, private, oversized, unknown owner and pressure rejection fall back.'),
      (' a=mdsb_new_buffer(d,4096,MTLResourceHazardTrackingModeTracked);',' triage_stage("contracts-option-isolation");\n a=mdsb_new_buffer(d,4096,MTLResourceHazardTrackingModeTracked);'),
      (' // The DXMT residency contract declares the real resource',' triage_stage("contracts-indirect-GPU-residency");\n // The DXMT residency contract declares the real resource'),
      (' // Owner generations cannot share even identical device/options.',' triage_stage("contracts-owner-generations");\n // Owner generations cannot share even identical device/options.'),
      (' // Buffer-backed view and descendant outlive the originating object.',' triage_stage("contracts-derived-view-deferred-GPU");\n // Buffer-backed view and descendant outlive the originating object.'),
      (' // Delayed autorelease owns a live native object, not an available slot.',' triage_stage("contracts-autorelease");\n // Delayed autorelease owns a live native object, not an available slot.'),
      (' std::vector<std::thread> threads;',' triage_stage("contracts-concurrent-retirement");\n std::vector<std::thread> threads;'),
      ('static void capacity(id<MTLDevice> d){','static void capacity(id<MTLDevice> d){\n triage_stage("capacity-start");'),
      ('static void measure(id<MTLDevice> d,id<MTLCommandQueue> q,bool pooled){','static void measure(id<MTLDevice> d,id<MTLCommandQueue> q,bool pooled){\n triage_stage(pooled?"candidate-measure-start":"baseline-measure-start");'),
      (' Sample base=sample(d);',' triage_stage("measure-populated-output-ready");\n Sample base=sample(d);'),
      (' for(size_t i=0;i<count;i++){size_t length=',' triage_stage("measure-native-buffer-allocation");\n for(size_t i=0;i<count;i++){size_t length='),
      ('auto b=create(d,length,pooled);pattern(b,0x10000+uint32_t(i));buffers.push_back(b);','triage_resource_step(pooled,i,count,length,"before-native-factory");auto b=create(d,length,pooled);triage_resource_step(pooled,i,count,length,"after-native-factory");pattern(b,0x10000+uint32_t(i));triage_resource_step(pooled,i,count,length,"after-CPU-fill");buffers.push_back(b);'),
      (' // Keep one per four small resources:',' triage_stage("measure-completed-persistent-resources");\n // Keep one per four small resources:'),
      (' // Drain queued/autoreleased native work',' triage_stage("measure-drain-native-work");\n // Drain queued/autoreleased native work'),
      (' begin=std::chrono::steady_clock::now();for(auto b:buffers)[b release];',' triage_stage("measure-release-persistent-resources");\n begin=std::chrono::steady_clock::now();for(auto b:buffers)[b release];'),
      ('int main(int argc,char**argv){NSAutoreleasePool* root=', 'int main(int argc,char**argv){setvbuf(stdout,NULL,_IONBF,0);setvbuf(stderr,NULL,_IONBF,0);triage_stage("main-start");NSAutoreleasePool* root='),
      (' for(size_t n:{size_t(256),',' triage_stage("geometry-start");\n for(size_t n:{size_t(256),'),
      (' contracts(d,q);if(!strcmp(argv[1],"capacity"))',' triage_stage("geometry-completed");contracts(d,q);triage_stage("contracts-completed");if(!strcmp(argv[1],"capacity"))'),
    ]
    for old,new in substitutions:
        assert code.count(old)==1,('instrumentation anchor changed',old)
        code=code.replace(old,new,1)
    return code

def collect_reports(output,since):
    target=output/'crash-reports';target.mkdir(exist_ok=True)
    roots=[Path.home()/'Library/Logs/DiagnosticReports',Path('/Library/Logs/DiagnosticReports')]
    deadline=time.monotonic()+5;found={};stable_scans=0
    while True:
        changed=False
        for root in roots:
            if not root.is_dir():continue
            for report in root.iterdir():
                if not report.name.startswith('MadeiraMetalTriage') or report.suffix not in ('.ips','.crash'):continue
                try:
                    st=report.stat()
                    if st.st_mtime<since-1 or not st.st_size or st.st_size>8*1024*1024:continue
                    dest=target/report.name
                    content=report.read_bytes();content_sha=hashlib.sha256(content).hexdigest()
                    if report.name not in found or found[report.name]['sha256']!=content_sha:
                        assert report.name in found or len(found)<16
                        dest.write_bytes(content);changed=True
                        found[report.name]=dict(name=report.name,bytes=len(content),sha256=content_sha)
                except (FileNotFoundError,PermissionError):pass
        stable_scans=0 if changed else stable_scans+1
        if (found and stable_scans>=2) or time.monotonic()>=deadline:return list(found.values())
        time.sleep(.25)

def run_owned(command,output,label,timeout=120,environment=None):
    started=time.time();path=output/(label+'.log');timed_out=False
    with path.open('w') as stream:
        stream.write('DIAGNOSTIC_ONLY '+json.dumps(dict(command=command,startedUnix=started))+'\n');stream.flush()
        process=subprocess.Popen(command,stdout=stream,stderr=subprocess.STDOUT,env=environment,start_new_session=True)
        try:code=process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out=True;os.killpg(process.pid,signal.SIGTERM)
            try:code=process.wait(timeout=5)
            except subprocess.TimeoutExpired:os.killpg(process.pid,signal.SIGKILL);code=process.wait()
    report=dict(label=label,pid=process.pid,returncode=code,timedOut=timed_out,elapsedSeconds=time.time()-started,log=path.name,logSHA256=sha(path),diagnosticOnly=True)
    if code:report['crashReports']=collect_reports(output,started)
    (output/(label+'-status.json')).write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report),flush=True)
    print(path.read_text()[-30000:],flush=True)
    return report

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--source-root',type=Path,required=True);ap.add_argument('--output',type=Path,required=True);a=ap.parse_args()
    root=a.source_root.resolve();output=a.output.resolve();output.mkdir(parents=True,exist_ok=True)
    assert platform.system()=='Darwin' and platform.machine()=='arm64','actual Apple Silicon Metal is required'
    assert command_output(['git','-C',str(root),'rev-parse','HEAD'])==SOURCE
    assert command_output(['git','-C',str(root/'dxmt'),'rev-parse','HEAD'])==DXMT
    pressure=load(root,'triage_pressure','tools/build/stage-dxmt-memory-pressure.py')
    batch=load(root,'triage_batch','tools/build/stage-dxmt-native-batch.py')
    original=(root/'dxmt/src/winemetal/unix/winemetal_unix.c').read_text();staged=pressure.stage(original)
    body=batch.function(staged,'_MTLDevice_newBuffer')[2];body=body[body.index('  id<MTLDevice> device ='):]
    body=body.replace('struct WMTBufferInfo','Info').replace('params->info.ptr','params->info').replace('STATUS_SUCCESS','0')
    factory='static int production_factory(Params* params) {\n'+body
    fixture=(root/'tests/host/fixtures/metal-small-buffers.mm').read_text()
    assert fixture.count('/* PRODUCTION_FACTORY */')==1
    generated=instrument(fixture.replace('/* PRODUCTION_FACTORY */',factory))
    src=output/'fixture.mm';src.write_text(generated)
    critical=('build/dxmt-ios/small_buffer_heap.h','tests/host/fixtures/metal-small-buffers.mm','tests/host/check-metal-small-buffers.py','tools/build/stage-dxmt-memory-pressure.py','tools/build/stage-dxmt-small-buffers.py','tools/build/stage-dxmt-native-batch.py','dxmt/src/winemetal/unix/winemetal_unix.c')
    before={name:sha(root/name) for name in critical}
    meta=dict(diagnosticOnly=True,notQualification=True,source=SOURCE,dxmt=DXMT,platform=platform.platform(),machine=platform.machine(),sourceSHA256=before,generatedFixtureSHA256=sha(src),factorySHA256=hashlib.sha256(factory.encode()).hexdigest(),compiler=command_output(['xcrun','clang++','--version']),sdk=command_output(['xcrun','--show-sdk-path']),sdkVersion=command_output(['xcrun','--show-sdk-version']),iphoneSDK=command_output(['xcrun','--sdk','iphoneos','--show-sdk-path']),diagnosticEnvironment={k:os.environ[k] for k in ('ASAN_OPTIONS','UBSAN_OPTIONS','MTL_DEBUG_LAYER','MTL_SHADER_VALIDATION') if k in os.environ},instrumentation='unbuffered stdio and bounded metadata-only fixture phase markers; production header/ownership/GPU/completion/assertions unchanged')
    (output/'metadata.json').write_text(json.dumps(meta,indent=2)+'\n')
    common=['xcrun','clang++','-std=c++20','-g','-fno-objc-arc','-fblocks','-pthread','-framework','Foundation','-framework','Metal','-I'+str(root/'build/dxmt-ios'),str(src)]
    normal=output/'MadeiraMetalTriageNormal';sanitized=output/'MadeiraMetalTriageASan'
    compile_commands=[common+['-O1','-fno-omit-frame-pointer','-fsanitize=address,undefined','-fno-sanitize-recover=all','-o',str(sanitized)],common+['-O2','-o',str(normal)]]
    for i,command in enumerate(compile_commands):
        with (output/('compile-'+str(i)+'.log')).open('w') as log:subprocess.run(command,stdout=log,stderr=subprocess.STDOUT,check=True)
    # Preserve the original fixture's real Objective-C iPhone SDK compile gate.
    native=output/'native.m';native.write_text('#include "small_buffer_heap.h"\nstatic int md_small_buffer_identity(void **a,uint64_t *b){return 0;}\nstatic uint64_t md_small_buffer_begin(void *a,uint64_t b,size_t n){return 0;}\nstatic void md_small_buffer_end(uint64_t t){}\n')
    with (output/'iphone-sdk.log').open('w') as log:
        subprocess.run(['xcrun','--sdk','iphoneos','clang','-arch','arm64','-isysroot',meta['iphoneSDK'],'-miphoneos-version-min=18.0','-fblocks','-fsyntax-only','-x','objective-c','-I'+str(root/'build/dxmt-ios'),str(native)],stdout=log,stderr=subprocess.STDOUT,check=True)
    results=[];failure=None
    # Sanitizers are FIRST: a normal early crash cannot prevent their report.
    for variant in ('candidate','capacity'):
        result=run_owned([str(sanitized),variant],output,'asan-'+variant)
        results.append(result)
        if result['returncode'] or result['timedOut']:failure=result;break
    if failure is None:
        for variant in ('baseline','candidate'):
            for trial in range(3):
                result=run_owned([str(normal),variant],output,f'normal-{variant}-{trial}')
                results.append(result)
                if result['returncode'] or result['timedOut']:failure=result;break
            if failure:break
        if failure is None:
            result=run_owned([str(normal),'capacity'],output,'normal-capacity');results.append(result)
            if result['returncode'] or result['timedOut']:failure=result
    # ONE debugger diagnostic after an actual normal SIGSEGV only; never loop
    # until green. Its outcome cannot erase the first failure or qualify code.
    if failure and failure['label'].startswith('normal-') and failure['returncode']==-signal.SIGSEGV:
        variant='capacity' if failure['label']=='normal-capacity' else failure['label'].split('-')[1]
        lldb=['xcrun','lldb','--batch','-o','run '+variant,'-o','thread backtrace all','-o','image list','-o','process status',str(normal)]
        results.append(run_owned(lldb,output,'lldb-natural-crash',timeout=120))
    final=dict(meta,results=results,firstFailure=failure,outcome='diagnostic-failure' if failure else 'diagnostic-completed-not-qualification')
    if failure is None:
        # The original populated comparison assertions also remain enforced.
        trials={variant:[[json.loads(line) for line in (output/f'normal-{variant}-{trial}.log').read_text().splitlines() if line.startswith('{"variant"')] for trial in range(3)] for variant in ('baseline','candidate')}
        phases=('populated-encoded','gpu-completed','churn-peak','pins-and-churn','post-autorelease-drain','fully-released')
        summary={variant:{phase:{key:statistics.median(next(r for r in trial if r['phase']==phase)[key] for trial in values) for key in ('metalDelta','footprintDelta','residentDelta','compressedDelta','heapCapacity','heapOccupied','liveSlots','ns')} for phase in phases} for variant,values in trials.items()}
        final['summary']=summary
        try:
            assert summary['candidate']['populated-encoded']['metalDelta']<summary['baseline']['populated-encoded']['metalDelta']
            assert summary['candidate']['populated-encoded']['footprintDelta']<=summary['baseline']['populated-encoded']['footprintDelta']
            assert summary['candidate']['churn-peak']['metalDelta']<=summary['baseline']['churn-peak']['metalDelta']
            assert summary['candidate']['churn-peak']['footprintDelta']<=summary['baseline']['churn-peak']['footprintDelta']
        except AssertionError:
            final['outcome']='diagnostic-measurement-failure';final['comparisonFailure']=True
    assert before=={name:sha(root/name) for name in critical},'production source changed during diagnostic'
    (output/'triage-result.json').write_text(json.dumps(final,indent=2)+'\n')
    print(json.dumps(dict(outcome=final['outcome'],firstFailure=failure,diagnosticOnly=True,qualifiesCandidate=False)),flush=True)
    return 1 if final['outcome'].endswith('failure') else 0
if __name__=='__main__':sys.exit(main())
