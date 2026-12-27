#!/usr/bin/env python3
"""Real Metal correctness and populated memory comparison; no Linux substitute."""
import argparse,hashlib,importlib.util,json,platform,statistics,subprocess,tempfile
from pathlib import Path
R=Path(__file__).resolve().parents[2]
INSTALLED='d2deaebb5d21a533ac853c6702cab93d302f7093'
HEADER='build/dxmt-ios/small_buffer_heap.h'
INSTALLED_HEADER='2cf2fa4d9df8286d4551220b5645654ef58d5550aaa85a57e6844dc15cd0fc32'

def saturation(code,command,candidate,tmp,output):
 # Build the same local factory with the exact installed allocator. Quoted
 # includes resolve in the old source directory first. No runtime switch or
 # allocator override is compiled into the app.
 old=subprocess.check_output(['git','show',INSTALLED+':'+HEADER],cwd=R)
 assert hashlib.sha256(old).hexdigest()==INSTALLED_HEADER
 previous=tmp/'installed'
 previous.mkdir()
 (previous/'small_buffer_heap.h').write_bytes(old)
 source=previous/'fixture.mm'
 source.write_text(code)
 baseline=previous/'fixture'
 subprocess.run(command[:-3]+[str(source),'-o',str(baseline)],check=True)
 programs={'baseline':baseline,'candidate':candidate}
 trials={v:[] for v in programs}
 phases=('gpu-completed','churn-peak','fully-released')
 for trial in range(3):
  # Alternate order to avoid always assigning the cold start to one program.
  for name in (list(programs) if trial%2==0 else list(reversed(programs))):
   result=subprocess.run([str(programs[name]),'saturated'],text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=90)
   (output/f'saturated-{name}-{trial}.log').write_text(result.stdout)
   print(result.stdout,flush=True)
   result.check_returncode()
   rows=[json.loads(line) for line in result.stdout.splitlines() if line.startswith('{')]
   assert [row['phase'] for row in rows]==list(phases)
   assert all(row['variant']==name for row in rows)
   slots=8192 if name=='baseline' else 8704
   for row in rows[:2]:
    assert row['liveSlots']==slots and row['heapCapacity']==row['heapOccupied']==slots*4096
   assert rows[2]['liveSlots']==rows[2]['heapCapacity']==rows[2]['heapOccupied']==0
   trials[name].append({row['phase']:row for row in rows})
 metrics=('metalDelta','footprintDelta','residentDelta','internalDelta','compressedDelta','faultDelta','heapCapacity','heapOccupied','liveSlots','ns')
 summary={v:{phase:{k:statistics.median(t[phase][k] for t in runs) for k in metrics}
             for phase in phases} for v,runs in trials.items()}
 summary['baseline_source']=INSTALLED
 summary['baseline_header_sha256']=INSTALLED_HEADER
 summary['candidate_header_sha256']=hashlib.sha256((R/HEADER).read_bytes()).hexdigest()
 summary['saved_metal_bytes']=summary['baseline']['gpu-completed']['metalDelta']-summary['candidate']['gpu-completed']['metalDelta']
 print('SATURATED_METAL_SMALL_BUFFERS '+json.dumps(summary,sort_keys=True),flush=True)
 for phase in phases[:2]:
  before,after=summary['baseline'][phase],summary['candidate'][phase]
  if after['metalDelta']>=before['metalDelta'] or after['footprintDelta']>before['footprintDelta']:
   raise RuntimeError('saturated placement failed Metal benefit or footprint guard at '+phase)
 return summary

def module(name,path):
 s=importlib.util.spec_from_file_location(name,R/path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--output',type=Path,required=True);a=ap.parse_args();a.output.mkdir(parents=True,exist_ok=True)
 assert platform.system()=='Darwin' and platform.machine()=='arm64','actual Apple Silicon Metal is required'
 pressure=module('pressure','tools/build/stage-dxmt-memory-pressure.py');small=module('small','tools/build/stage-dxmt-small-buffers.py');batch=module('batch','tools/build/stage-dxmt-native-batch.py')
 source=(R/'dxmt/src/winemetal/unix/winemetal_unix.c').read_text();staged=pressure.stage(source);body=batch.function(staged,'_MTLDevice_newBuffer')[2];body=body[body.index('  id<MTLDevice> device ='):];body=body.replace('struct WMTBufferInfo','Info').replace('params->info.ptr','params->info').replace('STATUS_SUCCESS','0')
 factory='static int production_factory(Params* params) {\n'+body
 code=(R/'tests/host/fixtures/metal-small-buffers.mm').read_text().replace('/* PRODUCTION_FACTORY */',factory)
 with tempfile.TemporaryDirectory(prefix='madeira-metal-') as tmp:
  d=Path(tmp);p=d/'fixture.mm';p.write_text(code);exe=d/'fixture'
  command=['xcrun','clang++','-std=c++20','-O2','-fno-objc-arc','-fblocks','-pthread','-framework','Foundation','-framework','Metal','-I'+str(R/'build/dxmt-ios'),str(p),'-o',str(exe)]
  subprocess.run(command,check=True)
  # Compile the exact production header in its real Objective-C (not C++)
  # iPhone SDK mode as well as the Metal host executable.
  native=d/'native.m';native.write_text('#include "small_buffer_heap.h"\nstatic int md_small_buffer_identity(void **a,uint64_t *b){return 0;}\nstatic uint64_t md_small_buffer_begin(void *a,uint64_t b,size_t n){return 0;}\nstatic void md_small_buffer_end(uint64_t t){}\n')
  sdk=subprocess.check_output(['xcrun','--sdk','iphoneos','--show-sdk-path'],text=True).strip()
  subprocess.run(['xcrun','--sdk','iphoneos','clang','-arch','arm64','-isysroot',sdk,'-miphoneos-version-min=18.0','-fblocks','-fsyntax-only','-x','objective-c','-I'+str(R/'build/dxmt-ios'),str(native)],check=True)
  results={}
  for variant in ('baseline','candidate'):
   results[variant]=[]
   for trial in range(3):
    result=subprocess.run([str(exe),variant],text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=90);log=result.stdout;(a.output/(variant+'-'+str(trial)+'.log')).write_text(log);print(log,flush=True);result.check_returncode();results[variant].append([json.loads(x) for x in log.splitlines() if x.startswith('{')])
  # Require actual correctness and representative populated peak benefit before
  # packaging. Report the complete states, not requested-length estimates.
  summaries={v:{phase:{k:statistics.median(next(row for row in trial if row['phase']==phase)[k] for trial in trials) for k in ('metalDelta','footprintDelta','residentDelta','compressedDelta','heapCapacity','heapOccupied','liveSlots','ns')} for phase in ('populated-encoded','gpu-completed','churn-peak','pins-and-churn','post-autorelease-drain','fully-released')} for v,trials in results.items()}
  subprocess.run([str(exe),'capacity'],check=True,timeout=90)
  summaries['saturated']=saturation(code,command,exe,d,a.output)
  assert summaries['candidate']['populated-encoded']['metalDelta']<summaries['baseline']['populated-encoded']['metalDelta'],'no real Metal populated allocation benefit'
  assert summaries['candidate']['populated-encoded']['footprintDelta']<=summaries['baseline']['populated-encoded']['footprintDelta'],'candidate increases representative populated footprint'
  assert summaries['candidate']['churn-peak']['metalDelta']<=summaries['baseline']['churn-peak']['metalDelta']
  assert summaries['candidate']['churn-peak']['footprintDelta']<=summaries['baseline']['churn-peak']['footprintDelta']
  (a.output/'summary.json').write_text(json.dumps(summaries,indent=2));print('MEASURED_METAL_SMALL_BUFFERS '+json.dumps(summaries,sort_keys=True),flush=True)
  # Sanitized correctness is not a footprint experiment.
  sanitized=d/'sanitized';subprocess.run(command[:-1]+[str(sanitized),'-fsanitize=address,undefined','-fno-sanitize-recover=all'],check=True);subprocess.run([str(sanitized),'candidate'],check=True,timeout=90)
if __name__=='__main__':main()
