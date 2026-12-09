#!/usr/bin/env python3
"""Real Metal executes staged initializer/ring; fixture adapters encode actual
blits and GPU event waits. No physical savings or phone timing is inferred."""
from pathlib import Path
import platform,subprocess,tempfile,os
R=Path(__file__).resolve().parents[2]
def main():
 import argparse
 p=argparse.ArgumentParser();p.add_argument('--output',type=Path,required=True);a=p.parse_args();a.output.mkdir(parents=True,exist_ok=True)
 assert platform.system()=='Darwin' and platform.machine()=='arm64','real Apple Silicon/Metal required'
 path=R/'tests/host/check-dxmt-upload-window.py';ns={'__file__':str(path)}
 exec(compile(path.read_text().split('with tempfile.TemporaryDirectory()')[0],str(path),'exec'),ns)
 code=(R/'tests/host/fixtures/dxmt-upload-metal.mm').read_text()
 for marker,value in [('ENUMS_HELPERS_POLICY',ns['enums']+'\n'+ns['helpers']+'\n'+ns['policy']),('PRODUCTION_RING',ns['ringtype']+'\n'+ns['ringmethods']),('PRODUCTION_SCOPE',ns['scope']),('PRODUCTION_METHODS',ns['methods'])]:
  anchor='/* '+marker+' */';assert code.count(anchor)==1;code=code.replace(anchor,value)
 code=code.replace('constexpr size_t kResourceInitializerGpuUploadHeapAlignment=256,kResourceInitializerFlushThreshold=32*MiB;', 'constexpr size_t kResourceInitializerGpuUploadHeapAlignment=256;\n'+ns['threshold_line']+'\n')
 with tempfile.TemporaryDirectory(prefix='madeira-upload-metal-') as td:
  d=Path(td);src=d/'fixture.mm';src.write_text(code)
  for baseline in (True,False):
   name='baseline' if baseline else 'candidate';exe=d/name
   command=['xcrun','clang++','-std=c++20','-O2','-fobjc-arc','-fblocks','-pthread','-framework','Foundation','-framework','Metal',str(src),'-o',str(exe)]
   if baseline:command+=['-DFROZEN_UPLOAD_BASELINE=1']
   subprocess.run(command,check=True)
   r=subprocess.run([str(exe)],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=90)
   (a.output/(name+'.log')).write_text(r.stdout);print(r.stdout,flush=True);r.check_returncode()
if __name__=='__main__':main()
