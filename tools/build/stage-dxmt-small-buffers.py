#!/usr/bin/env python3
"""Local 64-bit shared-buffer packing, composed after existing native overlays."""
from pathlib import Path
import argparse

def stage(source):
    assert 'small_buffer_heap.h' not in source
    anchor='static MTLResourceOptions\nmadeira_cpu_cache_mode'
    assert source.count(anchor)==1
    source=source.replace(anchor,'#include "small_buffer_heap.h"\n\n'+anchor)
    # The local branch only. Remote returns before it. No-copy stays standalone.
    old='    buffer = [device newBufferWithLength:info->length options:madeira_cpu_cache_mode((MTLResourceOptions)info->options)];'
    assert source.count(old)==1
    source=source.replace(old,'''    MTLResourceOptions effective = madeira_cpu_cache_mode((MTLResourceOptions)info->options);
    buffer = mdsb_new_buffer(device, info->length, effective);
    if (!buffer) buffer = [device newBufferWithLength:info->length options:effective];''')
    for name,old,new in (
        ('_MTLBuffer_newTexture','  params->ret = (obj_handle_t)ret;\n  info->gpu_resource_id = [ret gpuResourceID]._impl;', '  mdsb_inherit(buffer, ret);\n  params->ret = (obj_handle_t)ret;\n  info->gpu_resource_id = [ret gpuResourceID]._impl;'),
        ('_MTLTexture_newTextureView','  params->ret = (obj_handle_t)ret;\n  params->gpu_resource_id = [ret gpuResourceID]._impl;', '  mdsb_inherit(texture, ret);\n  params->ret = (obj_handle_t)ret;\n  params->gpu_resource_id = [ret gpuResourceID]._impl;')):
        begin=source.index('static NTSTATUS\n'+name+'(');end=source.index('\n}',begin)+2
        body=source[begin:end];assert body.count(old)==1
        source=source[:begin]+body.replace(old,new)+source[end:]
    # Existing placement helper must use the same effective CPU cache options
    # as its size query and child buffer creation. Its existing hazard stays.
    old='    hd.hazardTrackingMode = MTLHazardTrackingModeTracked;'
    assert source.count(old)==1
    source=source.replace(old,old+'\n    hd.cpuCacheMode = (MTLCPUCacheMode)(madeira_cpu_cache_mode((MTLResourceOptions)params->options) & MTLResourceCPUCacheModeMask);')
    # Source order: census query precedes the allocator/header; declare reporter.
    source='static void mdsb_report(void);\n'+source
    old='  params->ret = [(id<MTLDevice>)params->handle currentAllocatedSize];'
    assert source.count(old)==1;source=source.replace(old,old+'\n  mdsb_report();')
    # Existing native pressure implementation remains authoritative for complete
    # slab growth, pending graphics credits, owner/lease and the safety floor.
    old='#include "memory_pressure_native.h"'
    assert source.count(old)==1
    source=source.replace(old,old+'''
static int md_small_buffer_identity(void **owner, uint64_t *lease) {
#if TARGET_OS_IOS
  if (ios_wow_base()) return 0;
#endif
  return md_resource_growth_identity(owner,lease,0)==1;
}
__attribute__((noinline)) static uint64_t md_small_buffer_begin(void *owner,uint64_t lease,size_t bytes) {
  void *current=NULL;uint64_t live=0;
  if(!md_small_buffer_identity(&current,&live)||current!=owner||live!=lease)return 0;
  struct madeira_ctl_args a={0};a.ptr=bytes;md_resource_growth_acquire(&a);
  return (a.ret==1||a.ret==2)?a.ptr:0;
}
static void md_small_buffer_end(uint64_t token) {
  struct madeira_ctl_args a={0};a.ptr=token;md_resource_growth_release(&a);
}
''')
    return source
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--source',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args();a.output.write_text(stage(a.source.read_text()))
