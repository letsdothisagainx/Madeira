#!/usr/bin/env python3
"""Ordinary owned metadata: bounded guest32 module and observer lifetime checks."""
from pathlib import Path
import os,subprocess,tempfile
root=Path(__file__).resolve().parents[2]
source=r'''
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>
#include "loader_wow_module.h"
#include "loader_watch.h"
static unsigned reads;static int unavailable;
static unsigned char bytes[32768];static const uint64_t window=0x7200000000ull;
static int read_metadata(uint64_t p,void *out,size_t n){reads++;if(unavailable || p<window || p-window+n>sizeof(bytes))return 0;memcpy(out,bytes+p-window,n);return 1;}
static void word(unsigned at,uint32_t value){memcpy(bytes+at,&value,4);}
int main(void){
 _Static_assert(sizeof(struct md_ldr32)==52,"guest32 loader metadata layout");
 word(0x1030,0x2000);word(0x200c,0x3000);word(0x300c,0x4000);
 struct md_ldr32 node={.links={0x300c},.base=0x60000000,.bytes=0xb42a000,.name_length=20,.name_max=20,.name_buffer=0x5000};
 memcpy(bytes+0x4000,&node,sizeof(node));uint16_t name[]={ 'L','I','B','C','E','F','.','D','L','L' };memcpy(bytes+0x5000,name,sizeof(name));
 uint64_t pcs[3]={window+node.base+0xac84102,window+node.base+16,window+0x123456};struct md_wow_module out[3];
 md_wow_modules(window,window+0x1000,pcs,out,read_metadata);
 assert(out[0].status==1 && out[0].module==2 && out[0].rva==0xac84102 && out[0].base==window+node.base && out[1].rva==16 && out[2].status==0);
 assert(reads<=6); /* one bounded inventory pass, no payload */
 unavailable=1;md_wow_modules(window,window+0x1000,pcs,out,read_metadata);assert(out[0].status==-2);unavailable=0;
 reads=0;md_wow_modules(window,window-16,pcs,out,read_metadata);assert(!reads && out[0].status==-2);
 uint16_t private_name[10]={ 's','e','c','r','e','t','.','d','l','l' };memcpy(bytes+0x5000,private_name,sizeof(private_name));
 md_wow_modules(window,window+0x1000,pcs,out,read_metadata);assert(out[0].status==1 && out[0].module==0);
 word(0x4000,0x4000);reads=0;md_wow_modules(window,window+0x1000,pcs,out,read_metadata);assert(reads<10 && out[2].status==-2);
 /* All inputs below are metadata, no live threads, locks or mapped payload. */
 struct madeira_loader_wait_observation r={.size=96,.version=1,.event=1,.tid=0x214,.width=2,.abi=32,.address=window+0x79924102};
 assert(md_wait_record(r,1,7,0x98,100,200,window,1));
 struct md_wait_state s;assert(md_wait_snapshot(1,7,0x214,&s)==1 && s.native==200 && s.active);
 r.event=2;r.flags=1;r.observed_value=2;r.compare_value=2;assert(md_wait_record(r,1,7,0x98,100,200,window,2));
 md_wait_park(1,7,0x214,201,r.address,0x1234,3);assert(md_wait_snapshot(1,7,0x214,&s)==1 && !s.kernel_entry);
 md_wait_park(1,7,0x214,200,r.address,0x1234,3);assert(md_wait_snapshot(1,7,0x214,&s)==1 && s.kernel_entry==0x1234);
 /* No shutdown phase is needed to identify an active producer-owned wait. */
 struct md_loader_state waits[4],phases[4];struct madeira_loader_observation l={40,1,2,0,0x9c,0x214,0x9c,0x10001,window+0xfffc91d8};
 assert(md_loader_record(l,1,7,0x98,300,4,400));assert(md_loader_snapshot(waits,phases));assert(waits[0].wait_owner==0x214 && !phases[0].native);
 assert(md_wait_snapshot(waits[0].owner,waits[0].lease,waits[0].wait_owner,&s)==1 && s.native==200);
 assert(md_wait_snapshot(1,8,0x214,&s)==0);
 r.event=1;assert(md_wait_record(r,1,7,0x98,100,201,window,5));assert(md_wait_snapshot(1,7,0x214,&s)==1 && s.native==201 && !s.kernel_entry && !s.alerts);
 md_wait_gate=1;assert(md_wait_snapshot(1,7,0x214,&s)==-1);md_wait_gate=0;
 for(unsigned i=1;i<MD_WAIT_SLOTS;i++){r.tid=0x300+i;assert(md_wait_record(r,1,7,0x98,100,201+i,window,5+i));}
 r.tid=0x900;assert(!md_wait_record(r,1,7,0x98,100,900,window,99) && md_wait_capacity==1);
 assert(sizeof(md_wait_states)+sizeof(md_loader_states)+sizeof(md_loader_waits)<16384);
 puts("PASS real guest32 metadata walker: exact 52-byte ABI, public module/RVA, bounded cycle/unavailable/range results; active owner without phase, lease/native recycling, busy/capacity and <16KiB fixed storage");
}
'''
with tempfile.TemporaryDirectory(prefix='loader-wow-module-') as td:
 p=Path(td)/'fixture.c';p.write_text(source);binary=p.with_suffix('')
 subprocess.run([os.getenv('CC','cc'),'-std=gnu11','-I'+str(root/'build/ntdll-unix'),str(p),'-o',str(binary)],check=True)
 subprocess.run([str(binary)],check=True)
