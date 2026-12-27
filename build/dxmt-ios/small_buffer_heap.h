#ifndef MADEIRA_SMALL_BUFFER_HEAP_H
#define MADEIRA_SMALL_BUFFER_HEAP_H
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#import <objc/runtime.h>
#include <pthread.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <stdio.h>
// Native local-only policy. No PE pointer/ABI or existing buffer changes.
#define MDSB_SLAB_BYTES 16384u
#define MDSB_UNIT 256u
#define MDSB_BASE_SLABS 2048u
#define MDSB_SPILL_SLABS 256u
#define MDSB_SLABS (MDSB_BASE_SLABS + MDSB_SPILL_SLABS)
#define MDSB_LEASES 16384u
#define MDSB_MAX_LENGTH 4096u
static int md_small_buffer_identity(void **, uint64_t *);
static uint64_t md_small_buffer_begin(void *, uint64_t, size_t);
static void md_small_buffer_end(uint64_t);
struct mdsb_slab {id<MTLHeap> heap;id<MTLDevice> device;void *owner;uint64_t lease,generation,bits;unsigned used,state;MTLResourceOptions options;};
struct mdsb_statistics {uint64_t capacity,occupied,logical,live,peak_capacity,peak_live,created,reused,fallback,rollback,denied,stale,pending,slabs,spill_live,spill_peak,spill_created;};
static struct mdsb_slab mdsb_slabs[MDSB_SLABS];
static struct mdsb_statistics mdsb_stats;
static pthread_mutex_t mdsb_lock=PTHREAD_MUTEX_INITIALIZER;
static uint64_t mdsb_generation;
static char mdsb_association;
static const volatile char mdsb_contract[]="[small-buffer-heap-v1] policy=placement-lease-v1 slab=16384 base=33554432 cap=37748736 max-length=4096 empty-reserve=0 spill=dense-4k-v1";
static void mdsb_retire(unsigned,uint64_t,uint64_t,unsigned,size_t);
@interface MadeiraSmallBufferLease : NSObject {
@public unsigned slot,units;uint64_t generation,mask;size_t logical;BOOL armed;
}
@end
@implementation MadeiraSmallBufferLease
-(void)dealloc {if(armed)mdsb_retire(slot,generation,mask,units,logical);[super dealloc];}
@end
static struct mdsb_statistics mdsb_snapshot(void) {
 pthread_mutex_lock(&mdsb_lock);struct mdsb_statistics s=mdsb_stats;pthread_mutex_unlock(&mdsb_lock);return s;
}
__attribute__((noinline)) static void mdsb_retire(unsigned slot,uint64_t generation,uint64_t mask,unsigned units,size_t logical) {
 id<MTLHeap> release_heap=nil;
 pthread_mutex_lock(&mdsb_lock);
 if(slot>=MDSB_SLABS || mdsb_slabs[slot].generation!=generation || (mdsb_slabs[slot].bits&mask)!=mask){++mdsb_stats.stale;pthread_mutex_unlock(&mdsb_lock);return;}
 struct mdsb_slab *s=&mdsb_slabs[slot];s->bits&=~mask;s->used-=units;
 mdsb_stats.occupied-=units*MDSB_UNIT;mdsb_stats.logical-=logical;--mdsb_stats.live;
 if(slot>=MDSB_BASE_SLABS)--mdsb_stats.spill_live;
 if(!s->used){if(s->state==1)--mdsb_stats.pending;else --mdsb_stats.slabs;release_heap=s->heap;memset(s,0,sizeof(*s));mdsb_stats.capacity-=MDSB_SLAB_BYTES;}
 pthread_mutex_unlock(&mdsb_lock);
 // Metal releases and association callbacks can reenter allocation. Never
 // perform them while the allocator mutex is held.
 [release_heap release];
}
__attribute__((noinline)) static void mdsb_inherit(id source,id destination) {
 if(!source||!destination)return;
 id lease=objc_getAssociatedObject(source,&mdsb_association);
 if(lease)objc_setAssociatedObject(destination,&mdsb_association,lease,OBJC_ASSOCIATION_RETAIN_NONATOMIC);
}
static int mdsb_options(MTLResourceOptions input,MTLResourceOptions *effective) {
 const MTLResourceOptions allowed=MTLResourceCPUCacheModeMask|MTLResourceStorageModeMask|MTLResourceHazardTrackingModeMask;
 if((input&~allowed)||(input&MTLResourceStorageModeMask)!=MTLResourceStorageModeShared)return 0;
 NSUInteger cpu=input&MTLResourceCPUCacheModeMask;
 if(cpu!=MTLResourceCPUCacheModeDefaultCache&&cpu!=MTLResourceCPUCacheModeWriteCombined)return 0;
 MTLResourceOptions hazard=input&MTLResourceHazardTrackingModeMask;
 if(hazard!=MTLResourceHazardTrackingModeDefault&&hazard!=MTLResourceHazardTrackingModeTracked&&hazard!=MTLResourceHazardTrackingModeUntracked)return 0;
 // Standalone default hazard tracking is tracked; make the heap default explicit.
 *effective=(input&~MTLResourceHazardTrackingModeMask)|(hazard?hazard:MTLResourceHazardTrackingModeTracked);return 1;
}
// The extra slots are exclusively for exact four-per-slab placements.
// A fragment, incompatible alignment or size rounding must never open one.
static int mdsb_spill_class(size_t length, size_t bytes, size_t alignment) {
 return length == 4096 && bytes == 4096 && alignment <= 4096;
}

// Called under mdsb_lock after searching for an existing compatible hole.
// Only a densely packed pool can open spill slabs. Retired base slots
// stay available to all original sizes. Pending slabs already count toward
// capacity, so concurrent requests cannot all take the same remaining room.
// A drop in density stops growth, never reuse or native lease retirement.
__attribute__((noinline)) static unsigned mdsb_growth_limit(size_t length, size_t bytes, size_t alignment) {
 if (!mdsb_spill_class(length, bytes, alignment) ||
     mdsb_stats.capacity < MDSB_BASE_SLABS * MDSB_SLAB_BYTES ||
     mdsb_stats.occupied < mdsb_stats.capacity - mdsb_stats.capacity / 16)
  return MDSB_BASE_SLABS;
 return MDSB_SLABS;
}

__attribute__((noinline)) static id<MTLBuffer> mdsb_new_buffer(id<MTLDevice> device,size_t length,MTLResourceOptions options) {
 (void)mdsb_contract[0];void *owner=NULL;uint64_t lease=0;MTLResourceOptions effective;
 if(!length||length>MDSB_MAX_LENGTH||!mdsb_options(options,&effective)||![device hasUnifiedMemory]||!md_small_buffer_identity(&owner,&lease))return nil;
 MTLSizeAndAlign sa=[device heapBufferSizeAndAlignWithLength:length options:effective];
 if(!sa.size||sa.size<length||!sa.align||(sa.align&(sa.align-1))||sa.align>MDSB_SLAB_BYTES||sa.size>MDSB_SLAB_BYTES||sa.size>SIZE_MAX-(MDSB_UNIT-1))return nil;
 size_t bytes=(sa.size+MDSB_UNIT-1)&~(size_t)(MDSB_UNIT-1);unsigned units=(unsigned)(bytes/MDSB_UNIT);
 if(!units||units>64||sa.align>MDSB_SLAB_BYTES/2||bytes>MDSB_SLAB_BYTES/2)return nil;
 MadeiraSmallBufferLease *ticket=[[MadeiraSmallBufferLease alloc] init];if(!ticket)return nil;
 id<MTLHeap> heap=nil;unsigned selected=MDSB_SLABS,start=0;BOOL growing=NO;
 pthread_mutex_lock(&mdsb_lock);
 if(mdsb_stats.live<MDSB_LEASES){
  unsigned search=mdsb_stats.spill_live && mdsb_spill_class(length,bytes,sa.align) ? MDSB_SLABS : MDSB_BASE_SLABS;
  for(unsigned i=0;i<search;i++){
   struct mdsb_slab *s=&mdsb_slabs[i];if(s->state!=2||s->device!=device||s->owner!=owner||s->lease!=lease||s->options!=effective||s->used+units>64)continue;
   for(unsigned at=0;at<=64-units;at++){
    if(((size_t)at*MDSB_UNIT)&(sa.align-1))continue;
    uint64_t mask=units==64?UINT64_MAX:((UINT64_C(1)<<units)-1)<<at;
    if(!(s->bits&mask)){selected=i;start=at;heap=[s->heap retain];break;}
   }if(selected<MDSB_SLABS)break;
  }
  if(selected==MDSB_SLABS && mdsb_generation!=UINT64_MAX){
   unsigned limit=mdsb_growth_limit(length,bytes,sa.align);
   for(unsigned i=0;i<limit;i++)if(!mdsb_slabs[i].state){selected=i;growing=YES;struct mdsb_slab *s=&mdsb_slabs[i];s->state=1;++mdsb_stats.pending;s->device=device;s->owner=owner;s->lease=lease;s->options=effective;s->generation=++mdsb_generation;mdsb_stats.capacity+=MDSB_SLAB_BYTES;break;}
  }
 }
 if(selected<MDSB_SLABS){
  struct mdsb_slab *s=&mdsb_slabs[selected];ticket->slot=selected;ticket->generation=s->generation;ticket->units=units;ticket->logical=length;ticket->mask=units==64?UINT64_MAX:((UINT64_C(1)<<units)-1)<<start;ticket->armed=YES;
  s->bits|=ticket->mask;s->used+=units;mdsb_stats.occupied+=bytes;mdsb_stats.logical+=length;++mdsb_stats.live;
  if(mdsb_stats.capacity>mdsb_stats.peak_capacity)mdsb_stats.peak_capacity=mdsb_stats.capacity;
  if(mdsb_stats.live>mdsb_stats.peak_live)mdsb_stats.peak_live=mdsb_stats.live;
  if(selected>=MDSB_BASE_SLABS){
   if(++mdsb_stats.spill_live>mdsb_stats.spill_peak)mdsb_stats.spill_peak=mdsb_stats.spill_live;
  }
  if(!growing)++mdsb_stats.reused;
 }else ++mdsb_stats.denied;
 pthread_mutex_unlock(&mdsb_lock);
 if(selected==MDSB_SLABS){[ticket release];return nil;}
 uint64_t credit=0;
 if(growing){
  // Full slab plus a conservative bounded metadata allowance, never just the
  // child's requested length. The existing physical floor/credits decide.
  credit=md_small_buffer_begin(owner,lease,MDSB_SLAB_BYTES+64*256);
  if(credit){
   MTLHeapDescriptor *d=[[MTLHeapDescriptor alloc] init];d.type=MTLHeapTypePlacement;d.size=MDSB_SLAB_BYTES;d.storageMode=MTLStorageModeShared;
   d.cpuCacheMode=(MTLCPUCacheMode)(effective&MTLResourceCPUCacheModeMask);d.hazardTrackingMode=(MTLHazardTrackingMode)((effective&MTLResourceHazardTrackingModeMask)>>MTLResourceHazardTrackingModeShift);
   heap=[device newHeapWithDescriptor:d];[d release];
   if(heap && [heap size]==MDSB_SLAB_BYTES){
    // Materialize all slab backing under its full growth credit. This temporary
    // object dies before any child exists. Retained capacity is not hidden in
    // demand-zero pages whose later faults would evade growth accounting.
    id<MTLBuffer> seed=[heap newBufferWithLength:MDSB_SLAB_BYTES options:effective offset:0];
    if(seed&&[seed contents])memset([seed contents],0,MDSB_SLAB_BYTES);
    else {[seed release];[heap release];heap=nil;seed=nil;}
    [seed release];
   }else {[heap release];heap=nil;}
  }
  if(heap){
   pthread_mutex_lock(&mdsb_lock);
   mdsb_slabs[selected].heap=[heap retain];mdsb_slabs[selected].state=2;
   --mdsb_stats.pending;++mdsb_stats.slabs;++mdsb_stats.created;
   if(selected>=MDSB_BASE_SLABS)++mdsb_stats.spill_created;
   pthread_mutex_unlock(&mdsb_lock);
  }
 }
 id<MTLBuffer> buffer=heap?[heap newBufferWithLength:length options:effective offset:(size_t)start*MDSB_UNIT]:nil;
 if(buffer&&[buffer contents]&&[buffer length]==length){
  memset([buffer contents],0,length); // also mandatory after poisoned slot reuse
  objc_setAssociatedObject(buffer,&mdsb_association,ticket,OBJC_ASSOCIATION_RETAIN_NONATOMIC);
 }else {[buffer release];buffer=nil;pthread_mutex_lock(&mdsb_lock);++mdsb_stats.rollback;pthread_mutex_unlock(&mdsb_lock);}
 [heap release];[ticket release];if(credit)md_small_buffer_end(credit);
 return buffer;
}
static void mdsb_report(void) {
 static uint64_t last;struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);
 pthread_mutex_lock(&mdsb_lock);if((uint64_t)t.tv_sec<last+5){pthread_mutex_unlock(&mdsb_lock);return;}last=t.tv_sec;struct mdsb_statistics s=mdsb_stats;pthread_mutex_unlock(&mdsb_lock);
 void *owner=NULL;uint64_t lease=0;int identity=md_small_buffer_identity(&owner,&lease);
 fprintf(stderr,"[small-buffer-heap-v1] policy=placement-lease-v1 live=%llu logical=%llu occupied=%llu capacity=%llu peak-capacity=%llu peak-live=%llu slabs-created=%llu reused=%llu denied=%llu rollback=%llu stale=%llu empty-reserve=0 metadata-fixed=%zu allocator-overhead=unmeasured scope=host pending-slabs=%llu live-slabs=%llu caller-owner=%p caller-lease=%llu identity=%d spill=dense-4k-v1 spill-slabs-created=%llu spill-placements-live=%llu spill-placements-peak=%llu\n",(unsigned long long)s.live,(unsigned long long)s.logical,(unsigned long long)s.occupied,(unsigned long long)s.capacity,(unsigned long long)s.peak_capacity,(unsigned long long)s.peak_live,(unsigned long long)s.created,(unsigned long long)s.reused,(unsigned long long)s.denied,(unsigned long long)s.rollback,(unsigned long long)s.stale,sizeof(mdsb_slabs),(unsigned long long)s.pending,(unsigned long long)s.slabs,owner,(unsigned long long)lease,identity,(unsigned long long)s.spill_created,(unsigned long long)s.spill_live,(unsigned long long)s.spill_peak);
}
#endif
